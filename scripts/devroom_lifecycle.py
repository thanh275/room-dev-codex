#!/usr/bin/env python3
"""Reusable lifecycle, terminal-close, cleanup, and context policy primitives.

This module is intentionally independent from ``devroom.py``.  The controller
passes it small JSON-compatible observations and receives decisions; this module
does not call an LLM, proxy a provider, or infer token usage.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
import hashlib

from devroom_process_identity import fingerprint_exit_proven, fingerprint_key, fingerprint_matches
import json
import math
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import time
from typing import Any


CHECKPOINT_SCHEMA_VERSION = 1
CONTEXT_POLICY_SCHEMA_VERSION = 1
TERMINAL_PRESERVATION_STATUSES = frozenset(
    {"NEEDS_INPUT", "READY_FOR_REVIEW", "REWORK", "BLOCKED"}
)
TERMINAL_CLOSE_STATUSES = frozenset({"ACCEPTED", "STOPPED"})
TERMINAL_TASK_STATUSES = frozenset(
    {"STOPPED", "ACCEPTED", *TERMINAL_PRESERVATION_STATUSES, "FAILED"}
)
CONTEXT_COMPACT_PERCENT = 70
CONTEXT_HANDOFF_PERCENT = 80

DEEPSEEK_PROVIDER_LIMITS: dict[str, dict[str, int | str]] = {
    "deepseek-flash": {
        "provider": "deepseek",
        "context_window": 1_000_000,
        "max_output_tokens": 384_000,
    },
    "deepseek-v4-pro": {
        "provider": "deepseek",
        "context_window": 1_000_000,
        "max_output_tokens": 384_000,
    },
}


class LifecycleError(ValueError):
    """A lifecycle input is invalid or unsafe."""


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _positive_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise LifecycleError(f"{label} must be a positive integer")
    return value


def _optional_positive_int(value: Any, label: str) -> int | None:
    if value is None:
        return None
    return _positive_int(value, label)


def _nonempty_string(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise LifecycleError(f"{label} must be a non-empty string")
    return value.strip()


def canonical_json_bytes(value: Any) -> bytes:
    """Return deterministic compact JSON used for content identities."""

    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _path_within(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
    except ValueError:
        return False
    return True


def _safe_child(root: Path, path: str | Path, label: str) -> Path:
    root = root.resolve(strict=False)
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        candidate = root / candidate
    resolved = candidate.resolve(strict=False)
    if resolved == root or not _path_within(resolved, root):
        raise LifecycleError(f"{label} must be a strict descendant of {root}")
    return resolved


def _regular_file_digest(
    path_value: Any,
    digest_value: Any,
    label: str,
) -> tuple[Path, str]:
    if isinstance(path_value, (str, os.PathLike)):
        raw_path = os.fspath(path_value)
        if not raw_path:
            raise LifecycleError(f"{label} must be a non-empty path")
    else:
        raise LifecycleError(f"{label} must be a non-empty path")
    path = Path(raw_path)
    if not path.is_absolute():
        raise LifecycleError(f"{label} must be absolute")
    try:
        details = path.lstat()
    except FileNotFoundError as exc:
        raise LifecycleError(f"{label} does not exist: {path}") from exc
    if not stat.S_ISREG(details.st_mode):
        raise LifecycleError(f"{label} must be an existing regular file")
    digest = _nonempty_string(digest_value, f"{label} sha256")
    actual = sha256_file(path)
    if actual != digest:
        raise LifecycleError(f"{label} sha256 does not match file content")
    return path, actual


def _cleanup_task_scope(root: Path, task_id: str) -> tuple[Path, Path]:
    task_id = _nonempty_string(task_id, "task_id")
    if task_id in {".", ".."} or Path(task_id).name != task_id:
        raise LifecycleError("task_id is not a safe path component")
    task_scope = Path(os.path.normpath(str(root / "tasks" / task_id)))
    if task_scope.is_symlink() or not task_scope.is_dir():
        raise LifecycleError("task cleanup scope must be an existing real directory")
    canonical_scope = task_scope.resolve(strict=False)
    if canonical_scope == root or not _path_within(canonical_scope, root):
        raise LifecycleError("task cleanup scope escapes the room root")
    return task_scope, canonical_scope


def _cleanup_target(
    root: Path,
    task_id: str,
    path_value: str | Path,
) -> tuple[Path, Path]:
    """Return a lexical leaf and its canonical parent without resolving the leaf."""

    root = root.resolve(strict=False)
    task_scope, canonical_scope = _cleanup_task_scope(root, task_id)
    candidate = Path(path_value).expanduser()
    if not candidate.is_absolute():
        candidate = root / candidate
    canonical_parent = candidate.parent.resolve(strict=False)
    lexical = canonical_parent / candidate.name
    if not _path_within(canonical_parent, canonical_scope):
        raise LifecycleError(
            "cleanup path has a symlink ancestor outside the task directory"
        )
    if lexical == canonical_scope or not _path_within(lexical, canonical_scope):
        raise LifecycleError("cleanup path must be strictly inside the task directory")
    return lexical, canonical_parent


def _planned_cleanup_path(
    root: Path,
    task_id: str,
    path_value: str | Path,
) -> Path:
    """Validate a stored lexical plan path without following its live ancestry."""

    root = root.resolve(strict=False)
    _task_scope, canonical_scope = _cleanup_task_scope(root, task_id)
    candidate = Path(path_value).expanduser()
    if not candidate.is_absolute():
        candidate = root / candidate
    normalized = Path(os.path.normpath(str(candidate)))
    if normalized == canonical_scope or not _path_within(normalized, canonical_scope):
        raise LifecycleError("cleanup plan path is outside the task directory")
    return normalized


def _leaf_identity(path: Path) -> dict[str, Any]:
    try:
        details = path.lstat()
    except FileNotFoundError:
        return {"kind": "ABSENT"}
    if stat.S_ISLNK(details.st_mode):
        kind = "SYMLINK"
    elif stat.S_ISREG(details.st_mode):
        kind = "FILE"
    elif stat.S_ISDIR(details.st_mode):
        kind = "DIRECTORY"
    else:
        kind = "OTHER"
    identity = {
        "kind": kind,
        "device": details.st_dev,
        "inode": details.st_ino,
        "mode_type": stat.S_IFMT(details.st_mode),
        "size": details.st_size,
        "mtime_ns": details.st_mtime_ns,
        "ctime_ns": details.st_ctime_ns,
    }
    if kind == "SYMLINK":
        identity["target"] = os.readlink(path)
    return identity


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_write_json(
    path: str | Path,
    value: Mapping[str, Any],
    *,
    root: str | Path | None = None,
    mode: int = 0o600,
) -> str:
    """Atomically persist JSON and return the SHA-256 of the stored bytes."""

    destination = Path(path).expanduser()
    if root is not None:
        destination = _safe_child(Path(root), destination, "checkpoint path")
    else:
        destination = destination.resolve(strict=False)
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    payload = (
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=False) + "\n"
    ).encode("utf-8")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.",
        dir=destination.parent,
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.chmod(mode)
        os.replace(temporary, destination)
        _fsync_directory(destination.parent)
    finally:
        if temporary.exists():
            temporary.unlink()
    return sha256_bytes(payload)


def _redact_receipt_value(value: Any) -> Any:
    """Remove credential-shaped values while retaining lifecycle identities."""

    if isinstance(value, Mapping):
        redacted: dict[str, Any] = {}
        for raw_key, item in value.items():
            key = str(raw_key)
            lowered = key.lower()
            if any(
                marker in lowered
                for marker in (
                    "password",
                    "secret",
                    "credential",
                    "authorization",
                    "api_key",
                    "private_key",
                )
            ):
                redacted[key] = "[REDACTED]"
            else:
                redacted[key] = _redact_receipt_value(item)
        return redacted
    if isinstance(value, list):
        return [_redact_receipt_value(item) for item in value]
    if isinstance(value, tuple):
        return [_redact_receipt_value(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return f"[UNSUPPORTED:{type(value).__name__}]"


def write_immutable_receipt(
    root: str | Path,
    task_id: str,
    attempt: int,
    kind: str,
    receipt_token: str,
    receipt: Mapping[str, Any],
) -> dict[str, Any]:
    """Append one redacted receipt under an exclusive task/attempt identity.

    The destination is selected by the receipt token, not by a mutable receipt
    body. Repeating the same receipt is idempotent. A different body for the
    same task/attempt/kind/token is a collision and never overwrites the first
    durable copy.
    """

    root_path = Path(root).expanduser().resolve(strict=False)
    task_id = _nonempty_string(task_id, "task_id")
    attempt = _positive_int(attempt, "attempt")
    kind = _nonempty_string(kind, "receipt kind")
    if any(character not in "abcdefghijklmnopqrstuvwxyz0123456789-" for character in kind):
        raise LifecycleError("receipt kind must use lowercase ASCII letters, digits, or '-'")
    receipt_token = _nonempty_string(receipt_token, "receipt token")
    task_scope, canonical_task_scope = _cleanup_task_scope(root_path, task_id)

    redacted = _redact_receipt_value(dict(receipt))
    receipt_digest = sha256_bytes(canonical_json_bytes(redacted))
    content: dict[str, Any] = {
        "schema_version": 1,
        "task_id": task_id,
        "attempt": attempt,
        "kind": kind,
        "receipt_token": receipt_token,
        "recorded_at": _utc_now(),
        "receipt": redacted,
    }
    content["receipt_sha256"] = receipt_digest
    payload = (
        json.dumps(content, ensure_ascii=False, indent=2, sort_keys=False) + "\n"
    ).encode("utf-8")
    payload_sha256 = sha256_bytes(payload)

    token_digest = sha256_bytes(receipt_token.encode("utf-8"))
    directory = task_scope
    for component in ("receipts", kind, f"attempt-{attempt}"):
        directory = directory / component
        if directory.is_symlink():
            raise LifecycleError("receipt directory cannot traverse a symlink")
        directory.mkdir(exist_ok=True, mode=0o700)
        if not _path_within(
            directory.resolve(strict=False),
            canonical_task_scope,
        ):
            raise LifecycleError("receipt directory escapes the task scope")
    destination = directory / f"{token_digest}.json"

    def existing_result() -> dict[str, Any] | None:
        if not destination.is_file():
            return None
        try:
            existing = json.loads(destination.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise LifecycleError("immutable receipt is unreadable") from exc
        if (
            not isinstance(existing, dict)
            or existing.get("schema_version") != 1
            or existing.get("task_id") != task_id
            or existing.get("attempt") != attempt
            or existing.get("kind") != kind
            or existing.get("receipt_token") != receipt_token
            or existing.get("receipt_sha256") != receipt_digest
        ):
            raise LifecycleError(
                "immutable receipt collision for the same task/attempt/token"
            )
        return {
            "path": str(destination),
            "sha256": sha256_file(destination),
            "receipt_sha256": receipt_digest,
            "created": False,
        }

    existing = existing_result()
    if existing is not None:
        return existing
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.",
        dir=directory,
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.chmod(0o600)
        try:
            os.link(temporary, destination)
            created = True
        except FileExistsError:
            existing = existing_result()
            if existing is None:
                raise LifecycleError(
                    "immutable receipt collision for the same task/attempt/token"
                )
            return existing
        _fsync_directory(directory)
    finally:
        if temporary.exists():
            temporary.unlink()
    return {
        "path": str(destination),
        "sha256": payload_sha256,
        "receipt_sha256": receipt_digest,
        "created": created,
    }


def process_ownership_state(
    recorded: Mapping[str, Any],
    current: Mapping[str, Any] | None,
    *,
    probe_complete: bool = True,
) -> dict[str, Any]:
    """Compare a recorded process identity with a fresh observation.

    ``probe_complete=False`` always yields ``UNKNOWN``.  A live process with the
    same PID but a different fingerprint is explicitly ``PID_REUSED`` and is not
    the process reserved by the task.
    """

    pid = _positive_int(recorded.get("pid"), "recorded pid")
    fingerprint = _nonempty_string(
        recorded.get("fingerprint"), "recorded fingerprint"
    )
    base = {"recorded_pid": pid, "recorded_fingerprint": fingerprint}
    if not probe_complete:
        return {**base, "state": "UNKNOWN", "owned": False, "exited": False}
    if current is None:
        return {**base, "state": "EXITED", "owned": False, "exited": True}

    current_pid = _positive_int(current.get("pid"), "current pid")
    current_fingerprint = _nonempty_string(
        current.get("fingerprint"), "current fingerprint"
    )
    same_pid = current_pid == pid
    same_identity = same_pid and fingerprint_matches(fingerprint, current_fingerprint)
    if same_identity:
        state = "OWNED"
    elif same_pid:
        state = "PID_REUSED" if fingerprint_exit_proven(fingerprint, current_fingerprint) else "UNKNOWN"
    else:
        state = "EXITED"
    return {
        **base,
        "current_pid": current_pid,
        "current_fingerprint": current_fingerprint,
        "state": state,
        "owned": same_identity,
        "exited": state in {"EXITED", "PID_REUSED"},
    }


def _normalise_process_identity(value: Mapping[str, Any], label: str) -> dict[str, Any]:
    return {
        "pid": _positive_int(value.get("pid"), f"{label} pid"),
        "fingerprint": _nonempty_string(
            value.get("fingerprint"), f"{label} fingerprint"
        ),
    }


def _normalise_terminal(value: Mapping[str, Any]) -> dict[str, Any]:
    window_id = value.get("window_id")
    if isinstance(window_id, bool) or not isinstance(window_id, int) or window_id <= 0:
        raise LifecycleError("terminal window_id must be a positive integer")
    allowed: list[dict[str, Any]] = []
    for index, item in enumerate(value.get("allowed_tty_processes") or []):
        if not isinstance(item, Mapping):
            raise LifecycleError(
                f"terminal allowed_tty_processes[{index}] must be an object"
            )
        allowed.append(_normalise_process_identity(item, f"allowed process {index}"))
    return {
        "window_id": window_id,
        "tty": _nonempty_string(value.get("tty"), "terminal tty"),
        "title": _nonempty_string(value.get("title"), "terminal title"),
        "tui": _normalise_process_identity(value.get("tui") or {}, "terminal tui"),
        "allowed_tty_processes": allowed,
    }


def _normalise_evidence(
    evidence: Sequence[Mapping[str, Any]],
    *,
    evidence_root: str | Path | None,
) -> list[dict[str, Any]]:
    normalised: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(evidence):
        if not isinstance(item, Mapping):
            raise LifecycleError(f"evidence[{index}] must be an object")
        path = Path(_nonempty_string(item.get("path"), f"evidence[{index}].path"))
        if not path.is_absolute():
            raise LifecycleError(f"evidence[{index}].path must be absolute")
        resolved = path.resolve(strict=False)
        if evidence_root is not None:
            _safe_child(Path(evidence_root), resolved, f"evidence[{index}].path")
        if not resolved.is_file():
            raise LifecycleError(f"evidence[{index}] does not exist: {resolved}")
        key = str(resolved)
        if key in seen:
            raise LifecycleError(f"duplicate evidence path: {resolved}")
        seen.add(key)
        expected = _nonempty_string(item.get("sha256"), f"evidence[{index}].sha256")
        actual = sha256_file(resolved)
        if actual != expected:
            raise LifecycleError(f"evidence[{index}] digest mismatch")
        normalised.append(
            {
                "path": key,
                "sha256": actual,
                "size_bytes": resolved.stat().st_size,
            }
        )
    return normalised


def make_checkpoint(
    *,
    task_id: str,
    attempt: int,
    status: str,
    result_status: str,
    result_path: str,
    result_sha256: str | None,
    evidence: Sequence[Mapping[str, Any]],
    session: Mapping[str, Any],
    terminal: Mapping[str, Any],
    next_work: bool,
    reservation_id: str | None,
    evidence_root: str | Path | None = None,
    created_at: str | None = None,
) -> dict[str, Any]:
    """Build the durable checkpoint shape required before terminal close."""

    task_id = _nonempty_string(task_id, "task_id")
    attempt = _positive_int(attempt, "attempt")
    status = _nonempty_string(status, "status")
    result_status = _nonempty_string(result_status, "result_status")
    result_path_value = Path(_nonempty_string(result_path, "result_path"))
    if not result_path_value.is_absolute():
        raise LifecycleError("result_path must be absolute")
    result_digest = result_sha256
    thread_id = session.get("thread_id")
    turn_id = session.get("turn_id")
    if status != "STOPPED":
        result_digest = _nonempty_string(result_digest, "result_sha256")
        thread_id = _nonempty_string(thread_id, "session thread_id")
        turn_id = _nonempty_string(turn_id, "session turn_id")
        reservation_id = _nonempty_string(reservation_id, "reservation_id")
    terminal_value = _normalise_terminal(terminal)
    normalised_evidence = _normalise_evidence(evidence, evidence_root=evidence_root)
    if not isinstance(next_work, bool):
        raise LifecycleError("next_work must be a boolean")

    if status == "ACCEPTED" and not next_work:
        if result_status != "READY_FOR_REVIEW":
            raise LifecycleError(
                "accepted no-next-work checkpoint requires READY_FOR_REVIEW result"
            )
        result_path_value, result_digest = _regular_file_digest(
            result_path_value,
            result_digest,
            "result_path",
        )
        if not normalised_evidence:
            raise LifecycleError(
                "accepted no-next-work checkpoint requires evidence"
            )
        if not thread_id or not turn_id:
            raise LifecycleError(
                "accepted no-next-work checkpoint requires session identity first"
            )

    checkpoint: dict[str, Any] = {
        "schema_version": CHECKPOINT_SCHEMA_VERSION,
        "task_id": task_id,
        "attempt": attempt,
        "status": status,
        "result_status": result_status,
        "result_path": str(result_path_value.resolve(strict=False)),
        "result_sha256": result_digest,
        "evidence": normalised_evidence,
        "session": {"thread_id": thread_id, "turn_id": turn_id},
        "terminal": terminal_value,
        "next_work": next_work,
        "reservation": {
            "reservation_id": reservation_id,
            "owner_task_id": task_id,
            "state": "reserved",
        },
        "created_at": created_at or _utc_now(),
    }
    checkpoint["checkpoint_id"] = sha256_bytes(canonical_json_bytes(checkpoint))
    return checkpoint


def validate_checkpoint(checkpoint: Mapping[str, Any]) -> None:
    if checkpoint.get("schema_version") != CHECKPOINT_SCHEMA_VERSION:
        raise LifecycleError("unsupported checkpoint schema_version")
    for field in (
        "checkpoint_id",
        "task_id",
        "status",
        "created_at",
    ):
        _nonempty_string(checkpoint.get(field), field)
    _positive_int(checkpoint.get("attempt"), "attempt")
    _normalise_terminal(checkpoint.get("terminal") or {})
    session = checkpoint.get("session")
    if not isinstance(session, Mapping):
        raise LifecycleError("session must be an object")
    if checkpoint["status"] != "STOPPED":
        _nonempty_string(checkpoint.get("result_sha256"), "result_sha256")
        _nonempty_string(session.get("thread_id"), "session thread_id")
        _nonempty_string(session.get("turn_id"), "session turn_id")
    if not isinstance(checkpoint.get("next_work"), bool):
        raise LifecycleError("next_work must be a boolean")
    reservation = checkpoint.get("reservation")
    if not isinstance(reservation, Mapping):
        raise LifecycleError("reservation must be an object")
    if reservation.get("owner_task_id") != checkpoint.get("task_id"):
        raise LifecycleError("reservation owner does not match checkpoint task")
    if checkpoint["status"] != "STOPPED":
        _nonempty_string(reservation.get("reservation_id"), "reservation_id")
    evidence = checkpoint.get("evidence")
    if not isinstance(evidence, list):
        raise LifecycleError("evidence must be a list")
    evidence_paths: set[str] = set()
    for index, item in enumerate(evidence):
        if not isinstance(item, Mapping):
            raise LifecycleError(f"evidence[{index}] must be an object")
        path_value = Path(_nonempty_string(item.get("path"), f"evidence[{index}].path"))
        if not path_value.is_absolute():
            raise LifecycleError(f"evidence[{index}].path must be absolute")
        resolved = path_value.resolve(strict=False)
        if not resolved.is_file():
            raise LifecycleError(f"evidence[{index}] does not exist: {resolved}")
        if str(resolved) in evidence_paths:
            raise LifecycleError(f"duplicate evidence path: {resolved}")
        evidence_paths.add(str(resolved))
        digest = _nonempty_string(item.get("sha256"), f"evidence[{index}].sha256")
        if sha256_file(resolved) != digest:
            raise LifecycleError(f"evidence[{index}] digest mismatch")
    if checkpoint["status"] == "ACCEPTED" and checkpoint.get("next_work") is False:
        if checkpoint.get("result_status") != "READY_FOR_REVIEW":
            raise LifecycleError(
                "accepted no-next-work checkpoint requires READY_FOR_REVIEW result"
            )
        _regular_file_digest(
            checkpoint.get("result_path"),
            checkpoint.get("result_sha256"),
            "result_path",
        )
        if not evidence:
            raise LifecycleError(
                "accepted no-next-work checkpoint requires evidence"
            )
    without_id = dict(checkpoint)
    checkpoint_id = without_id.pop("checkpoint_id")
    expected = sha256_bytes(canonical_json_bytes(without_id))
    if checkpoint_id != expected:
        raise LifecycleError("checkpoint_id does not match checkpoint content")


def write_checkpoint_atomic(
    path: str | Path,
    checkpoint: Mapping[str, Any],
    *,
    root: str | Path | None = None,
) -> dict[str, Any]:
    validate_checkpoint(checkpoint)
    digest = atomic_write_json(path, checkpoint, root=root)
    return {
        "path": str(Path(path).expanduser().resolve(strict=False)),
        "sha256": digest,
        "checkpoint_id": checkpoint["checkpoint_id"],
        "durable": True,
    }


def checkpoint_with_terminal_result(
    checkpoint: Mapping[str, Any],
    *,
    state: str,
    reason: str = "",
) -> dict[str, Any]:
    """Return a checkpoint carrying an idempotent Terminal close receipt."""

    if state not in {"CLOSED", "SKIPPED"}:
        raise LifecycleError("terminal result state must be CLOSED or SKIPPED")
    validate_checkpoint(checkpoint)
    updated = json.loads(json.dumps(checkpoint))
    previous_id = updated.pop("checkpoint_id")
    updated["terminal_close"] = {
        "state": state,
        "reason": str(reason)[:500],
        "recorded_at": _utc_now(),
        "checkpoint_id_before": previous_id,
    }
    updated["checkpoint_id"] = sha256_bytes(canonical_json_bytes(updated))
    validate_checkpoint(updated)
    return updated


def checkpoint_is_durable(
    checkpoint: Mapping[str, Any],
    durability: Mapping[str, Any] | None,
) -> bool:
    if not isinstance(durability, Mapping) or durability.get("durable") is not True:
        return False
    path_value = durability.get("path")
    digest = durability.get("sha256")
    if not isinstance(path_value, str) or not isinstance(digest, str):
        return False
    if durability.get("checkpoint_id") != checkpoint.get("checkpoint_id"):
        return False
    path = Path(path_value)
    return path.is_file() and sha256_file(path) == digest


def _terminal_identity_matches(
    recorded: Mapping[str, Any],
    observed: Mapping[str, Any],
) -> bool:
    return all(
        observed.get(field) == recorded.get(field)
        for field in ("window_id", "tty", "title")
    )


def _terminal_window_tty_matches(
    recorded: Mapping[str, Any],
    observed: Mapping[str, Any],
    *,
    corrected_window_id: int | None = None,
    correction: Mapping[str, Any] | None = None,
) -> bool:
    if observed.get("tty") != recorded.get("tty"):
        return False
    if observed.get("window_id") == recorded.get("window_id"):
        return True
    if (
        not isinstance(corrected_window_id, int)
        or observed.get("window_id") != corrected_window_id
        or not isinstance(correction, Mapping)
    ):
        return False
    return bool(
        correction.get("reason") == "unique_tty_window_scan"
        and correction.get("candidate_count") == 1
        and correction.get("corrected_window_id") == corrected_window_id
        and correction.get("original_tty") == recorded.get("tty")
        and correction.get("observed_tty") == observed.get("tty")
        and correction.get("owned_processes_stopped") is True
    )


def _verified_task_title_association(
    title: Any,
    task_id: str,
) -> bool:
    if not isinstance(title, str) or not title:
        return False
    first = title.find(task_id)
    if first < 0 or title.find(task_id, first + len(task_id)) >= 0:
        return False
    before = title[first - 1] if first > 0 else ""
    after_index = first + len(task_id)
    after = title[after_index] if after_index < len(title) else ""
    boundary = lambda value: not value or not (
        value.isalnum() or value in {"_", "-"}
    )
    return boundary(before) and boundary(after)


def _tty_guard(
    terminal: Mapping[str, Any],
    tty_processes: Sequence[Mapping[str, Any]],
    *,
    probe_complete: bool,
    require_exact_original_set: bool = False,
) -> tuple[bool, str]:
    if not probe_complete:
        return False, "tty process probe is incomplete"
    for index, item in enumerate(tty_processes):
        if not isinstance(item, Mapping):
            return False, f"tty process {index} is malformed"
        if item.get("tty") != terminal["tty"]:
            return False, "a process observation used the wrong TTY"
    normalised = [
        _normalise_process_identity(item, f"tty process {index}")
        for index, item in enumerate(tty_processes)
    ]
    observed = {
        (item["pid"], fingerprint_key(item["fingerprint"]))
        for item in normalised
    }
    allowed = {
        (item["pid"], fingerprint_key(item["fingerprint"]))
        for item in terminal["allowed_tty_processes"]
    }
    if require_exact_original_set:
        if not allowed:
            return False, "title rewrite has no original shell process receipt"
        if observed != allowed:
            if observed - allowed:
                return False, "title rewrite observed an unrelated TTY process"
            return False, "title rewrite changed or lost an original shell process"
        return True, "original shell process identities are exactly unchanged"
    tui = (terminal["tui"]["pid"], fingerprint_key(terminal["tui"]["fingerprint"]))
    for item in normalised:
        identity = (item["pid"], fingerprint_key(item["fingerprint"]))
        if identity == tui:
            return False, "recorded TUI process still owns the TTY"
        if identity not in allowed:
            return False, (
                f"unrelated process {item['pid']} is using recorded TTY "
                f"{terminal['tty']}"
            )
    return True, "no unowned process uses the recorded TTY"


def plan_exact_tab_close(
    checkpoint: Mapping[str, Any],
    *,
    durability: Mapping[str, Any] | None,
    current_tui: Mapping[str, Any] | None,
    process_probe_complete: bool = True,
    tty_processes: Sequence[Mapping[str, Any]] = (),
    tty_probe_complete: bool = True,
    terminal_observation: Mapping[str, Any] | None = None,
    owned_processes_stopped: bool = True,
    corrected_window_id: int | None = None,
    window_id_correction: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Return a side-effect-free exact-tab close decision.

    A close requires a durable accepted or explicit-stop checkpoint, no next work,
    exact process exit or PID reuse, exact Terminal identity, and a clean
    TTY containing only explicitly recorded residual processes.
    """

    validate_checkpoint(checkpoint)
    status = checkpoint["status"]
    if status in TERMINAL_PRESERVATION_STATUSES:
        return {
            "action": "PRESERVE",
            "ready": False,
            "reason": f"terminal is preserved for {status}",
        }
    if status not in TERMINAL_CLOSE_STATUSES:
        return {
            "action": "PRESERVE",
            "ready": False,
            "reason": f"terminal close is not allowed for {status}",
        }
    if checkpoint.get("next_work") is True:
        return {
            "action": "PRESERVE",
            "ready": False,
            "reason": "checkpoint has next work",
        }
    if not checkpoint_is_durable(checkpoint, durability):
        return {
            "action": "SUPPRESS",
            "ready": False,
            "reason": "durable checkpoint with evidence and session was not proven",
        }

    terminal = _normalise_terminal(checkpoint["terminal"])
    process = process_ownership_state(
        {
            "pid": terminal["tui"]["pid"],
            "fingerprint": terminal["tui"]["fingerprint"],
        },
        current_tui,
        probe_complete=process_probe_complete,
    )
    if process["state"] == "OWNED":
        return {
            "action": "SUPPRESS",
            "ready": False,
            "reason": "recorded TUI process is still live",
            "process": process,
        }
    if process["state"] == "UNKNOWN":
        return {
            "action": "SUPPRESS",
            "ready": False,
            "reason": "recorded TUI process ownership or exit is uncertain",
            "process": process,
        }
    if owned_processes_stopped is not True:
        return {
            "action": "SUPPRESS",
            "ready": False,
            "reason": "owned server/TUI exit is not proven",
            "process": process,
        }

    if terminal_observation is None:
        return {
            "action": "SUPPRESS",
            "ready": False,
            "reason": "Terminal identity probe is missing",
            "process": process,
        }
    terminal_state = terminal_observation.get("state")
    if terminal_state == "ABSENT":
        close_receipt = checkpoint.get("terminal_close")
        if isinstance(close_receipt, Mapping) and close_receipt.get("state") == "CLOSED":
            return {
                "action": "ALREADY_CLOSED",
                "ready": False,
                "reason": "exact Terminal tab is already absent",
                "process": process,
            }
        return {
            "action": "SUPPRESS",
            "ready": False,
            "reason": "Terminal tab disappeared without a recorded close receipt",
            "process": process,
        }
    if terminal_state != "PRESENT":
        return {
            "action": "SUPPRESS",
            "ready": False,
            "reason": "Terminal identity is uncertain",
            "process": process,
        }
    if not _terminal_window_tty_matches(
        terminal,
        terminal_observation,
        corrected_window_id=corrected_window_id,
        correction=window_id_correction,
    ):
        return {
            "action": "SUPPRESS",
            "ready": False,
            "reason": "Terminal window ID or TTY does not match the checkpoint",
            "process": process,
        }
    observed_title = terminal_observation.get("title")
    if observed_title == terminal["title"]:
        title_association = "exact-original"
    elif _verified_task_title_association(observed_title, checkpoint["task_id"]):
        title_association = "task-tag-boundary"
    else:
        return {
            "action": "SUPPRESS",
            "ready": False,
            "reason": "Terminal title has no durable task association",
            "process": process,
        }
    if terminal_observation.get("busy") is not False:
        return {
            "action": "SUPPRESS",
            "ready": False,
            "reason": "Terminal tab is busy or its idle state is uncertain",
            "process": process,
        }
    tty_ready, tty_reason = _tty_guard(
        terminal,
        tty_processes,
        probe_complete=tty_probe_complete,
        require_exact_original_set=title_association == "task-tag-boundary",
    )
    if not tty_ready:
        return {
            "action": "SUPPRESS",
            "ready": False,
            "reason": tty_reason,
            "process": process,
        }
    return {
        "action": "CLOSE",
        "ready": True,
        "reason": "exact process exit and exact Terminal identity are proven",
        "process": process,
        "window_id": terminal_observation.get("window_id"),
        "tty": terminal["tty"],
        "title": observed_title,
        "original_title": terminal["title"],
        "title_association": title_association,
        "close_token": checkpoint["checkpoint_id"],
    }


def exact_tab_close_argv(
    script_path: str | Path,
    checkpoint: Mapping[str, Any],
    *,
    expected_title: str | None = None,
    expected_window_id: int | None = None,
) -> list[str]:
    validate_checkpoint(checkpoint)
    terminal = _normalise_terminal(checkpoint["terminal"])
    script = Path(script_path).expanduser().resolve(strict=False)
    if not script.is_file():
        raise LifecycleError(f"Terminal close AppleScript is missing: {script}")
    return [
        "/usr/bin/osascript",
        str(script),
        str(expected_window_id or terminal["window_id"]),
        terminal["tty"],
        expected_title or terminal["title"],
        checkpoint["checkpoint_id"],
    ]


def parse_tab_close_output(stdout: str) -> dict[str, Any]:
    fields = stdout.strip().split("|")
    if not fields or fields[0] not in {"CLOSED", "SKIPPED"}:
        raise LifecycleError("Terminal close returned an invalid receipt")
    return {
        "state": fields[0],
        "reason": fields[1] if len(fields) > 1 else "",
        "raw": stdout.strip(),
    }


def run_exact_tab_close(
    script_path: str | Path,
    checkpoint: Mapping[str, Any],
    *,
    durability: Mapping[str, Any] | None,
    current_tui: Mapping[str, Any] | None,
    process_probe_complete: bool = True,
    tty_processes: Sequence[Mapping[str, Any]] = (),
    tty_probe_complete: bool = True,
    terminal_observation: Mapping[str, Any] | None = None,
    owned_processes_stopped: bool = True,
    expected_title: str | None = None,
    corrected_window_id: int | None = None,
    window_id_correction: Mapping[str, Any] | None = None,
    apply: bool = False,
    before_close: Any = None,
    runner: Any = subprocess.run,
) -> dict[str, Any]:
    """Optionally execute the exact-tab close script. Dry-run is the default."""

    decision = plan_exact_tab_close(
        checkpoint,
        durability=durability,
        current_tui=current_tui,
        process_probe_complete=process_probe_complete,
        tty_processes=tty_processes,
        tty_probe_complete=tty_probe_complete,
        terminal_observation=terminal_observation,
        owned_processes_stopped=owned_processes_stopped,
        corrected_window_id=corrected_window_id,
        window_id_correction=window_id_correction,
    )
    if not decision["ready"]:
        return {**decision, "executed": False}
    argv = exact_tab_close_argv(
        script_path,
        checkpoint,
        expected_title=expected_title,
        expected_window_id=corrected_window_id,
    )
    if not apply:
        return {**decision, "executed": False, "argv": argv}
    if before_close is not None and not before_close(decision):
        return {**decision, "executed": False, "state": "SKIPPED", "reason": "TTY reset was not proven"}
    completed = runner(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=20,
        check=False,
    )
    if completed.returncode != 0:
        return {
            **decision,
            "executed": True,
            "state": "FAILED",
            "reason": "Terminal close AppleScript failed",
        }
    receipt = parse_tab_close_output(completed.stdout)
    if receipt["state"] == "CLOSED" and receipt["raw"] != (
        f"CLOSED|window={decision['window_id']}|tty={decision['tty']}|token={decision['close_token']}"
    ):
        receipt = {"state": "FAILED", "reason": "Terminal close receipt identity mismatch"}

    return {**decision, "executed": True, **receipt}


@dataclass(frozen=True)
class OwnedArtifact:
    """One explicitly enumerated cleanup target owned by a task."""

    path: str
    owner_task_id: str
    artifact_id: str
    recursive: bool = False


def plan_owned_cleanup(
    root: str | Path,
    task_id: str,
    artifacts: Iterable[OwnedArtifact | Mapping[str, Any]],
) -> dict[str, Any]:
    """Validate an explicit cleanup list without deleting anything."""

    root_path = Path(root).expanduser().resolve(strict=False)
    task_id = _nonempty_string(task_id, "task_id")
    allowed: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, artifact in enumerate(artifacts):
        if isinstance(artifact, OwnedArtifact):
            item = {
                "path": artifact.path,
                "owner_task_id": artifact.owner_task_id,
                "artifact_id": artifact.artifact_id,
                "recursive": artifact.recursive,
            }
        elif isinstance(artifact, Mapping):
            item = dict(artifact)
        else:
            rejected.append(
                {"index": index, "path": None, "reason": "artifact must be an object"}
            )
            continue
        path_value = item.get("path")
        owner = item.get("owner_task_id")
        artifact_id = item.get("artifact_id")
        if owner != task_id:
            rejected.append(
                {
                    "index": index,
                    "path": path_value,
                    "reason": "artifact owner does not match task",
                }
            )
            continue
        if not isinstance(artifact_id, str) or not artifact_id.strip():
            rejected.append(
                {"index": index, "path": path_value, "reason": "missing artifact_id"}
            )
            continue
        if not isinstance(path_value, str) or not path_value:
            rejected.append(
                {"index": index, "path": path_value, "reason": "missing path"}
            )
            continue
        try:
            lexical, _canonical_parent = _cleanup_target(
                root_path,
                task_id,
                path_value,
            )
        except LifecycleError as exc:
            rejected.append(
                {"index": index, "path": path_value, "reason": str(exc)}
            )
            continue
        if str(lexical) in seen:
            rejected.append(
                {"index": index, "path": str(lexical), "reason": "duplicate path"}
            )
            continue
        seen.add(str(lexical))
        allowed.append(
            {
                "index": index,
                "path": str(lexical),
                "owner_task_id": task_id,
                "artifact_id": artifact_id.strip(),
                "recursive": item.get("recursive") is True,
                "leaf": _leaf_identity(lexical),
            }
        )
    plan = {
        "schema_version": 1,
        "root": str(root_path),
        "task_id": task_id,
        "allowed": allowed,
        "rejected": rejected,
    }
    plan["plan_id"] = sha256_bytes(canonical_json_bytes(plan))
    return plan


def validate_cleanup_plan(plan: Mapping[str, Any]) -> None:
    if plan.get("schema_version") != 1:
        raise LifecycleError("unsupported cleanup plan schema_version")
    root = Path(_nonempty_string(plan.get("root"), "cleanup plan root")).resolve(
        strict=False
    )
    task_id = _nonempty_string(plan.get("task_id"), "cleanup plan task_id")
    allowed = plan.get("allowed")
    rejected = plan.get("rejected")
    if not isinstance(allowed, list) or not isinstance(rejected, list):
        raise LifecycleError("cleanup plan allowed/rejected must be lists")
    seen: set[str] = set()
    for item in allowed:
        if not isinstance(item, Mapping) or item.get("owner_task_id") != task_id:
            raise LifecycleError("cleanup plan contains a foreign artifact")
        lexical = _planned_cleanup_path(
            root,
            task_id,
            item.get("path"),
        )
        if str(lexical) in seen:
            raise LifecycleError("cleanup plan contains a duplicate target")
        seen.add(str(lexical))
        leaf = item.get("leaf")
        if not isinstance(leaf, Mapping) or leaf.get("kind") not in {
            "ABSENT",
            "SYMLINK",
            "FILE",
            "DIRECTORY",
            "OTHER",
        }:
            raise LifecycleError("cleanup plan target has no valid leaf identity")
    expected = sha256_bytes(
        canonical_json_bytes(
            {
                "schema_version": plan["schema_version"],
                "root": plan["root"],
                "task_id": plan["task_id"],
                "allowed": allowed,
                "rejected": rejected,
            }
        )
    )
    if plan.get("plan_id") != expected:
        raise LifecycleError("cleanup plan_id does not match plan content")


def execute_cleanup_plan(
    plan: Mapping[str, Any],
    *,
    apply: bool = False,
) -> dict[str, Any]:
    """Apply a previously validated plan; refuses if any target was rejected."""

    validate_cleanup_plan(plan)
    if plan.get("rejected"):
        return {
            "schema_version": 1,
            "task_id": plan.get("task_id"),
            "proven": False,
            "applied": False,
            "reason": "cleanup plan contains rejected targets",
            "results": [],
        }
    root = Path(str(plan.get("root") or "")).resolve(strict=False)
    task_id = _nonempty_string(plan.get("task_id"), "task_id")
    results: list[dict[str, Any]] = []
    for item in plan.get("allowed") or []:
        if not isinstance(item, Mapping) or item.get("owner_task_id") != task_id:
            results.append({"path": None, "state": "REJECTED"})
            continue
        try:
            path, _canonical_parent = _cleanup_target(
                root,
                task_id,
                item.get("path"),
            )
        except LifecycleError as exc:
            results.append(
                {
                    "path": item.get("path"),
                    "owner_task_id": task_id,
                    "artifact_id": item.get("artifact_id"),
                    "state": "REPLACED",
                    "reason": str(exc),
                }
            )
            continue
        current = _leaf_identity(path)
        expected = item.get("leaf")
        if current["kind"] == "ABSENT":
            results.append(
                {
                    "path": str(path),
                    "owner_task_id": task_id,
                    "artifact_id": item.get("artifact_id"),
                    "state": "ALREADY_ABSENT",
                }
            )
            continue
        if current != expected:
            results.append(
                {
                    "path": str(path),
                    "owner_task_id": task_id,
                    "artifact_id": item.get("artifact_id"),
                    "state": "REPLACED",
                    "expected_kind": (expected or {}).get("kind"),
                    "current_kind": current.get("kind"),
                }
            )
            continue
        if not apply:
            results.append(
                {
                    "path": str(path),
                    "owner_task_id": task_id,
                    "artifact_id": item.get("artifact_id"),
                    "state": "WOULD_REMOVE",
                }
            )
            continue
        try:
            if current["kind"] in {"SYMLINK", "FILE"}:
                path.unlink()
                state = "REMOVED"
            elif current["kind"] == "DIRECTORY" and item.get("recursive") is True:
                shutil.rmtree(path)
                state = "REMOVED"
            elif current["kind"] == "DIRECTORY":
                path.rmdir()
                state = "REMOVED"
            else:
                state = "UNSUPPORTED"
        except OSError as exc:
            results.append(
                {
                    "path": str(path),
                    "owner_task_id": task_id,
                    "artifact_id": item.get("artifact_id"),
                    "state": "FAILED",
                    "error": type(exc).__name__,
                }
            )
            continue
        results.append(
            {
                "path": str(path),
                "owner_task_id": task_id,
                "artifact_id": item.get("artifact_id"),
                "state": state,
            }
        )
    success_states = {"REMOVED", "ALREADY_ABSENT"}
    proven = bool(
        apply
        and plan.get("allowed")
        and len(results) == len(plan["allowed"])
        and all(result.get("state") in success_states for result in results)
    )
    return {
        "schema_version": 1,
        "task_id": task_id,
        "plan_id": plan.get("plan_id"),
        "proven": proven,
        "applied": apply,
        "reason": "all enumerated task-owned artifacts were safely removed"
        if proven
        else "cleanup proof is incomplete",
        "results": results,
    }


def reservation_release_allowed(
    *,
    task_id: str,
    status: str,
    terminal_closed: bool,
    cleanup_receipt: Mapping[str, Any] | None,
) -> bool:
    """Reservations survive until STOPPED and proven task-owned cleanup."""

    return bool(
        status == "STOPPED"
        and terminal_closed is True
        and isinstance(cleanup_receipt, Mapping)
        and cleanup_receipt.get("schema_version") == 1
        and cleanup_receipt.get("task_id") == task_id
        and cleanup_receipt.get("proven") is True
        and cleanup_receipt.get("applied") is True
        and isinstance(cleanup_receipt.get("plan_id"), str)
        and bool(cleanup_receipt.get("plan_id"))
        and isinstance(cleanup_receipt.get("results"), list)
        and bool(cleanup_receipt.get("results"))
        and all(
            isinstance(result, Mapping)
            and result.get("owner_task_id") == task_id
            and result.get("state") in {"REMOVED", "ALREADY_ABSENT"}
            for result in cleanup_receipt.get("results", [])
        )
    )


def wait_owner_release_decision(
    *,
    task_id: str,
    attempt: int,
    owner_event: Mapping[str, Any] | None,
    checkpoint: Mapping[str, Any] | None,
    reservation: Mapping[str, Any] | None,
    process_exit: Mapping[str, Any] | None,
    recorded_identities: Sequence[Mapping[str, Any]],
    cleanup_receipt: Mapping[str, Any] | None,
    mandatory_exposures: Sequence[str] = (),
) -> dict[str, Any]:
    """Decide whether an already-stopped Host Worker may return its lease.

    This path is deliberately narrower than accepted/stopped lifecycle cleanup:
    the durable owner question and checkpoint must still match the exact task
    attempt, every recorded Host process identity must be proven exited, and no
    mandatory workload, service, VM, native or transaction exposure may remain.
    Heartbeat/TTL data is intentionally not accepted as release proof.
    """

    blockers: list[str] = []
    event = owner_event if isinstance(owner_event, Mapping) else {}
    durable_checkpoint = checkpoint if isinstance(checkpoint, Mapping) else {}
    active_reservation = reservation if isinstance(reservation, Mapping) else {}
    exit_receipt = process_exit if isinstance(process_exit, Mapping) else {}
    cleanup = cleanup_receipt if isinstance(cleanup_receipt, Mapping) else {}

    if not isinstance(task_id, str) or not task_id:
        blockers.append("task_identity_missing")
    if not isinstance(attempt, int) or isinstance(attempt, bool) or attempt < 1:
        blockers.append("attempt_identity_invalid")

    delivery = event.get("delivery")
    delivery_state = delivery.get("state") if isinstance(delivery, Mapping) else None
    question = event.get("question")
    if (
        event.get("type") != "NEEDS_INPUT"
        or event.get("task_id") != task_id
        or event.get("attempt") != attempt
        or delivery_state in {"acknowledged", "retired"}
        or not isinstance(event.get("event_id"), str)
        or not event.get("event_id")
        or not isinstance(event.get("result_sha256"), str)
        or not event.get("result_sha256")
        or not isinstance(question, Mapping)
        or not isinstance(question.get("question_id"), str)
        or not question.get("question_id")
        or not isinstance(question.get("checkpoint"), str)
        or not question.get("checkpoint")
    ):
        blockers.append("owner_event_identity_or_checkpoint_missing")

    try:
        validate_checkpoint(durable_checkpoint)
    except (LifecycleError, OSError, ValueError):
        blockers.append("owner_checkpoint_not_durable_or_invalid")
    else:
        session = durable_checkpoint.get("session") or {}
        if (
            durable_checkpoint.get("status") != "WAIT_OWNER"
            or durable_checkpoint.get("result_status") != "NEEDS_INPUT"
            or durable_checkpoint.get("task_id") != task_id
            or durable_checkpoint.get("attempt") != attempt
            or durable_checkpoint.get("next_work") is not True
            or durable_checkpoint.get("result_sha256") != event.get("result_sha256")
            or session.get("thread_id") != event.get("thread_id")
            or session.get("turn_id") != event.get("turn_id")
        ):
            blockers.append("owner_checkpoint_does_not_match_event")

    reservation_id = active_reservation.get("reservation_id")
    if (
        not isinstance(reservation_id, str)
        or not reservation_id
        or active_reservation.get("state") not in {"reserved", "launched"}
        or active_reservation.get("task_id") != task_id
        or active_reservation.get("attempt") != attempt
        or durable_checkpoint.get("reservation", {}).get("reservation_id")
        != reservation_id
    ):
        blockers.append("reservation_identity_does_not_match")

    if exit_receipt.get("probe_complete") is not True:
        blockers.append("process_exit_probe_incomplete")
    if exit_receipt.get("stopped") is not True:
        blockers.append("recorded_process_still_live_or_unknown")

    recorded: set[tuple[int, str]] = set()
    for item in recorded_identities:
        if not isinstance(item, Mapping):
            blockers.append("recorded_process_identity_invalid")
            continue
        pid = item.get("pid")
        fingerprint = item.get("fingerprint")
        if (
            not isinstance(pid, int)
            or isinstance(pid, bool)
            or pid < 1
            or not isinstance(fingerprint, str)
            or not fingerprint
        ):
            blockers.append("recorded_process_identity_invalid")
            continue
        recorded.add((pid, fingerprint))
    if not recorded:
        blockers.append("recorded_process_identity_missing")

    exited: set[tuple[int, str]] = set()
    processes = exit_receipt.get("processes")
    if not isinstance(processes, list) or not processes:
        blockers.append("process_exit_identities_missing")
    else:
        for item in processes:
            if not isinstance(item, Mapping):
                blockers.append("process_exit_identity_invalid")
                continue
            pid = item.get("recorded_pid", item.get("pid"))
            fingerprint = item.get(
                "recorded_fingerprint",
                item.get("fingerprint"),
            )
            if (
                not isinstance(pid, int)
                or isinstance(pid, bool)
                or pid < 1
                or not isinstance(fingerprint, str)
                or not fingerprint
            ):
                blockers.append("process_exit_identity_invalid")
                continue
            if (
                item.get("probe_complete") is not True
                or item.get("owned") is True
                or item.get("state") not in {"EXITED", "PID_REUSED"}
            ):
                blockers.append("process_exit_not_proven_for_recorded_identity")
                continue
            exited.add((pid, fingerprint))
    if recorded and not recorded.issubset(exited):
        blockers.append("recorded_process_exit_identity_mismatch")

    if (
        not isinstance(cleanup.get("plan_id"), str)
        or not cleanup.get("plan_id")
        or cleanup.get("schema_version") != 1
        or cleanup.get("task_id") != task_id
        or cleanup.get("proven") is not True
        or cleanup.get("applied") is not True
        or not isinstance(cleanup.get("results"), list)
    ):
        blockers.append("cleanup_not_proven")
    else:
        results = cleanup["results"]
        if results:
            if not all(
                isinstance(result, Mapping)
                and result.get("owner_task_id") == task_id
                and result.get("state") in {"REMOVED", "ALREADY_ABSENT"}
                for result in results
            ):
                blockers.append("cleanup_artifact_identity_mismatch")
        elif cleanup.get("declaration") != "explicit-empty":
            blockers.append("cleanup_has_no_scoped_artifact_proof")

    exposures = [
        str(item)
        for item in mandatory_exposures
        if isinstance(item, str) and item
    ]
    if exposures:
        blockers.append("mandatory_exposure_still_active:" + ",".join(sorted(exposures)))

    unique_blockers = list(dict.fromkeys(blockers))
    return {
        "schema_version": 1,
        "task_id": task_id,
        "attempt": attempt,
        "reservation_id": reservation_id if isinstance(reservation_id, str) else None,
        "allowed": not unique_blockers,
        "reason": (
            "exact stopped Host Worker, durable owner question/checkpoint, "
            "scoped cleanup and no mandatory exposure"
            if not unique_blockers
            else "lease retained pending exact release proof"
        ),
        "blockers": unique_blockers,
        "proof": {
            "event_id": event.get("event_id"),
            "question_id": (
                question.get("question_id")
                if isinstance(question, Mapping)
                else None
            ),
            "checkpoint_id": durable_checkpoint.get("checkpoint_id"),
            "recorded_processes": [
                {"pid": pid, "fingerprint": fingerprint}
                for pid, fingerprint in sorted(recorded)
            ],
            "cleanup_plan_id": cleanup.get("plan_id"),
            "mandatory_exposures": exposures,
        },
    }


def _catalog_entry(
    catalog: Mapping[str, Any] | Sequence[Mapping[str, Any]],
    model_slug: str,
) -> Mapping[str, Any]:
    if isinstance(catalog, Mapping):
        models = catalog.get("models")
    else:
        models = catalog
    if not isinstance(models, Sequence) or isinstance(models, (str, bytes)):
        raise LifecycleError("catalog must contain a models list")
    for model in models:
        if isinstance(model, Mapping) and model.get("slug") == model_slug:
            return model
    raise LifecycleError(f"catalog has no model {model_slug}")


def _limit_candidate(
    source: str,
    value: Any,
    *,
    detail: str | None = None,
) -> dict[str, Any] | None:
    if value is None:
        return None
    number = _positive_int(value, source)
    result = {"source": source, "value": number}
    if detail is not None:
        result["detail"] = detail
    return result


def _minimum_candidate(
    candidates: Iterable[dict[str, Any] | None],
) -> tuple[int, list[dict[str, Any]]]:
    values = [candidate for candidate in candidates if candidate is not None]
    if not values:
        raise LifecycleError("no positive limit candidate was supplied")
    minimum = min(item["value"] for item in values)
    for item in values:
        item["selected"] = item["value"] == minimum
    return minimum, values


def _percentage_floor(value: int, percent: Any) -> int:
    try:
        fraction = Decimal(str(percent))
    except (InvalidOperation, ValueError) as exc:
        raise LifecycleError("effective context percentage is invalid") from exc
    if fraction <= 0 or fraction > 100:
        raise LifecycleError("effective context percentage must be within (0, 100]")
    return int(Decimal(value) * fraction / Decimal(100))


def _threshold(value: int, percent: int) -> int:
    return math.ceil(value * percent / 100)


def resolve_context_policy(
    model_slug: str,
    catalog: Mapping[str, Any] | Sequence[Mapping[str, Any]],
    *,
    provider_limits: Mapping[str, Any] | None = None,
    overrides: Mapping[str, Any] | None = None,
    cli_limits: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Choose the minimum provider, catalog, override, and CLI effective limits.

    All values are configuration limits, not token usage.  A live conversation
    still needs an explicit exact or estimated telemetry sample.
    """

    model_slug = _nonempty_string(model_slug, "model_slug")
    entry = _catalog_entry(catalog, model_slug)
    provider = dict(DEEPSEEK_PROVIDER_LIMITS.get(model_slug, {}))
    if provider_limits is not None:
        provider.update(provider_limits)
    overrides = dict(overrides or {})
    cli_limits = dict(cli_limits or {})

    context_candidates: list[dict[str, Any] | None] = [
        _limit_candidate(
            "provider_api.context_window",
            provider.get("context_window"),
            detail=str(provider.get("provider") or "") or None,
        ),
        _limit_candidate("catalog.context_window", entry.get("context_window")),
        _limit_candidate(
            "catalog.max_context_window", entry.get("max_context_window")
        ),
        _limit_candidate(
            "catalog.auto_compact_token_limit",
            entry.get("auto_compact_token_limit"),
        ),
        _limit_candidate("override.context_window", overrides.get("context_window")),
        _limit_candidate(
            "cli_effective.context_window", cli_limits.get("context_window")
        ),
    ]
    catalog_base = [
        value
        for value in (
            entry.get("context_window"),
            entry.get("max_context_window"),
        )
        if isinstance(value, int) and not isinstance(value, bool) and value > 0
    ]
    percent = entry.get("effective_context_window_percent")
    if catalog_base and percent is not None:
        effective = _percentage_floor(min(catalog_base), percent)
        context_candidates.append(
            _limit_candidate(
                "catalog.effective_context_window",
                effective,
                detail=f"{percent}% of catalog window",
            )
        )

    output_candidates: list[dict[str, Any] | None] = [
        _limit_candidate(
            "provider_api.max_output_tokens",
            provider.get("max_output_tokens"),
            detail=str(provider.get("provider") or "") or None,
        ),
        _limit_candidate("catalog.max_output_tokens", entry.get("max_output_tokens")),
        _limit_candidate(
            "override.max_output_tokens", overrides.get("max_output_tokens")
        ),
        _limit_candidate(
            "cli_effective.max_output_tokens", cli_limits.get("max_output_tokens")
        ),
    ]
    effective_context, context_sources = _minimum_candidate(context_candidates)
    output_values = [item for item in output_candidates if item is not None]
    if output_values:
        effective_output, output_sources = _minimum_candidate(output_values)
    else:
        effective_output = None
        output_sources = []

    return {
        "schema_version": CONTEXT_POLICY_SCHEMA_VERSION,
        "model": model_slug,
        "effective_context_window": effective_context,
        "effective_max_output_tokens": effective_output,
        "thresholds": {
            "compact": {
                "percent": CONTEXT_COMPACT_PERCENT,
                "tokens": _threshold(effective_context, CONTEXT_COMPACT_PERCENT),
                "action": "compact_and_checkpoint",
            },
            "handoff": {
                "percent": CONTEXT_HANDOFF_PERCENT,
                "tokens": _threshold(effective_context, CONTEXT_HANDOFF_PERCENT),
                "action": "checkpoint_and_continue_in_new_native_session",
            },
        },
        "sources": {
            "context": context_sources,
            "output": output_sources,
        },
        "native_only": True,
        "proxy": False,
    }


def classify_context_usage(
    policy: Mapping[str, Any],
    telemetry: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Classify a native-exact or clearly labelled estimated usage sample."""

    context_window = _positive_int(
        policy.get("effective_context_window"), "effective_context_window"
    )
    thresholds = policy.get("thresholds") or {}
    compact_at = _positive_int(
        (thresholds.get("compact") or {}).get("tokens"),
        "compact threshold",
    )
    handoff_at = _positive_int(
        (thresholds.get("handoff") or {}).get("tokens"),
        "handoff threshold",
    )
    if telemetry is None:
        return {
            "state": "UNKNOWN",
            "action": "NO_USAGE_REPORT",
            "telemetry": {"kind": "unavailable"},
            "message": "No native token telemetry was observed; no usage is reported.",
        }
    if not isinstance(telemetry, Mapping):
        raise LifecycleError("telemetry must be an object or null")
    used_tokens = telemetry.get("used_tokens")
    if isinstance(used_tokens, bool) or not isinstance(used_tokens, int) or used_tokens < 0:
        raise LifecycleError("telemetry.used_tokens must be a non-negative integer")
    kind = telemetry.get("kind")
    source = telemetry.get("source")
    if kind == "native_exact":
        _nonempty_string(source, "native telemetry source")
        label = "EXACT"
    elif kind == "estimate":
        label = "ESTIMATE"
    else:
        raise LifecycleError("telemetry.kind must be native_exact or estimate")

    if used_tokens >= handoff_at:
        state = "HANDOFF"
        action = "CHECKPOINT_AND_NEW_SESSION"
    elif used_tokens >= compact_at:
        state = "COMPACT"
        action = "COMPACT_AND_CHECKPOINT"
    else:
        state = "NORMAL"
        action = "CONTINUE"
    return {
        "state": state,
        "action": action,
        "used_tokens": used_tokens,
        "effective_context_window": context_window,
        "percent_used": round(used_tokens * 100 / context_window, 2),
        "telemetry": {
            "kind": kind,
            "label": label,
            "source": source if kind == "native_exact" else telemetry.get("source"),
            "measured_at": telemetry.get("measured_at"),
            "token_report_label": "EXACT"
            if kind == "native_exact"
            else "ESTIMATE ONLY",
        },
    }


def new_session_handoff(
    checkpoint: Mapping[str, Any],
    usage: Mapping[str, Any],
    *,
    durability: Mapping[str, Any],
    instruction: str | None = None,
) -> dict[str, Any] | None:
    """Return an optional native new-session handoff at the 80% threshold."""

    validate_checkpoint(checkpoint)
    if usage.get("state") != "HANDOFF":
        return None
    if not checkpoint_is_durable(checkpoint, durability):
        raise LifecycleError(
            "new-session handoff requires a durable checkpoint"
        )
    return {
        "schema_version": 1,
        "required": True,
        "reason": "context_handoff_threshold",
        "required_percent": CONTEXT_HANDOFF_PERCENT,
        "checkpoint": checkpoint,
        "checkpoint_durability": dict(durability),
        "source_session": dict(checkpoint["session"]),
        "start_new_native_session": True,
        "preserve_terminal_until_checkpoint": True,
        "instruction": instruction,
        "native_only": True,
        "proxy": False,
    }


__all__ = [
    "CHECKPOINT_SCHEMA_VERSION",
    "CONTEXT_COMPACT_PERCENT",
    "CONTEXT_HANDOFF_PERCENT",
    "CONTEXT_POLICY_SCHEMA_VERSION",
    "DEEPSEEK_PROVIDER_LIMITS",
    "LifecycleError",
    "OwnedArtifact",
    "TERMINAL_CLOSE_STATUSES",
    "TERMINAL_PRESERVATION_STATUSES",
    "TERMINAL_TASK_STATUSES",
    "atomic_write_json",
    "canonical_json_bytes",
    "checkpoint_is_durable",
    "checkpoint_with_terminal_result",
    "classify_context_usage",
    "exact_tab_close_argv",
    "execute_cleanup_plan",
    "make_checkpoint",
    "new_session_handoff",
    "parse_tab_close_output",
    "plan_exact_tab_close",
    "plan_owned_cleanup",
    "process_ownership_state",
    "reservation_release_allowed",
    "resolve_context_policy",
    "run_exact_tab_close",
    "sha256_bytes",
    "sha256_file",
    "validate_checkpoint",
    "validate_cleanup_plan",
    "wait_owner_release_decision",
    "write_checkpoint_atomic",
    "write_immutable_receipt",
]
