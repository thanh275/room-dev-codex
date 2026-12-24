#!/usr/bin/env python3
"""Dispatch one reviewed provider fallback through the existing controller.

This module is the controller-facing edge of ``devroom_worker_fallback``.  The
policy module remains pure.  This adapter verifies native BOSS ownership and
controller receipts, prepares one deterministic fallback packet, and calls the
existing ``devroom.dispatch`` exactly once.  It does not start a service or a
second scheduler.

The intended native BOSS integration is::

    from devroom_worker_fallback_dispatch import dispatch_fallback

    result = dispatch_fallback(
        ctl,
        request,
        boss=current_boss,
        registry=registry,
        boss_lock_held=True,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))

``request`` is JSON-shaped and identifies the canonical source task plus a BOSS
review of the terminal failure.  A qualified example is::

    {
      "source_task_id": "TASK-1",
      "work_id": "work-1",
      "failure": {
        "category": "MODEL_CAPABILITY_LIMIT",
        "condition_key": "capability:provider.reasoning@1",
        "capability": "provider.reasoning@1"
      },
      "required_capabilities": ["provider.reasoning@1"],
      "attempts": [],
      "fallback_login": {
        "account_id": "login-account-1"
      },
      "boss_review": {
        "decision": "APPROVED",
        "boss_id": "boss-0123456789abcdef",
        "thread_id": "12345678-1234-1234-1234-123456789abc",
        "project_id": "project-1",
        "task_id": "TASK-1",
        "attempt": 1,
        "source_packet_sha256": "<sha256 of task.json as parsed JSON>",
        "proof_ref": {
          "kind": "official_provider_docs",
          "id": "reviewed-provider-failure",
          "path": "reports/provider-failure.json",
          "sha256": "<actual sha256 of that room file>",
          "immutable": true,
          "provider": "deepseek",
          "capability": "provider.reasoning@1",
          "source_url": "https://provider.example/docs/reasoning",
          "version": "2026-12"
        }
      }
    }

The capability registry is always read from the room-owned
``config/worker-capabilities.json``.  Every empirical proof reference has a
room-relative ``path``; the loader verifies the file and replaces the declared
digest with the digest of the bytes actually read.  The reviewed failure proof
is handled the same way.  Paths outside the room, symlinks, credential files,
missing files, and digest mismatches fail closed.

Primary unsupported capability may be backed by pinned official provider docs.
Login support must use a real scoped probe.  The fallback packet contains a new
Login worker identity instead of the source DeepSeek credential/model fields.
``fallback_login.model`` defaults to the authenticated account model and
``fallback_login.account_id`` is retained as the sticky account identity.

Successful results use ``state=DISPATCHED`` or ``state=QUEUED``.  A durable
``fallback-dispatch.json`` receipt in the deterministic successor task makes a
later call return ``state=ALREADY_DISPATCHED`` without invoking the controller
again.  Denied policy outcomes return their exact policy action and never call
``dispatch``.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import contextlib
import copy
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time
from typing import Any

import devroom_worker_fallback as policy


SCHEMA_VERSION = 1
FALLBACK_WORKER_TYPE = "FALLBACK_LOGIN"
FALLBACK_PROVIDER = "openai-login"
DEFAULT_LOGIN_MODEL = "default"
DEFAULT_LOGIN_ACCOUNT_ID = "openai-login-default"
CAPABILITY_CONFIG_RELATIVE = Path("config/worker-capabilities.json")
DISPATCH_RECEIPT_NAME = "fallback-dispatch.json"
SYNTHETIC_PARITY_NAME = policy.SYNTHETIC_PARITY_NAME

_TASK_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_TERMINAL_WRITER_STATUSES = {"FAILED"}
_RELEASED_RESERVATION_STATES = {"released"}
_SECRET_NAMES = {
    "auth.json",
    "credentials",
    "credentials.json",
    "key.txt",
    "telegram_token.txt",
}


class FallbackDispatchError(ValueError):
    """A deterministic, fail-closed fallback dispatch error."""


@dataclass(frozen=True)
class _SourceReceipt:
    data: dict[str, Any]
    packet_sha256: str
    queue_row: dict[str, Any] | None
    runtime: dict[str, Any]
    writer_receipt: dict[str, Any]
    released_reservation: dict[str, Any] | None
    preflight_only: bool


def _nonempty(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise FallbackDispatchError(f"{label} must be a non-empty string")
    return value.strip()


def _positive_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise FallbackDispatchError(f"{label} must be a positive integer")
    return value


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _sha256_value(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _within(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _packet_digest(data: Mapping[str, Any]) -> str:
    """Match ``devroom._packet_digest`` without importing its mutable globals."""

    return hashlib.sha256(json.dumps(dict(data), sort_keys=True).encode()).hexdigest()


def _read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise FallbackDispatchError(f"missing JSON file: {path}") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise FallbackDispatchError(f"invalid JSON file: {path}") from exc
    if not isinstance(value, dict):
        raise FallbackDispatchError(f"JSON root must be an object: {path}")
    return value


def _atomic_json(ctl: Any, path: Path, value: Mapping[str, Any]) -> None:
    """Use the controller writer when available and remain testable otherwise."""

    writer = getattr(ctl, "atomic_write_json", None)
    if callable(writer):
        writer(path, dict(value))
        return
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(
                (json.dumps(dict(value), indent=2, sort_keys=False) + "\n").encode(
                    "utf-8"
                )
            )
            handle.flush()
            os.fsync(handle.fileno())
        temporary.chmod(0o600)
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if temporary.exists():
            temporary.unlink()


def _room_file(root: Path, value: Any, label: str) -> tuple[Path, str]:
    """Return one regular, credential-free file inside the room and its SHA."""

    raw = _nonempty(value, label)
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        details = candidate.lstat()
    except OSError as exc:
        raise FallbackDispatchError(f"{label} does not exist") from exc
    if stat.S_ISLNK(details.st_mode):
        raise FallbackDispatchError(f"{label} must not be a symlink")
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise FallbackDispatchError(f"{label} cannot be resolved") from exc
    if not _within(resolved, root):
        raise FallbackDispatchError(f"{label} must stay inside the room")
    relative_parts = {part.casefold() for part in resolved.relative_to(root).parts}
    if relative_parts & _SECRET_NAMES or _within(
        resolved, root / "config/codex"
    ):
        raise FallbackDispatchError(f"{label} points at credential state")
    try:
        details = resolved.stat()
    except OSError as exc:
        raise FallbackDispatchError(f"{label} cannot be inspected") from exc
    if not stat.S_ISREG(details.st_mode):
        raise FallbackDispatchError(f"{label} must be a regular file")
    return resolved, _sha256_file(resolved)


def _proof_from_file(
    root: Path,
    value: Any,
    *,
    label: str,
    expected_kind: str | None = None,
) -> dict[str, Any]:
    """Validate a proof object and bind it to the file bytes actually read."""

    if not isinstance(value, Mapping):
        raise FallbackDispatchError(f"{label} must be an object")
    kind = _nonempty(value.get("kind"), f"{label}.kind")
    if expected_kind is not None and kind != expected_kind:
        raise FallbackDispatchError(f"{label}.kind must be {expected_kind!r}")
    proof_id = _nonempty(value.get("id"), f"{label}.id")
    declared_sha = _nonempty(value.get("sha256"), f"{label}.sha256")
    if not _SHA256.fullmatch(declared_sha):
        raise FallbackDispatchError(f"{label}.sha256 must be 64 lowercase hex")
    if value.get("immutable") is not True:
        raise FallbackDispatchError(f"{label}.immutable must be true")
    path_value = value.get("path", value.get("file"))
    resolved, actual_sha = _room_file(root, path_value, f"{label}.path")
    if actual_sha != declared_sha:
        raise FallbackDispatchError(f"{label} does not match the room file SHA-256")
    result: dict[str, Any] = {
        "kind": kind,
        "id": proof_id,
        "sha256": actual_sha,
        "immutable": True,
        "path": str(resolved),
    }
    for field in (
        "provider",
        "model",
        "capability",
        "transport",
        "scope",
        "probe_id",
        "source_url",
        "url",
        "revision",
        "version",
    ):
        if field in value:
            result[field] = _nonempty(value[field], f"{label}.{field}")
    if "synthetic" in value:
        if not isinstance(value["synthetic"], bool):
            raise FallbackDispatchError(f"{label}.synthetic must be boolean")
        result["synthetic"] = value["synthetic"]
    return result


def _policy_proof(proof: Mapping[str, Any]) -> dict[str, Any]:
    """Strip the room path before handing the immutable policy reference over."""

    value = policy_proof_for_eval(proof)
    try:
        return policy.proof_reference(value)
    except policy.FallbackPolicyError as exc:
        raise FallbackDispatchError(str(exc)) from exc


def _capability_registry(root: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """Load and hash-bind the room's authoritative capability registry."""

    path = root / CAPABILITY_CONFIG_RELATIVE
    if path.is_symlink() or not path.is_file():
        raise FallbackDispatchError(
            f"authoritative capability registry is missing: {CAPABILITY_CONFIG_RELATIVE}"
        )
    registry = _read_json(path)
    if registry.get("schema_version") != SCHEMA_VERSION:
        raise FallbackDispatchError("unsupported worker capability registry schema")
    providers = registry.get("providers")
    if not isinstance(providers, Mapping):
        raise FallbackDispatchError("worker capability providers must be an object")
    canonical: dict[str, Any] = {"schema_version": SCHEMA_VERSION, "providers": {}}
    evidence: dict[str, Any] = {}
    for provider_name, provider_entry in providers.items():
        provider_name = _nonempty(provider_name, "provider name")
        if not isinstance(provider_entry, Mapping):
            raise FallbackDispatchError(f"provider {provider_name!r} must be an object")
        capabilities = provider_entry.get("capabilities")
        if not isinstance(capabilities, Mapping):
            raise FallbackDispatchError(
                f"provider {provider_name!r} capabilities must be an object"
            )
        canonical_provider: dict[str, Any] = {"capabilities": {}}
        for capability, entry in capabilities.items():
            capability = _nonempty(capability, "capability")
            if not isinstance(entry, Mapping):
                raise FallbackDispatchError(
                    f"capability {provider_name}:{capability} must be an object"
                )
            proof = _proof_from_file(
                root,
                entry.get("proof_ref"),
                label=f"capability proof {provider_name}:{capability}",
            )
            empirical = entry.get("empirical")
            documented = entry.get("documented", False)
            if not isinstance(empirical, bool) or not isinstance(documented, bool):
                raise FallbackDispatchError(
                    f"capability evidence flags are invalid for "
                    f"{provider_name}:{capability}"
                )
            canonical_entry = {
                "status": _nonempty(entry.get("status"), "capability status"),
                "empirical": empirical,
                "documented": documented,
                "proof_ref": _policy_proof(proof),
            }
            canonical_provider["capabilities"][capability] = canonical_entry
            evidence[f"{provider_name}:{capability}"] = proof
        canonical["providers"][provider_name] = canonical_provider
    try:
        # Primary unsupported capability may use pinned official docs. Login
        # support is checked through the policy module's scoped-probe path.
        for provider_name, provider_entry in canonical["providers"].items():
            for capability in provider_entry["capabilities"]:
                policy._capability_status(
                    canonical,
                    provider_name,
                    capability,
                    allow_official_docs=provider_name != FALLBACK_PROVIDER,
                )
    except policy.FallbackPolicyError as exc:
        raise FallbackDispatchError(str(exc)) from exc
    return canonical, evidence


def _reviewed_failure_proof(
    root: Path,
    request: Mapping[str, Any],
    *,
    boss: Mapping[str, Any],
    source: Mapping[str, Any],
    packet_sha256: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Reject Worker-only failure evidence and bind the BOSS-reviewed file."""

    review = request.get("boss_review")
    if not isinstance(review, Mapping):
        raise FallbackDispatchError("automatic provider fallback requires BOSS review")
    if review.get("decision") != "APPROVED":
        raise FallbackDispatchError("BOSS review must explicitly approve the failure")
    if _nonempty(review.get("boss_id"), "boss_review.boss_id") != boss.get("boss_id"):
        raise FallbackDispatchError("BOSS review identity does not match native ownership")
    if _nonempty(review.get("thread_id"), "boss_review.thread_id") != boss.get("thread_id"):
        raise FallbackDispatchError("BOSS review thread does not match native ownership")
    if review.get("project_id") != source.get("project_id"):
        raise FallbackDispatchError("BOSS review project does not match the source")
    if review.get("task_id") != source.get("task_id"):
        raise FallbackDispatchError("BOSS review task does not match the source")
    if review.get("attempt") != source.get("attempt"):
        raise FallbackDispatchError("BOSS review attempt does not match the source")
    if review.get("source_packet_sha256") != packet_sha256:
        raise FallbackDispatchError("BOSS review packet identity is stale")
    failure = request.get("failure")
    if not isinstance(failure, Mapping):
        raise FallbackDispatchError("failure must be an object")
    kind = policy.classify_failure(failure)
    expected_kinds = {
        policy.MODEL_CAPABILITY_LIMIT: {
            "provider_limitation",
            "scoped_probe",
            "empirical_probe",
            "official_provider_docs",
        },
        policy.PROVIDER_API_LIMIT: {"provider_api_limit"},
        policy.MODEL_EXECUTION_FAILURE: {"model_execution_failure"},
        policy.PROVIDER_TRANSPORT: {"known_transport_difference"},
    }.get(kind)
    if expected_kinds is None:
        raise FallbackDispatchError("the reviewed failure is not provider fallback eligible")
    review_proof = review.get("proof_ref")
    if not isinstance(review_proof, Mapping):
        raise FallbackDispatchError("boss_review.proof_ref must be an object")
    review_kind = _nonempty(review_proof.get("kind"), "boss_review.proof_ref.kind")
    if review_kind not in expected_kinds:
        raise FallbackDispatchError(
            f"BOSS review proof kind is invalid for {kind}: {review_kind!r}"
        )
    proof = _proof_from_file(
        root,
        review_proof,
        label="boss_review.proof_ref",
    )
    submitted = failure.get("proof_ref")
    if isinstance(submitted, Mapping):
        for field in (
            "kind",
            "provider",
            "capability",
            "transport",
            "scope",
            "source_url",
            "url",
            "revision",
            "version",
            "synthetic",
        ):
            if submitted.get(field) is not None and submitted.get(field) != proof.get(field):
                raise FallbackDispatchError(
                    f"Worker failure proof field {field!r} conflicts with BOSS review"
                )
    canonical_review = {
        "decision": "APPROVED",
        "boss_id": review["boss_id"],
        "thread_id": review["thread_id"],
        "project_id": review["project_id"],
        "task_id": review["task_id"],
        "attempt": review["attempt"],
        "source_packet_sha256": review["source_packet_sha256"],
        "proof_ref": proof,
    }
    return proof, canonical_review


def _synthetic_parity(source: Mapping[str, Any]) -> bool:
    """Accept the no-provider transport exception only for its exact task."""

    marker = source.get("fallback_synthetic_parity")
    if not isinstance(marker, Mapping):
        return False
    return dict(marker) == {
        "name": SYNTHETIC_PARITY_NAME,
        "parity": True,
        "product": False,
        "provider": "none",
        "transport": "synthetic",
    }


def _slug(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(value or "").strip().lower()).strip("_")


def _has_active_product_or_lab_field(value: Any, depth: int = 0) -> bool:
    """Reject active product, lab, native, GUI, network, or data scopes."""

    if depth > 8:
        return True
    if isinstance(value, Mapping):
        for raw_key, item in value.items():
            key = _slug(raw_key)
            if key in {
                "lab",
                "native",
                "gui",
                "product_task",
                "product",
                "product_fields",
            } and item not in (None, False, "", 0, [], {}):
                return True
            if key in {
                "network",
                "network_access",
                "network_risk",
                "data_access",
                "data_risk",
            } and item not in (None, False, "", 0, [], {}, "none"):
                return True
            if _has_active_product_or_lab_field(item, depth + 1):
                return True
    elif isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        return any(
            _has_active_product_or_lab_field(item, depth + 1) for item in value
        )
    return False


def _synthetic_transport_conformance(
    source: Mapping[str, Any],
    request: Mapping[str, Any],
    *,
    category: str,
    proof: Mapping[str, Any],
) -> dict[str, Any] | None:
    """Build policy context for the exact reviewed synthetic transport fixture."""

    if category != policy.PROVIDER_TRANSPORT or not _synthetic_parity(source):
        return None
    if proof.get("kind") != "known_transport_difference":
        return None
    if (
        proof.get("synthetic") is not True
        or proof.get("provider") != policy.PRIMARY_PROVIDER
    ):
        return None
    if not isinstance(proof.get("transport"), str) or not proof["transport"].strip():
        return None
    if _has_active_product_or_lab_field(source):
        return None
    if _has_active_product_or_lab_field(request):
        return None
    return {
        "name": SYNTHETIC_PARITY_NAME,
        "dispatch": True,
        "boss_reviewed": True,
        "source_bound": True,
        "work_bound": True,
        "zero_network_data_risk": True,
        "no_lab_native_gui_or_product": True,
    }


def _task_from_json(ctl: Any, path: Path, root: Path) -> Any:
    loader = getattr(ctl, "load_task", None)
    if not callable(loader):
        raise FallbackDispatchError("controller does not provide load_task")
    try:
        task = loader(path, root=root)
    except TypeError:
        task = loader(path)
    if getattr(task, "path", None) is None:
        raise FallbackDispatchError("controller returned a task without a canonical path")
    if Path(task.path).resolve(strict=False) != path:
        raise FallbackDispatchError("controller returned a different source packet")
    return task


def _queue(ctl: Any, root: Path) -> dict[str, Any]:
    store_type = getattr(ctl, "AdmissionStore", None)
    if store_type is None:
        raise FallbackDispatchError("controller does not provide AdmissionStore")
    queue = store_type(root).read_queue()
    if not isinstance(queue, Mapping):
        raise FallbackDispatchError("controller admission queue is invalid")
    tasks = queue.get("tasks")
    reservations = queue.get("reservations")
    if not isinstance(tasks, Sequence) or isinstance(tasks, (str, bytes)):
        raise FallbackDispatchError("controller admission tasks are invalid")
    if not isinstance(reservations, Mapping):
        raise FallbackDispatchError("controller admission reservations are invalid")
    return dict(queue)


def _runtime_path(ctl: Any, task: Any) -> Path:
    helper = getattr(ctl, "runtime_path", None)
    if callable(helper):
        return Path(helper(task))
    return Path(task.task_dir) / "runtime.json"


def _runtime(ctl: Any, task: Any) -> dict[str, Any]:
    path = _runtime_path(ctl, task)
    if not path.is_file():
        raise FallbackDispatchError("source has no terminal controller runtime receipt")
    loader = getattr(ctl, "load_runtime", None)
    runtime = loader(task) if callable(loader) else _read_json(path)
    if not isinstance(runtime, Mapping):
        raise FallbackDispatchError("source controller runtime receipt is invalid")
    if runtime.get("task_id") != task.task_id or runtime.get("attempt") != task.attempt:
        raise FallbackDispatchError("source runtime identity does not match the packet")
    stopped_by_boss = (
        runtime.get("completion_status") == "STOPPED"
        and runtime.get("status") in {"STOPPED", "CLOSE_PENDING"}
        and not runtime.get("cancelled_event_id")
    )
    if runtime.get("status") not in _TERMINAL_WRITER_STATUSES and not stopped_by_boss:
        raise FallbackDispatchError("source writer is not a terminal provider failure")
    writer = (
        getattr(ctl, "_process_exit_receipt", None)
        or getattr(ctl, "process_exit_receipt", None)
    )
    if callable(writer):
        exit_receipt = writer(runtime)
        if not isinstance(exit_receipt, Mapping) or exit_receipt.get("stopped") is not True:
            raise FallbackDispatchError("source process exit is not proven by the controller")
    else:
        exit_receipt = runtime.get("process_exit_receipt")
        launch_fields = (
            "pid",
            "pid_fingerprint",
            "thread_id",
            "turn_id",
            "tui_pid",
            "tui_terminal_receipt",
            "window_id",
            "tty",
        )
        if any(runtime.get(field) not in (None, "", 0) for field in launch_fields):
            raise FallbackDispatchError("source launch evidence has no stop receipt")
        if not isinstance(exit_receipt, Mapping) or exit_receipt.get("stopped") is not True:
            if runtime.get("admission_release_conclusive") != "preflight_failed":
                raise FallbackDispatchError("source writer stop is not proven")
            exit_receipt = {
                "stopped": True,
                "preflight_failed": True,
                "no_launch_evidence": True,
            }
    return dict(runtime)


def _reservation_active(reservation: Mapping[str, Any]) -> bool:
    return (
        reservation.get("state") not in _RELEASED_RESERVATION_STATES
        or not reservation.get("released_at")
        or reservation.get("lease_state") not in (None, "released")
    )


def _has_stale_source_history(data: Mapping[str, Any]) -> bool:
    for field in ("followup", "followup_history", "attempt_history", "history"):
        value = data.get(field)
        if value not in (None, "", [], {}):
            return True
    return False


def _source_receipts(
    ctl: Any,
    root: Path,
    task: Any,
    queue: Mapping[str, Any],
    *,
    allow_missing_runtime_preflight: bool = False,
) -> _SourceReceipt:
    data = dict(task.data)
    digest = _packet_digest(data)
    tasks = [
        dict(row)
        for row in queue["tasks"]
        if isinstance(row, Mapping) and row.get("task_id") == task.task_id
    ]
    if len(tasks) > 1:
        raise FallbackDispatchError("source has duplicate registered queue rows")
    row = tasks[0] if tasks else None
    if row is not None:
        if (
            row.get("project_id") != task.project_id
            or row.get("attempt") != task.attempt
            or row.get("packet_sha256") != digest
        ):
            raise FallbackDispatchError("registered source packet identity changed")
        if row.get("accepted") is True:
            raise FallbackDispatchError("accepted source cannot create a fallback")
        if row.get("reservation_ids"):
            raise FallbackDispatchError("source has an active registered writer")

    matching = [
        dict(item)
        for item in queue["reservations"].values()
        if isinstance(item, Mapping)
        and item.get("task_id") == task.task_id
        and item.get("project_id") == task.project_id
        and item.get("attempt") == task.attempt
    ]
    active = [item for item in matching if _reservation_active(item)]
    if active:
        raise FallbackDispatchError("source has an unresolved writer lease")
    released = [
        item
        for item in matching
        if item.get("state") == "released"
        and item.get("released_at")
        and item.get("release_proof")
    ]
    runtime_path = _runtime_path(ctl, task)
    runtime_exists = runtime_path.is_file()
    if runtime_exists:
        runtime = _runtime(ctl, task)
    else:
        if row is not None:
            raise FallbackDispatchError(
                "source has no terminal controller runtime receipt"
            )
        if matching:
            raise FallbackDispatchError(
                "unregistered source draft has a writer reservation receipt"
            )
        if not allow_missing_runtime_preflight:
            raise FallbackDispatchError(
                "source has no terminal controller runtime receipt"
            )
        if task.attempt != 1 or _has_stale_source_history(data):
            raise FallbackDispatchError(
                "unregistered source draft has stale prior history"
            )
        runtime = {}
    runtime_reservation = runtime.get("reservation_id")
    if runtime_exists and runtime_reservation is not None and not any(
        item.get("reservation_id") == runtime_reservation for item in released
    ):
        raise FallbackDispatchError("runtime reservation has no controller release proof")

    if row is None:
        if matching:
            raise FallbackDispatchError(
                "unregistered source draft has a writer reservation receipt"
            )
        if (
            runtime_exists
            and runtime.get("admission_release_conclusive") != "preflight_failed"
        ):
            raise FallbackDispatchError(
                "unregistered source is not a conclusive preflight failure"
            )
    elif not released:
        raise FallbackDispatchError(
            "registered source failure has no durable admission release receipt"
        )

    writer_receipt = {
        "task_id": task.task_id,
        "project_id": task.project_id,
        "attempt": task.attempt,
        "status": runtime.get("status", "PREFLIGHT_FAILED"),
        "stopped": True if runtime_exists else None,
        "writer_existed": runtime_exists,
        "runtime_exists": runtime_exists,
        "reservation_id": runtime_reservation,
        "runtime_sha256": _sha256_file(runtime_path) if runtime_exists else None,
    }
    return _SourceReceipt(
        data=data,
        packet_sha256=digest,
        queue_row=row,
        runtime=runtime,
        writer_receipt=writer_receipt,
        released_reservation=(max(released, key=lambda item: str(item.get("released_at"))) if released else None),
        preflight_only=row is None,
    )


def _normalize_path(value: Any, worktree: Path, label: str) -> Path:
    text = _nonempty(value, label)
    candidate = Path(text).expanduser()
    if not candidate.is_absolute():
        candidate = worktree / candidate
    return candidate.resolve(strict=False)


def _scope_overlaps_source(
    row: Mapping[str, Any],
    *,
    source_worktree: Path,
    source_writes: Sequence[Path],
) -> bool:
    row_worktree = Path(str(row.get("worktree") or row.get("cwd") or ".")).resolve(
        strict=False
    )
    if _within(row_worktree, source_worktree) or _within(
        source_worktree, row_worktree
    ):
        return True
    for scope in row.get("write_scopes", []):
        if not isinstance(scope, Mapping) or not isinstance(scope.get("absolute"), str):
            continue
        path = Path(scope["absolute"]).resolve(strict=False)
        if any(_within(path, write) or _within(write, path) for write in source_writes):
            return True
    return False


def _reject_competing_work(
    queue: Mapping[str, Any],
    *,
    source_task_id: str,
    source_project_id: str,
    source_worktree: Path,
    source_writes: Sequence[Path],
) -> None:
    rows = {
        row.get("task_id"): row
        for row in queue["tasks"]
        if isinstance(row, Mapping) and isinstance(row.get("task_id"), str)
    }
    for reservation in queue["reservations"].values():
        if not isinstance(reservation, Mapping) or not _reservation_active(reservation):
            continue
        task_id = reservation.get("task_id")
        if task_id == source_task_id:
            continue
        row = rows.get(task_id)
        if (
            reservation.get("project_id") == source_project_id
            and isinstance(row, Mapping)
            and _scope_overlaps_source(
                row,
                source_worktree=source_worktree,
                source_writes=source_writes,
            )
        ):
            raise FallbackDispatchError(
                f"active queued task {task_id!r} overlaps the source worktree"
            )


def _source_writes(data: Mapping[str, Any], worktree: Path, root: Path) -> list[Path]:
    result: list[Path] = []
    write_paths = data.get("write_paths")
    if not isinstance(write_paths, Sequence) or isinstance(write_paths, (str, bytes)):
        raise FallbackDispatchError("source write_paths must be an array")
    for index, value in enumerate(write_paths):
        path = _normalize_path(value, worktree, f"source.write_paths[{index}]")
        if not _within(path, root):
            raise FallbackDispatchError("source write path escapes the room")
        result.append(path)
    return result


def _packet_worktree(task: Any) -> tuple[Path, Path]:
    root = Path(task.root).resolve(strict=False)
    cwd = Path(task.cwd).resolve(strict=False)
    raw_worktree = task.data.get("worktree")
    worktree = (
        Path(str(raw_worktree)).expanduser()
        if raw_worktree is not None
        else cwd
    )
    if not worktree.is_absolute():
        worktree = cwd / worktree
    worktree = worktree.resolve(strict=False)
    if not _within(cwd, root) or not cwd.is_dir():
        raise FallbackDispatchError("source cwd is not a canonical room directory")
    if not _within(worktree, root) or not worktree.is_dir():
        raise FallbackDispatchError("source worktree is not a canonical room directory")
    return cwd, worktree


def _task_json_path(root: Path, task_id: str) -> Path:
    if not _TASK_ID.fullmatch(task_id):
        raise FallbackDispatchError("fallback task ID is unsafe")
    path = root / "tasks" / task_id / "task.json"
    if not _within(path.parent, root / "tasks"):
        raise FallbackDispatchError("fallback task path escapes the room")
    return path


def _fallback_metadata(decision: Mapping[str, Any]) -> dict[str, Any]:
    successor = decision.get("successor")
    if not isinstance(successor, Mapping):
        raise FallbackDispatchError("eligible policy decision has no successor")
    binding = successor.get("binding")
    if not isinstance(binding, Mapping):
        raise FallbackDispatchError("eligible policy decision has no binding")
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "provider_fallback",
        "worker_type": FALLBACK_WORKER_TYPE,
        "provider": FALLBACK_PROVIDER,
        "task_id": _nonempty(successor.get("task_id"), "successor.task_id"),
        "binding": dict(binding),
        "binding_sha256": _nonempty(
            successor.get("binding_sha256"), "successor.binding_sha256"
        ),
        "dependency": copy.deepcopy(successor.get("dependency")),
    }


def _fallback_login_worker(request: Mapping[str, Any]) -> dict[str, str]:
    """Build a credential-free worker for the isolated authenticated account."""

    options = request.get("fallback_login", {})
    if not isinstance(options, Mapping):
        raise FallbackDispatchError("fallback_login must be an object")
    forbidden = {
        "credential_slot",
        "credential_key_id",
        "api_key",
        "auth",
        "token",
        "account_token",
    }
    if set(options) & forbidden:
        raise FallbackDispatchError(
            "fallback_login must not carry source credential fields"
        )
    model = _nonempty(
        options.get("model", DEFAULT_LOGIN_MODEL),
        "fallback_login.model",
    )
    account_id = _nonempty(
        options.get("account_id", DEFAULT_LOGIN_ACCOUNT_ID),
        "fallback_login.account_id",
    )
    return {
        "type": FALLBACK_WORKER_TYPE,
        "provider": FALLBACK_PROVIDER,
        "model": model,
        "account_id": account_id,
    }


def _source_owned_output_roots(
    data: Mapping[str, Any],
    *,
    source_task_dir: Path,
) -> list[Path]:
    roots: list[Path] = []
    for value in data.get("output_dirs", []):
        if isinstance(value, str):
            path = Path(value).expanduser().resolve(strict=False)
            if _within(path, source_task_dir):
                roots.append(path)
    result_path = data.get("result_path")
    if isinstance(result_path, str):
        result = Path(result_path).expanduser().resolve(strict=False)
        if _within(result, source_task_dir):
            roots.append(result)
    return sorted(set(roots), key=lambda item: len(item.parts), reverse=True)


def _remap_owned_path(
    value: str,
    *,
    source_task_dir: Path,
    fallback_task_dir: Path,
    owned_roots: Sequence[Path],
    base: Path,
) -> str | None:
    candidate = Path(value).expanduser()
    if not candidate.is_absolute():
        candidate = base / candidate
    resolved = candidate.resolve(strict=False)
    if not any(resolved == root or _within(resolved, root) for root in owned_roots):
        return None
    relative = resolved.relative_to(source_task_dir)
    return str((fallback_task_dir / relative).resolve(strict=False))


def _remap_argument(
    value: str,
    *,
    source_task_dir: Path,
    fallback_task_dir: Path,
    owned_roots: Sequence[Path],
    base: Path,
) -> str:
    if not value.startswith("-"):
        remapped = _remap_owned_path(
            value,
            source_task_dir=source_task_dir,
            fallback_task_dir=fallback_task_dir,
            owned_roots=owned_roots,
            base=base,
        )
        if remapped is not None:
            return remapped
    if "=" not in value:
        return value
    prefix, candidate = value.split("=", 1)
    remapped = _remap_owned_path(
        candidate,
        source_task_dir=source_task_dir,
        fallback_task_dir=fallback_task_dir,
        owned_roots=owned_roots,
        base=base,
    )
    return value if remapped is None else f"{prefix}={remapped}"


def _remap_acceptance(
    acceptance: Any,
    *,
    source_task_dir: Path,
    fallback_task_dir: Path,
    source_cwd: Path,
    owned_roots: Sequence[Path],
) -> Any:
    if not isinstance(acceptance, Sequence) or isinstance(
        acceptance, (str, bytes)
    ):
        raise FallbackDispatchError("source acceptance must be an array")
    result: list[Any] = []
    for check in acceptance:
        if not isinstance(check, Mapping):
            raise FallbackDispatchError("source acceptance entries must be objects")
        updated = copy.deepcopy(dict(check))
        command = updated.get("command_argv")
        if not isinstance(command, Sequence) or isinstance(command, (str, bytes)):
            raise FallbackDispatchError("acceptance command_argv must be an array")
        if not all(isinstance(item, str) for item in command):
            raise FallbackDispatchError("acceptance command_argv must contain strings")
        cwd_value = updated.get("cwd")
        cwd = (
            Path(str(cwd_value)).expanduser()
            if isinstance(cwd_value, str) and cwd_value
            else source_cwd
        )
        if not cwd.is_absolute():
            cwd = source_cwd / cwd
        updated["command_argv"] = [
            _remap_argument(
                item,
                source_task_dir=source_task_dir,
                fallback_task_dir=fallback_task_dir,
                owned_roots=owned_roots,
                base=cwd,
            )
            for item in command
        ]
        remapped_cwd = _remap_owned_path(
            str(cwd),
            source_task_dir=source_task_dir,
            fallback_task_dir=fallback_task_dir,
            owned_roots=owned_roots,
            base=source_cwd,
        )
        if remapped_cwd is not None:
            updated["cwd"] = remapped_cwd
        result.append(updated)
    return result


def _remap_cleanup(
    cleanup: Any,
    *,
    source_task_dir: Path,
    fallback_task_dir: Path,
    owned_roots: Sequence[Path],
    source_cwd: Path,
) -> list[Any]:
    if not isinstance(cleanup, Sequence) or isinstance(cleanup, (str, bytes)):
        raise FallbackDispatchError("source cleanup must be an array")
    result: list[Any] = []
    for item in cleanup:
        if not isinstance(item, Mapping):
            raise FallbackDispatchError("source cleanup entries must be objects")
        path_value = item.get("path")
        if not isinstance(path_value, str):
            raise FallbackDispatchError("source cleanup entries require a path")
        remapped = _remap_owned_path(
            path_value,
            source_task_dir=source_task_dir,
            fallback_task_dir=fallback_task_dir,
            owned_roots=owned_roots,
            base=source_cwd,
        )
        if remapped is None:
            continue
        updated = copy.deepcopy(dict(item))
        updated["path"] = remapped
        result.append(updated)
    return result


def _fallback_packet(
    *,
    root: Path,
    source: _SourceReceipt,
    boss: Mapping[str, Any],
    request: Mapping[str, Any],
    decision: Mapping[str, Any],
    proof: Mapping[str, Any],
    review: Mapping[str, Any],
    evidence: Mapping[str, Any],
) -> dict[str, Any]:
    metadata = _fallback_metadata(decision)
    fallback_id = metadata["task_id"]
    task_dir = _task_json_path(root, fallback_id).parent
    cwd, worktree = _packet_worktree(
        type(
            "_SourceTaskView",
            (),
            {
                "root": root,
                "cwd": Path(source.data["cwd"]),
                "data": source.data,
            },
        )()
    )
    source_task_dir = (
        root / "tasks" / _nonempty(source.data.get("task_id"), "source.task_id")
    ).resolve(strict=False)
    owned_roots = _source_owned_output_roots(
        source.data,
        source_task_dir=source_task_dir,
    )
    output_dirs = [
        str(task_dir.resolve(strict=False)),
        str((task_dir / "evidence").resolve(strict=False)),
    ]
    result_path = str((task_dir / "result.json").resolve(strict=False))
    login_worker = _fallback_login_worker(request)

    packet = copy.deepcopy(source.data)
    for field in ("followup", "followup_history", "attempt_history"):
        packet.pop(field, None)
    packet.update(
        {
            "schema_version": 1,
            "task_id": fallback_id,
            "attempt": 1,
            "project_id": source.data["project_id"],
            "project_checkpoint": boss["checkpoint"],
            "provider": FALLBACK_PROVIDER,
            "worker_type": FALLBACK_WORKER_TYPE,
            "cwd": str(cwd),
            "worktree": str(worktree),
            "output_dirs": output_dirs,
            "result_path": result_path,
            "followup_history": [],
        }
    )
    packet["worker"] = login_worker
    packet["acceptance"] = _remap_acceptance(
        packet.get("acceptance"),
        source_task_dir=source_task_dir,
        fallback_task_dir=task_dir.resolve(strict=False),
        source_cwd=cwd,
        owned_roots=owned_roots,
    )
    if "cleanup" in packet:
        packet["cleanup"] = _remap_cleanup(
            packet.get("cleanup"),
            source_task_dir=source_task_dir,
            fallback_task_dir=task_dir.resolve(strict=False),
            owned_roots=owned_roots,
            source_cwd=cwd,
        )

    preserved_writes: list[str] = []
    source_outputs = {
        Path(value).resolve(strict=False)
        for value in source.data.get("output_dirs", [])
        if isinstance(value, str)
    }
    source_result = (
        Path(str(source.data.get("result_path"))).resolve(strict=False)
        if source.data.get("result_path")
        else None
    )
    for value in source.data.get("write_paths", []):
        path = _normalize_path(value, worktree, "source write path")
        if (source_result is not None and path == source_result) or any(
            _within(path, output) for output in source_outputs
        ):
            continue
        preserved_writes.append(str(path))
    packet["write_paths"] = list(
        dict.fromkeys([*preserved_writes, *output_dirs, result_path])
    )

    fallback = dict(metadata)
    fallback.update(
        {
            "source_task_id": source.data["task_id"],
            "source_attempt": source.data["attempt"],
            "source_packet_sha256": source.packet_sha256,
            "reviewer_boss_id": boss["boss_id"],
            "reviewer_thread_id": boss["thread_id"],
            "review": copy.deepcopy(dict(review)),
            "proof_ref": copy.deepcopy(dict(proof)),
            "policy_action": decision.get("action"),
            "policy_category": decision.get("category"),
            "login_model": login_worker["model"],
            "login_account_id": login_worker["account_id"],
            "capability_evidence": copy.deepcopy(dict(evidence)),
            "source_writer_receipt": copy.deepcopy(source.writer_receipt),
            "source_admission_release": copy.deepcopy(source.released_reservation),
            "preflight_only": source.preflight_only,
        }
    )
    dependency = fallback.get("dependency")
    if isinstance(dependency, Mapping) and isinstance(dependency.get("task_id"), str):
        dependencies = list(packet.get("dependencies") or [])
        if dependency["task_id"] not in dependencies:
            dependencies.append(dependency["task_id"])
        packet["dependencies"] = dependencies
    packet["fallback"] = fallback
    return packet


def _validate_fallback_packet(packet: Mapping[str, Any], root: Path) -> None:
    task_id = _nonempty(packet.get("task_id"), "fallback.task_id")
    expected = _task_json_path(root, task_id).parent
    if packet.get("attempt") != 1:
        raise FallbackDispatchError("fallback attempt must be one")
    if packet.get("provider") != FALLBACK_PROVIDER:
        raise FallbackDispatchError("fallback provider must be openai-login")
    worker = packet.get("worker")
    if not isinstance(worker, Mapping) or worker.get("type") != FALLBACK_WORKER_TYPE:
        raise FallbackDispatchError("fallback worker type must be FALLBACK_LOGIN")
    if set(worker) != {"type", "provider", "model", "account_id"}:
        raise FallbackDispatchError("fallback worker must contain only Login identity fields")
    if worker.get("provider") != FALLBACK_PROVIDER:
        raise FallbackDispatchError("fallback worker provider must be openai-login")
    _nonempty(worker.get("model"), "fallback.worker.model")
    _nonempty(worker.get("account_id"), "fallback.worker.account_id")
    cwd = Path(str(packet.get("cwd"))).resolve(strict=False)
    worktree = Path(str(packet.get("worktree"))).resolve(strict=False)
    if not _within(cwd, root) or not _within(worktree, root):
        raise FallbackDispatchError("fallback worktree escapes the room")
    output_dirs = packet.get("output_dirs")
    if output_dirs != [str(expected), str(expected / "evidence")]:
        raise FallbackDispatchError("fallback output directories are not canonical")
    result_path = Path(str(packet.get("result_path"))).resolve(strict=False)
    if result_path != (expected / "result.json").resolve(strict=False):
        raise FallbackDispatchError("fallback result path is not canonical")
    cleanup = packet.get("cleanup")
    if not isinstance(cleanup, list):
        raise FallbackDispatchError("fallback cleanup must be an explicit array")
    for index, item in enumerate(cleanup):
        if not isinstance(item, Mapping) or not isinstance(item.get("path"), str):
            raise FallbackDispatchError(f"fallback cleanup[{index}] is invalid")
        cleanup_path = Path(item["path"]).expanduser().resolve(strict=False)
        if not _within(cleanup_path, expected):
            raise FallbackDispatchError(
                f"fallback cleanup[{index}] is outside the new task output"
            )
    for value in packet.get("write_paths", []):
        path = _normalize_path(value, worktree, "fallback write path")
        if not _within(path, root):
            raise FallbackDispatchError("fallback write path escapes the room")
        if relative_secret(path.relative_to(root)):
            raise FallbackDispatchError("fallback write path targets credential state")
        if _within(path, root / "tasks/runtime") or _within(path, root / "runtime/boss"):
            raise FallbackDispatchError("fallback write path targets controller state")


def relative_secret(path: Path) -> bool:
    return bool({part.casefold() for part in path.parts} & _SECRET_NAMES) or bool(
        path.parts[:2] == ("config", "codex")
    )


def _same_packet(path: Path, expected: Mapping[str, Any]) -> bool:
    if not path.is_file() or path.is_symlink():
        return False
    return _read_json(path) == dict(expected)


def _exact_existing_receipt(
    task_dir: Path,
    expected: Mapping[str, Any],
    root: Path,
) -> dict[str, Any] | None:
    path = task_dir / DISPATCH_RECEIPT_NAME
    if not path.is_file() or path.is_symlink():
        return None
    receipt = _read_json(path)
    fallback = expected.get("fallback")
    if not isinstance(fallback, Mapping):
        raise FallbackDispatchError("expected fallback metadata is missing")
    if (
        receipt.get("schema_version") != SCHEMA_VERSION
        or receipt.get("task_id") != expected.get("task_id")
        or receipt.get("source_task_id") != fallback.get("source_task_id")
        or receipt.get("source_attempt") != fallback.get("source_attempt")
        or receipt.get("source_packet_sha256") != fallback.get("source_packet_sha256")
        or receipt.get("packet_sha256") != _packet_digest(expected)
    ):
        raise FallbackDispatchError("fallback dispatch receipt does not match the packet")
    return receipt


def _existing_fallback_conflict(
    ctl: Any,
    root: Path,
    queue: Mapping[str, Any],
    *,
    project_id: str,
    successor_id: str,
    binding: Mapping[str, Any],
) -> None:
    for row in queue["tasks"]:
        if (
            not isinstance(row, Mapping)
            or row.get("project_id") != project_id
            or row.get("task_id") == successor_id
        ):
            continue
        task_id = row.get("task_id")
        if not isinstance(task_id, str) or not _TASK_ID.fullmatch(task_id):
            continue
        path = root / "tasks" / task_id / "task.json"
        if (
            row.get("provider") != FALLBACK_PROVIDER
            and not task_id.startswith("fallback-")
        ) or not path.is_file():
            continue
        try:
            candidate = _read_json(path.resolve(strict=True))
        except (FallbackDispatchError, OSError):
            continue
        if candidate.get("task_id") != task_id or candidate.get("project_id") != project_id:
            continue
        fallback = candidate.get("fallback")
        if not isinstance(fallback, Mapping):
            continue
        candidate_binding = fallback.get("binding")
        if candidate_binding == dict(binding):
            raise FallbackDispatchError(
                f"source attempt already has fallback successor {task_id!r}"
            )


def _halt(
    *,
    decision: Mapping[str, Any],
    source: Mapping[str, Any],
    reason: str,
) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "state": decision.get("action", "BLOCKED"),
        "reason": reason,
        "dispatched": False,
        "source": dict(source),
        "decision": dict(decision),
        "fallback": None,
        "task_path": None,
        "dispatch_result": None,
    }


def _dispatch_locked(
    ctl: Any,
    request: Mapping[str, Any],
    *,
    root: Path,
    boss: Mapping[str, Any],
    dispatch_fn: Callable[[Path], Mapping[str, Any]] | None,
) -> dict[str, Any]:
    source_id = _nonempty(
        request.get("source_task_id"),
        "source_task_id",
    )
    source_path = _task_json_path(root, source_id)
    if source_path.is_symlink():
        raise FallbackDispatchError("source task packet must not be a symlink")
    try:
        resolved_source = source_path.resolve(strict=True)
    except OSError as exc:
        raise FallbackDispatchError("canonical source task packet is missing") from exc
    if resolved_source != source_path:
        raise FallbackDispatchError("source task packet is not canonical")
    task = _task_from_json(ctl, resolved_source, root)
    if task.project_id != boss.get("project_id"):
        raise FallbackDispatchError("source task is outside the native BOSS project")
    if task.data.get("project_checkpoint") != boss.get("checkpoint"):
        raise FallbackDispatchError("source checkpoint does not match BOSS ownership")
    requested_project = request.get("project_id")
    if requested_project is not None and requested_project != task.project_id:
        raise FallbackDispatchError("request project does not match the source packet")
    requested_attempt = request.get("attempt")
    if requested_attempt is not None and requested_attempt != task.attempt:
        raise FallbackDispatchError("request attempt does not match the source packet")
    work_id = request.get("work_id") or task.data.get("work_id") or task.task_id
    if not isinstance(work_id, str) or not work_id.strip():
        raise FallbackDispatchError("work_id must be a non-empty string")
    work_id = work_id.strip()
    if task.data.get("work_id") is not None and task.data.get("work_id") != work_id:
        raise FallbackDispatchError("request work does not match the source packet")

    failure = request.get("failure")
    if not isinstance(failure, Mapping):
        raise FallbackDispatchError("failure must be an object")
    category = policy.classify_failure(failure)
    source_summary = {
        "project_id": task.project_id,
        "task_id": task.task_id,
        "attempt": task.attempt,
        "work_id": work_id,
        "provider": task.provider,
    }
    if category not in policy.FALLBACK_CATEGORIES:
        decisions = {
            "source": {**source_summary, "running": False},
            "failure": dict(failure),
            "attempts": copy.deepcopy(request.get("attempts", [])),
            "required_capabilities": copy.deepcopy(
                request.get("required_capabilities", [])
            ),
            "provider_registry": {"providers": {}},
            "existing_successors": [],
            "dependency": None,
        }
        try:
            decision = policy.evaluate_fallback(decisions)
        except policy.FallbackPolicyError as exc:
            raise FallbackDispatchError(str(exc)) from exc
        return _halt(
            decision=decision,
            source=source_summary,
            reason=str(decision.get("reason") or category),
        )

    if task.provider != policy.PRIMARY_PROVIDER:
        raise FallbackDispatchError("fallback source provider must be deepseek")
    source_digest = _packet_digest(task.data)
    proof, review = _reviewed_failure_proof(
        root,
        request,
        boss=boss,
        source={
            "project_id": task.project_id,
            "task_id": task.task_id,
            "attempt": task.attempt,
        },
        packet_sha256=source_digest,
    )
    registry, capability_evidence = _capability_registry(root)
    primary_capability = failure.get("capability")
    if category == policy.MODEL_CAPABILITY_LIMIT and isinstance(primary_capability, str):
        registry_proof = capability_evidence.get(f"{task.provider}:{primary_capability}", {})
        for model_proof in (proof, registry_proof):
            verified_model = model_proof.get("model")
            if verified_model is not None and task.model != verified_model:
                raise FallbackDispatchError("Reviewed capability limit does not match the source model")
    queue = _queue(ctl, root)
    documented_preflight = (
        category == policy.MODEL_CAPABILITY_LIMIT
        and proof.get("kind")
        in {"official_provider_docs", "scoped_probe", "empirical_probe"}
        and not request.get("attempts", [])
    )
    source_receipt = _source_receipts(
        ctl,
        root,
        task,
        queue,
        allow_missing_runtime_preflight=documented_preflight,
    )
    _, worktree = _packet_worktree(task)
    source_writes = _source_writes(task.data, worktree, root)
    _reject_competing_work(
        queue,
        source_task_id=task.task_id,
        source_project_id=task.project_id,
        source_worktree=worktree,
        source_writes=source_writes,
    )

    synthetic_marker = task.data.get("fallback_synthetic_parity")
    named_simulation = (
        _synthetic_parity(task.data)
        and isinstance(synthetic_marker, Mapping)
        and synthetic_marker.get("product") is False
    )
    product_task = request.get(
        "product_task",
        False if named_simulation else task.data.get("product_task", True),
    )
    deterministic_simulation = request.get(
        "deterministic_simulation",
        True if named_simulation else task.data.get("deterministic_simulation", False),
    )
    synthetic_context = _synthetic_transport_conformance(
        task.data,
        request,
        category=category,
        proof=proof,
    )
    evaluation_request = {
        "source": {**source_summary, "running": False},
        "failure": {**dict(failure), "proof_ref": policy_proof_for_eval(proof)},
        "attempts": copy.deepcopy(request.get("attempts", [])),
        "required_capabilities": copy.deepcopy(request.get("required_capabilities")),
        "provider_registry": registry,
        "existing_successors": [],
        "dependency": copy.deepcopy(request.get("dependency")),
        "primary_provider": policy.PRIMARY_PROVIDER,
        "fallback_provider": FALLBACK_PROVIDER,
        "activity_kind": request.get("activity_kind"),
        "product_task": product_task,
        "deterministic_simulation": deterministic_simulation,
        "fallback_synthetic_parity": copy.deepcopy(synthetic_marker),
        "synthetic_transport_conformance": copy.deepcopy(synthetic_context),
    }
    try:
        decision = policy.evaluate_fallback(evaluation_request)
    except policy.FallbackPolicyError as exc:
        raise FallbackDispatchError(str(exc)) from exc
    if decision.get("eligible") is not True or decision.get("action") != policy.ACTION_FALLBACK:
        return _halt(
            decision=decision,
            source=source_summary,
            reason=str(decision.get("reason") or "fallback policy denied dispatch"),
        )

    packet = _fallback_packet(
        root=root,
        source=source_receipt,
        boss=boss,
        request=request,
        decision=decision,
        proof=proof,
        review=review,
        evidence=capability_evidence,
    )
    _validate_fallback_packet(packet, root)
    fallback_id = _nonempty(packet.get("task_id"), "fallback.task_id")
    fallback_path = _task_json_path(root, fallback_id)
    task_dir = fallback_path.parent
    _existing_fallback_conflict(
        ctl,
        root,
        queue,
        project_id=task.project_id,
        successor_id=fallback_id,
        binding=packet["fallback"]["binding"],
    )

    if fallback_path.exists():
        if not _same_packet(fallback_path, packet):
            raise FallbackDispatchError(
                "deterministic fallback task exists with different packet identity"
            )
    else:
        _atomic_json(ctl, fallback_path, packet)

    receipt = _exact_existing_receipt(task_dir, packet, root)
    registered_row = next(
        (
            row
            for row in queue["tasks"]
            if isinstance(row, Mapping) and row.get("task_id") == fallback_id
        ),
        None,
    )
    runtime_file = task_dir / "runtime.json"
    if receipt is not None:
        return {
            "schema_version": SCHEMA_VERSION,
            "state": "ALREADY_DISPATCHED",
            "reason": "durable fallback dispatch receipt already exists",
            "dispatched": False,
            "source": source_summary,
            "decision": decision,
            "fallback": copy.deepcopy(packet["fallback"]),
            "task_path": str(fallback_path),
            "dispatch_result": copy.deepcopy(receipt.get("dispatch_result")),
        }
    if isinstance(registered_row, Mapping):
        if (
            registered_row.get("project_id") != task.project_id
            or registered_row.get("attempt") != 1
            or registered_row.get("packet_sha256") != _packet_digest(packet)
        ):
            raise FallbackDispatchError("registered fallback packet identity changed")
        return {
            "schema_version": SCHEMA_VERSION,
            "state": "ALREADY_DISPATCHED",
            "reason": "exact fallback packet is already registered",
            "dispatched": False,
            "source": source_summary,
            "decision": decision,
            "fallback": copy.deepcopy(packet["fallback"]),
            "task_path": str(fallback_path),
            "dispatch_result": None,
        }
    if runtime_file.is_file():
        return {
            "schema_version": SCHEMA_VERSION,
            "state": "ALREADY_DISPATCHED",
            "reason": "fallback runtime receipt already exists",
            "dispatched": False,
            "source": source_summary,
            "decision": decision,
            "fallback": copy.deepcopy(packet["fallback"]),
            "task_path": str(fallback_path),
            "dispatch_result": None,
        }

    dispatcher = dispatch_fn or getattr(ctl, "dispatch", None)
    if not callable(dispatcher):
        raise FallbackDispatchError("controller does not provide dispatch")
    dispatch_result = dispatcher(fallback_path)
    if not isinstance(dispatch_result, Mapping):
        raise FallbackDispatchError("controller dispatch returned an invalid result")
    dispatch_result = dict(dispatch_result)
    receipt = {
        "schema_version": SCHEMA_VERSION,
        "task_id": fallback_id,
        "source_task_id": task.task_id,
        "source_attempt": task.attempt,
        "source_packet_sha256": source_digest,
        "packet_sha256": _packet_digest(packet),
        "dispatched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "dispatch_result": dispatch_result,
    }
    _atomic_json(ctl, task_dir / DISPATCH_RECEIPT_NAME, receipt)
    state = "QUEUED" if dispatch_result.get("status") == "QUEUED" else "DISPATCHED"
    return {
        "schema_version": SCHEMA_VERSION,
        "state": state,
        "reason": "exact fallback packet submitted to the existing controller",
        "dispatched": True,
        "source": source_summary,
        "decision": decision,
        "fallback": copy.deepcopy(packet["fallback"]),
        "task_path": str(fallback_path),
        "dispatch_result": dispatch_result,
    }


def policy_proof_for_eval(proof: Mapping[str, Any]) -> dict[str, Any]:
    """Return only fields accepted by the pure policy proof contract."""

    value = {
        key: proof[key]
        for key in (
            "kind",
            "id",
            "sha256",
            "immutable",
            "provider",
            "capability",
            "transport",
            "scope",
            "probe_id",
            "source_url",
            "url",
            "revision",
            "version",
            "synthetic",
        )
        if key in proof
    }
    return value


def _current_boss(
    root: Path,
    *,
    registry: Any,
    boss: Mapping[str, Any] | None,
) -> tuple[dict[str, Any], Any]:
    if registry is None:
        from devroom_boss import BossRegistry

        registry = BossRegistry(root)
    if boss is None:
        from devroom_boss import thread_identity

        thread = thread_identity(root)
        if not thread:
            raise FallbackDispatchError("use the exact native room BOSS session")
        current = registry.binding(thread)
        if not isinstance(current, Mapping):
            raise FallbackDispatchError("native BOSS project ownership is missing")
        return dict(current), registry
    if not isinstance(boss, Mapping):
        raise FallbackDispatchError("boss must be an object")
    thread_id = _nonempty(boss.get("thread_id"), "boss.thread_id")
    current = registry.binding(thread_id)
    if not isinstance(current, Mapping):
        raise FallbackDispatchError("native BOSS ownership is missing")
    for field in (
        "boss_id",
        "thread_id",
        "project_id",
        "workspace",
        "checkpoint",
        "generation",
        "status",
    ):
        if current.get(field) != boss.get(field):
            raise FallbackDispatchError("native BOSS ownership changed")
    return dict(current), registry


def _task_lock(ctl: Any, task_dir: Path) -> Any:
    """Reuse the controller's nonblocking task lock when it is available."""

    factory = getattr(ctl, "attempt_lock", None)
    return factory(task_dir) if callable(factory) else contextlib.nullcontext()


def dispatch_fallback(
    ctl: Any,
    request: Mapping[str, Any],
    *,
    boss: Mapping[str, Any] | None = None,
    registry: Any = None,
    boss_lock_held: bool = False,
    dispatch_fn: Callable[[Path], Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Validate one reviewed fallback and submit it through ``devroom.dispatch``.

    The caller should keep the existing BOSS project lock for the duration of
    the operation.  Set ``boss_lock_held=True`` when the CLI wrapper already
    owns that shared lock, avoiding nested controller locks.  Source and target
    task locks remain owned by the existing controller dispatch path.
    """

    if not isinstance(request, Mapping):
        raise FallbackDispatchError("fallback request must be an object")
    root_value = getattr(ctl, "ROOT", None)
    if root_value is None:
        raise FallbackDispatchError("controller ROOT is missing")
    root = Path(root_value).resolve(strict=False)
    current, registry = _current_boss(root, registry=registry, boss=boss)
    if current.get("status") != "ACTIVE":
        raise FallbackDispatchError("native BOSS project is not ACTIVE")
    if boss is not None:
        for field in ("boss_id", "project_id", "generation", "checkpoint"):
            if request.get(field) is not None and request.get(field) != current.get(field):
                raise FallbackDispatchError(f"request {field} does not match BOSS ownership")
    project = _nonempty(current.get("project_id"), "boss.project_id")
    lock = (
        contextlib.nullcontext()
        if boss_lock_held
        else registry.lock(f"project-{project}", exclusive=False, nonblocking=True)
    )
    with lock:
        current, _ = _current_boss(root, registry=registry, boss=current)
        if current.get("status") != "ACTIVE":
            raise FallbackDispatchError("native BOSS project is not ACTIVE")
        source_id = _nonempty(request.get("source_task_id"), "source_task_id")
        source_path = _task_json_path(root, source_id)
        source_task = _task_from_json(ctl, source_path.resolve(strict=True), root)
        with _task_lock(ctl, source_task.task_dir):
            # Reload after acquiring the source lock so packet identity and BOSS
            # generation are checked against the exact state we are preparing.
            current, _ = _current_boss(root, registry=registry, boss=current)
            return _dispatch_locked(
                ctl,
                request,
                root=root,
                boss=current,
                dispatch_fn=dispatch_fn,
            )


fallback_dispatch = dispatch_fallback


__all__ = [
    "CAPABILITY_CONFIG_RELATIVE",
    "DISPATCH_RECEIPT_NAME",
    "FALLBACK_PROVIDER",
    "FALLBACK_WORKER_TYPE",
    "FallbackDispatchError",
    "SCHEMA_VERSION",
    "SYNTHETIC_PARITY_NAME",
    "dispatch_fallback",
    "fallback_dispatch",
]
