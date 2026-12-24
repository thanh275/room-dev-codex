#!/usr/bin/env python3
"""Task-opt-in tmux transport for a real Codex CLI TUI.

The controller app-server remains an ordinary child of devroom.py.  This
module only moves the native ``codex ... resume`` TUI into a private tmux
pane so a lost Terminal client does not terminate that TUI.

Production use is deliberately narrow:

* enabled by an exact task ``tui_transport`` override or by an enabled,
  project-allowlisted room policy; absent/off policy defaults to Terminal;
* pinned to the official tmux 3.6a macOS arm64 executable;
* one explicit ``-S`` socket in a task-private 0700 directory;
* no default tmux server, environment-selected socket, or global config;
* no pane capture and no synthetic key injection.
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import fcntl
import hashlib

from devroom_process_identity import fingerprint_exit_proven, fingerprint_matches, ps_environment
import json
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Mapping, Sequence


OFFICIAL_SOURCE = (
    "https://github.com/tmux/tmux-builds/releases/download/"
    "v3.6a/tmux-3.6a-macos-arm64.tar.gz"
)
OFFICIAL_ARCHIVE_SHA256 = (
    "12b5b9f8696e1286897d946649c0a80d0169dd76e018d34476a1fbd34de89a0f"
)
OFFICIAL_BINARY_SHA256 = (
    "222c271765051c8c9131584ce3ead1725d51f6a53ba173b9fa035ef1b4f782f8"
)
EXPECTED_VERSION = "tmux 3.6a"
UNIX_SOCKET_PATH_LIMIT = 100
ROOM_PINNED_BINARY_RELATIVE = Path("tools/tmux-3.6a/bin/tmux")
TASK_PINNED_BINARY_RELATIVE = Path("tools/tmux-3.6a/bin/tmux")
ROOM_TRANSPORT_POLICY_RELATIVE = Path("config/tmux-policy.json")
TRANSPORT_MODES = {"terminal", "tmux"}
POLICY_ALLOWLIST_KEYS = (
    "project_allowlist",
    "allowlist_project_ids",
    "project_ids",
)
SESSION_RE = re.compile(r"^\$[0-9]+$")
PANE_RE = re.compile(r"^%[0-9]+$")
TTY_RE = re.compile(r"^/dev/[A-Za-z0-9._/-]+$")
TRANSPORT_RE = re.compile(r"^[0-9a-f]{16}$")
IDENTITY_FORMAT = (
    "#{session_name}|#{session_id}|#{pane_id}|#{pane_pid}|"
    "#{pane_tty}|#{pid}|#{pane_dead}"
)
SECRET_NAME_PARTS = ("TOKEN", "SECRET", "PASSWORD", "API_KEY", "ACCESS_KEY")


class TmuxError(RuntimeError):
    """Expected tmux transport failure with a stable machine-readable code."""

    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


class AttachFailed(TmuxError):
    def __init__(self, detail: str):
        super().__init__("TMUX_ATTACH_FAILED", detail)


class _ProcBsdInfo(ctypes.Structure):
    _fields_ = [
        ("pbi_flags", ctypes.c_uint32),
        ("pbi_status", ctypes.c_uint32),
        ("pbi_xstatus", ctypes.c_uint32),
        ("pbi_pid", ctypes.c_uint32),
        ("pbi_ppid", ctypes.c_uint32),
        ("pbi_uid", ctypes.c_uint32),
        ("pbi_gid", ctypes.c_uint32),
        ("pbi_ruid", ctypes.c_uint32),
        ("pbi_rgid", ctypes.c_uint32),
        ("pbi_svuid", ctypes.c_uint32),
        ("pbi_svgid", ctypes.c_uint32),
        ("rfu_1", ctypes.c_uint32),
        ("pbi_comm", ctypes.c_char * 16),
        ("pbi_name", ctypes.c_char * 32),
        ("pbi_nfiles", ctypes.c_uint32),
        ("pbi_pgid", ctypes.c_uint32),
        ("pbi_pjobc", ctypes.c_uint32),
        ("e_tdev", ctypes.c_uint32),
        ("e_tpgid", ctypes.c_uint32),
        ("pbi_nice", ctypes.c_int32),
        ("pbi_start_tvsec", ctypes.c_uint64),
        ("pbi_start_tvusec", ctypes.c_uint64),
    ]


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_digest(value: Any) -> str:
    encoded = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def atomic_write_json(path: Path, value: Any, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, mode)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(value, handle, indent=2, sort_keys=True, ensure_ascii=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        with contextlib.suppress(FileNotFoundError):
            temporary.unlink()


def read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise TmuxError("TMUX_RECEIPT_INVALID", f"cannot read {path}") from exc
    if not isinstance(value, dict):
        raise TmuxError("TMUX_RECEIPT_INVALID", f"{path} is not an object")
    return value


def sanitized_environment(base: Mapping[str, str] | None = None) -> dict[str, str]:
    """Keep runtime basics while excluding credential-shaped variables."""

    source = base or os.environ
    result: dict[str, str] = {}
    for key, value in source.items():
        upper = key.upper()
        if upper.startswith(("TMUX", "CODEX_", "OPENAI_", "DEEPSEEK_")):
            continue
        if any(part in upper for part in SECRET_NAME_PARTS):
            continue
        result[key] = value
    result.pop("CODEX_HOME", None)
    result.setdefault("PATH", "/usr/bin:/bin")
    return result


def _path_within(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _require_private_directory(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    details = path.lstat()
    if stat.S_ISLNK(details.st_mode) or not stat.S_ISDIR(details.st_mode):
        raise TmuxError("TMUX_SOCKET_UNSAFE", f"{path} is not a directory")
    if details.st_uid != os.geteuid():
        raise TmuxError("TMUX_SOCKET_UNSAFE", f"{path} is not owned by this user")
    if stat.S_IMODE(details.st_mode) != 0o700:
        path.chmod(0o700)
        details = path.lstat()
    if stat.S_IMODE(details.st_mode) != 0o700:
        raise TmuxError("TMUX_SOCKET_UNSAFE", f"{path} is not mode 0700")


def transport_enabled(task: Any) -> bool:
    raw = task.data.get("tui_transport")
    if raw in (None, False, "terminal", "pty"):
        return False
    if raw == "tmux":
        return True
    if isinstance(raw, dict):
        mode = raw.get("mode")
        enabled = raw.get("enabled", True)
        if mode == "tmux" and isinstance(enabled, bool):
            return enabled
    raise TmuxError(
        "TMUX_OPT_IN_INVALID",
        'task field tui_transport must be "tmux" or {"mode":"tmux","enabled":true}',
    )


def transport_config(task: Any) -> dict[str, Any]:
    raw = task.data.get("tui_transport")
    if raw == "tmux":
        return {}
    if isinstance(raw, dict) and raw.get("mode") == "tmux":
        config = dict(raw)
        config.pop("mode", None)
        config.pop("enabled", None)
        return config
    if not transport_enabled(task):
        return {}
    raise TmuxError("TMUX_OPT_IN_INVALID", "invalid tui_transport configuration")


def task_transport(task: Any) -> str:
    return "tmux" if transport_enabled(task) else "terminal"


def room_transport_policy(task: Any) -> dict[str, Any]:
    path = Path(task.root) / ROOM_TRANSPORT_POLICY_RELATIVE
    if not path.exists() and not path.is_symlink():
        return {
            "enabled": False,
            "default_transport": "terminal",
            "project_allowlist": [],
            "path": str(path),
        }
    try:
        details = path.lstat()
        if stat.S_ISLNK(details.st_mode) or not stat.S_ISREG(details.st_mode):
            raise ValueError("policy is not a regular file")
        if details.st_size > 64 * 1024:
            raise ValueError("policy exceeds 64 KiB")
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise TmuxError(
            "TMUX_POLICY_INVALID",
            f"cannot read room transport policy {path}: {exc}",
        ) from exc
    if not isinstance(value, dict) or value.get("schema_version") != 1:
        raise TmuxError(
            "TMUX_POLICY_INVALID",
            "room transport policy must be a schema_version 1 object",
        )
    enabled = value.get("enabled", False)
    default = value.get("default_transport", "terminal")
    if not isinstance(enabled, bool):
        raise TmuxError("TMUX_POLICY_INVALID", "enabled must be boolean")
    if not isinstance(default, str) or default not in TRANSPORT_MODES:
        raise TmuxError(
            "TMUX_POLICY_INVALID",
            "default_transport must be 'terminal' or 'tmux'",
        )
    present_allowlists = [key for key in POLICY_ALLOWLIST_KEYS if key in value]
    if enabled and (
        "default_transport" not in value
        or "enabled" not in value
        or not present_allowlists
    ):
        raise TmuxError(
            "TMUX_POLICY_INVALID",
            "enabled policy requires default_transport, enabled, and one project allowlist",
        )
    if len(present_allowlists) > 1:
        raise TmuxError(
            "TMUX_POLICY_INVALID",
            "room transport policy has ambiguous project allowlists",
        )
    allowlist = value.get(present_allowlists[0], []) if present_allowlists else []
    if (
        not isinstance(allowlist, list)
        or not all(isinstance(item, str) and item for item in allowlist)
        or len(allowlist) != len(set(allowlist))
    ):
        raise TmuxError(
            "TMUX_POLICY_INVALID",
            "project allowlist must contain unique non-empty strings",
        )
    return {
        "enabled": enabled,
        "default_transport": default,
        "project_allowlist": list(allowlist),
        "path": str(path),
        "sha256": sha256_file(path),
    }


def _initial_transport_selection(task: Any) -> tuple[str, dict[str, Any]]:
    if "tui_transport" in task.data:
        return task_transport(task), {"source": "task_packet"}
    policy = room_transport_policy(task)
    if (
        policy["enabled"]
        and task.project_id in policy["project_allowlist"]
    ):
        return policy["default_transport"], {
            "source": "room_policy",
            "policy_path": policy["path"],
            "policy_sha256": policy["sha256"],
        }
    return "terminal", {"source": "default"}


def initial_transport(task: Any) -> tuple[str, str]:
    mode, selection = _initial_transport_selection(task)
    return mode, str(selection["source"])


def _runtime_evidence_transport(runtime: Mapping[str, Any]) -> str | None:
    if isinstance(runtime.get("tmux_transport"), dict):
        return "tmux"
    if any(
        runtime.get(key)
        for key in (
            "tui_launch",
            "tui_launch_history",
            "tui_terminal_receipt",
            "tui_pid",
            "tui_supervisor_pid",
        )
    ):
        return "terminal"
    return None


def selected_transport(task: Any, runtime: Mapping[str, Any]) -> str:
    """Return the launch transport pinned by runtime or derived for a legacy launch."""

    persisted = runtime.get("tui_transport")
    if persisted is not None:
        if not isinstance(persisted, str) or persisted not in TRANSPORT_MODES:
            raise TmuxError(
                "TMUX_TRANSPORT_SELECTION_INVALID",
                "runtime tui_transport must be 'terminal' or 'tmux'",
            )
        if (
            persisted == "terminal"
            and isinstance(runtime.get("tmux_transport"), dict)
        ):
            raise TmuxError(
                "TMUX_TRANSPORT_SELECTION_CONFLICT",
                "runtime pins terminal but still has a tmux launch descriptor",
            )
        return persisted

    evidence = _runtime_evidence_transport(runtime)
    if evidence is not None:
        # Workers launched before transport pinning keep their original transport.
        return evidence
    return initial_transport(task)[0]


def pin_transport(
    task: Any,
    runtime: dict[str, Any],
    *,
    previous_runtime: Mapping[str, Any] | None = None,
) -> str:
    """Persist the first transport decision so later packet/default changes cannot switch it."""

    persisted = runtime.get("tui_transport")
    if persisted is None:
        initial_metadata: dict[str, Any] = {}
        previous_selection = (
            previous_runtime.get("tui_transport_selection")
            if isinstance(previous_runtime, Mapping)
            else None
        )
        previous_mode = (
            selected_transport(task, previous_runtime)
            if isinstance(previous_runtime, Mapping)
            and (
                previous_runtime.get("tui_transport") is not None
                or _runtime_evidence_transport(previous_runtime) is not None
            )
            else None
        )
        if previous_mode is not None:
            mode = previous_mode
            source = (
                previous_selection.get("source")
                if isinstance(previous_selection, dict)
                and isinstance(previous_selection.get("source"), str)
                else "previous_runtime"
            )
        else:
            evidence = _runtime_evidence_transport(runtime)
            if evidence is not None:
                mode = evidence
                source = "legacy_tmux_runtime" if mode == "tmux" else "legacy_launch"
            else:
                mode, initial_metadata = _initial_transport_selection(task)
                source = str(initial_metadata["source"])
        runtime["tui_transport"] = mode
        runtime["tui_transport_selection"] = {
            "schema_version": 1,
            "mode": mode,
            "selected_at": utc_now(),
            "source": source,
        }
        for key in ("policy_path", "policy_sha256"):
            if isinstance(initial_metadata.get(key), str):
                runtime["tui_transport_selection"][key] = initial_metadata[key]
        if isinstance(previous_selection, dict):
            for key in ("policy_path", "policy_sha256"):
                if isinstance(previous_selection.get(key), str):
                    runtime["tui_transport_selection"][key] = previous_selection[key]
        return mode
    mode = selected_transport(task, runtime)
    selection = runtime.get("tui_transport_selection")
    if isinstance(selection, dict) and selection.get("mode") not in (None, mode):
        raise TmuxError(
            "TMUX_TRANSPORT_SELECTION_INVALID",
            "runtime transport metadata disagrees with tui_transport",
        )
    return mode


def _launch_suffix(terminal_receipt: Path) -> str:
    readable = re.sub(r"[^a-z0-9]+", "-", terminal_receipt.stem.lower()).strip("-")
    readable = (readable or "launch")[:28]
    identity = hashlib.sha256(str(terminal_receipt.resolve()).encode()).hexdigest()[:16]
    return f"{readable}-{identity}"


def transport_paths(task: Any, terminal_receipt: Path) -> dict[str, str]:
    suffix = _launch_suffix(terminal_receipt)
    socket_parent = task.task_dir / "tmux"
    socket_path = socket_parent / f"{suffix[:40]}.sock"
    if len(os.fsencode(str(socket_path))) > UNIX_SOCKET_PATH_LIMIT:
        task_identity = hashlib.sha256(
            str(task.task_dir.resolve()).encode()
        ).hexdigest()[:12]
        socket_parent = Path("/private/tmp") / (
            f"pdt-{os.geteuid()}-{task_identity}"
        )
        socket_path = socket_parent / f"{suffix.rsplit('-', 1)[-1]}.sock"
    if len(os.fsencode(str(socket_path))) > UNIX_SOCKET_PATH_LIMIT:
        raise TmuxError(
            "TMUX_SOCKET_TOO_LONG",
            f"private socket path exceeds {UNIX_SOCKET_PATH_LIMIT} bytes",
        )
    return {
        "launch_id": suffix,
        "socket_path": str(socket_path),
        "socket_dir": str(socket_parent),
        "spec_path": str(task.task_dir / "tmux" / f"{suffix}.launch.json"),
        "transport_receipt": str(
            task.task_dir / "tmux" / f"{suffix}.receipt.json"
        ),
        "pane_receipt": str(task.task_dir / "tmux" / f"{suffix}.pane.json"),
        "terminal_receipt": str(terminal_receipt),
        "session_name": (
            f"devroom-{re.sub(r'[^A-Za-z0-9_-]+', '-', task.worker_id)[:24]}-"
            f"{suffix.rsplit('-', 1)[-1][:8]}"
        ),
    }


def runtime_descriptor(task: Any, terminal_receipt: Path) -> dict[str, Any]:
    paths = transport_paths(task, terminal_receipt)
    return {
        "schema_version": 1,
        "transport": "tmux",
        "task_id": task.task_id,
        "attempt": task.attempt,
        "id": paths["launch_id"],
        **paths,
    }


def _validate_pinned_binary(
    binary: Path,
    *,
    owner_only: bool,
    invalid_code: str = "TMUX_BINARY_INVALID",
    checksum_code: str = "TMUX_BINARY_CHECKSUM",
    version_code: str = "TMUX_VERSION_MISMATCH",
) -> dict[str, Any]:
    details = binary.lstat()
    if stat.S_ISLNK(details.st_mode) or not stat.S_ISREG(details.st_mode):
        raise TmuxError(invalid_code, f"{binary} is not a regular file")
    if (
        details.st_uid != os.geteuid()
        or not details.st_mode & stat.S_IXUSR
        or (owner_only and details.st_mode & 0o077)
    ):
        raise TmuxError(
            invalid_code,
            (
                f"{binary} is not an owner-only executable"
                if owner_only
                else f"{binary} is not owner-executable"
            ),
        )
    digest = sha256_file(binary)
    if digest != OFFICIAL_BINARY_SHA256:
        raise TmuxError(
            checksum_code,
            f"binary sha256 {digest} != pinned {OFFICIAL_BINARY_SHA256}",
        )
    completed = subprocess.run(
        [str(binary), "-V"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=5,
        check=False,
    )
    version = completed.stdout.strip()
    if completed.returncode != 0 or version != EXPECTED_VERSION:
        raise TmuxError(
            version_code,
            f"expected {EXPECTED_VERSION}, observed {version!r}",
        )
    return {
        "path": str(binary),
        "sha256": digest,
        "version": version,
        "source": OFFICIAL_SOURCE,
        "archive_sha256": OFFICIAL_ARCHIVE_SHA256,
    }


def _safe_task_tool_directory(task: Any, relative: Path) -> Path:
    task_dir = task.task_dir.resolve()
    current = task_dir
    for part in relative.parts:
        current = current / part
        if current.exists() or current.is_symlink():
            details = current.lstat()
            if stat.S_ISLNK(details.st_mode) or not stat.S_ISDIR(details.st_mode):
                raise TmuxError(
                    "TMUX_PROVISION_UNSAFE",
                    f"{current} is not a task-owned directory",
                )
            if details.st_uid != os.geteuid():
                raise TmuxError(
                    "TMUX_PROVISION_UNSAFE",
                    f"{current} is not owned by this user",
                )
            if details.st_mode & 0o022:
                raise TmuxError(
                    "TMUX_PROVISION_UNSAFE",
                    f"{current} is group/world writable",
                )
        else:
            current.mkdir(mode=0o700)
        resolved = current.resolve()
        if not _path_within(resolved, task_dir):
            raise TmuxError(
                "TMUX_PROVISION_UNSAFE",
                f"{resolved} escapes the task directory",
            )
    return current


def _room_pinned_binary(task: Any) -> Path:
    root = Path(task.root).resolve()
    source = root / ROOM_PINNED_BINARY_RELATIVE
    if not source.exists() and not source.is_symlink():
        raise TmuxError(
            "TMUX_BINARY_SOURCE_MISSING",
            f"owner-only room pin is missing at {source}",
        )
    if not _path_within(source.parent.resolve(), root):
        raise TmuxError(
            "TMUX_BINARY_SOURCE_UNSAFE",
            f"{source} escapes the room root",
        )
    current = root
    for part in source.parent.relative_to(root).parts:
        current = current / part
        details = current.lstat()
        if stat.S_ISLNK(details.st_mode) or not stat.S_ISDIR(details.st_mode):
            raise TmuxError(
                "TMUX_BINARY_SOURCE_UNSAFE",
                f"{current} is not a room directory",
            )
        if details.st_uid != os.geteuid() or details.st_mode & 0o022:
            raise TmuxError(
                "TMUX_BINARY_SOURCE_UNSAFE",
                f"{current} is not an owner-controlled directory",
            )
    _validate_pinned_binary(
        source,
        owner_only=True,
        invalid_code="TMUX_BINARY_SOURCE_UNSAFE",
        checksum_code="TMUX_BINARY_SOURCE_CHECKSUM",
        version_code="TMUX_BINARY_SOURCE_VERSION",
    )
    return source


def _provision_atomic(task: Any, source: Path, target: Path) -> dict[str, Any]:
    parent = _safe_task_tool_directory(task, TASK_PINNED_BINARY_RELATIVE.parent)
    lock_path = parent.parent / ".provision.lock"
    with _prepare_lock(lock_path):
        if target.exists() or target.is_symlink():
            # A concurrent provider won the race. That pin must be independently valid.
            return _validate_pinned_binary(target, owner_only=False)

        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{target.name}.",
            suffix=".tmp",
            dir=parent,
        )
        temporary = Path(temporary_name)
        try:
            source_fd = os.open(
                source,
                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
            )
            with os.fdopen(source_fd, "rb") as source_handle:
                source_stat = os.fstat(source_handle.fileno())
                if (
                    not stat.S_ISREG(source_stat.st_mode)
                    or source_stat.st_uid != os.geteuid()
                    or source_stat.st_mode & 0o077
                ):
                    raise TmuxError(
                        "TMUX_BINARY_SOURCE_UNSAFE",
                        f"{source} changed while it was being provisioned",
                    )
                with os.fdopen(descriptor, "wb") as target_handle:
                    descriptor = -1
                    for chunk in iter(lambda: source_handle.read(1024 * 1024), b""):
                        target_handle.write(chunk)
                    target_handle.flush()
                    os.fchmod(target_handle.fileno(), 0o700)
                    os.fsync(target_handle.fileno())
            _validate_pinned_binary(
                temporary,
                owner_only=True,
                invalid_code="TMUX_PROVISION_STAGE_INVALID",
                checksum_code="TMUX_PROVISION_STAGE_CHECKSUM",
                version_code="TMUX_PROVISION_STAGE_VERSION",
            )
            os.replace(temporary, target)
            directory_fd = os.open(parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            with contextlib.suppress(FileNotFoundError):
                temporary.unlink()

    receipt = {
        "schema_version": 1,
        "state": "PROVISIONED",
        "task_id": task.task_id,
        "attempt": task.attempt,
        "source": str(source),
        "source_sha256": OFFICIAL_BINARY_SHA256,
        "archive_sha256": OFFICIAL_ARCHIVE_SHA256,
        "target": str(target),
        "target_sha256": OFFICIAL_BINARY_SHA256,
        "version": EXPECTED_VERSION,
        "mode": "0700",
        "provisioned_at": utc_now(),
    }
    atomic_write_json(
        task.task_dir
        / TASK_PINNED_BINARY_RELATIVE.parent.parent
        / "provision.json",
        receipt,
    )
    return _validate_pinned_binary(target, owner_only=False)


def provision_binary(task: Any) -> dict[str, Any]:
    target = task.task_dir.resolve() / TASK_PINNED_BINARY_RELATIVE
    if target.exists() or target.is_symlink():
        return _validate_pinned_binary(target, owner_only=False)
    source = _room_pinned_binary(task)
    return _provision_atomic(task, source, target)


def _task_local_binary(task: Any, configured: Any) -> Path:
    candidates: list[Path] = []
    if configured is not None:
        if not isinstance(configured, str) or not configured:
            raise TmuxError("TMUX_BINARY_INVALID", "binary must be a path string")
        candidates.append(Path(configured).expanduser())
    candidates.extend(
        [
            task.task_dir / "tools" / "tmux-3.6a" / "bin" / "tmux",
            task.task_dir / "tools" / "tmux-3.6a" / "tmux",
            task.cwd / ".task-tools" / "tmux-3.6a" / "bin" / "tmux",
        ]
    )
    allowed_roots = [task.task_dir.resolve(), task.cwd.resolve()]
    allowed_roots.extend(path.resolve() for path in task.output_dirs)
    for candidate in candidates:
        if not candidate.is_absolute():
            candidate = (task.cwd / candidate).resolve()
        if not candidate.exists():
            continue
        resolved = candidate.resolve()
        if not any(_path_within(resolved, root) for root in allowed_roots):
            raise TmuxError(
                "TMUX_BINARY_NOT_TASK_LOCAL",
                f"{resolved} is outside task-owned directories",
            )
        return resolved
    if configured is not None:
        raise TmuxError(
            "TMUX_BINARY_MISSING",
            f"configured task-local tmux binary is missing: {configured}",
        )
    return Path(provision_binary(task)["path"])


def resolve_binary(task: Any, config: Mapping[str, Any] | None = None) -> dict[str, Any]:
    config = dict(config or {})
    binary = _task_local_binary(task, config.get("binary"))
    return _validate_pinned_binary(binary, owner_only=False)


def _validate_spec(spec: Mapping[str, Any]) -> None:
    required_strings = (
        "task_id",
        "transport_id",
        "session_name",
        "socket_path",
        "socket_dir",
        "transport_receipt",
        "pane_receipt",
        "terminal_receipt",
        "spec_path",
    )
    for key in required_strings:
        if not isinstance(spec.get(key), str) or not spec[key]:
            raise TmuxError("TMUX_SPEC_INVALID", f"missing {key}")
    native = spec.get("native_command")
    if (
        not isinstance(native, list)
        or not native
        or not all(isinstance(item, str) and item for item in native)
    ):
        raise TmuxError("TMUX_SPEC_INVALID", "native_command must be a string array")
    if not Path(spec["socket_path"]).is_absolute():
        raise TmuxError("TMUX_SOCKET_UNSAFE", "socket path must be absolute")
    if Path(spec["socket_path"]).name in {"default", "tmux-0"}:
        raise TmuxError("TMUX_SOCKET_UNSAFE", "default tmux socket is forbidden")
    if Path(spec["socket_path"]).parent != Path(spec["socket_dir"]):
        raise TmuxError("TMUX_SOCKET_UNSAFE", "socket must be in its declared directory")
    binary = spec.get("tmux_binary")
    if not isinstance(binary, dict) or binary.get("sha256") != OFFICIAL_BINARY_SHA256:
        raise TmuxError("TMUX_SPEC_INVALID", "tmux binary pin is missing")


def spec_digest(spec: Mapping[str, Any]) -> str:
    return canonical_digest(
        {
            "schema_version": spec.get("schema_version"),
            "task_id": spec.get("task_id"),
            "attempt": spec.get("attempt"),
            "transport_id": spec.get("transport_id"),
            "session_name": spec.get("session_name"),
            "socket_path": spec.get("socket_path"),
            "native_command": spec.get("native_command"),
            "tmux_binary": spec.get("tmux_binary"),
        }
    )


def _prepare_lock(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = path.open("a+")
    os.fchmod(handle.fileno(), 0o600)
    fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
    return handle


def prepare_launch(
    task: Any,
    terminal_receipt: Path,
    native_command: Sequence[str],
    *,
    transport: str | None = None,
    binary_resolver: Callable[[Any, Mapping[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    selected = transport if transport is not None else task_transport(task)
    if selected not in TRANSPORT_MODES:
        raise TmuxError(
            "TMUX_TRANSPORT_SELECTION_INVALID",
            "transport must be 'terminal' or 'tmux'",
        )
    if selected != "tmux":
        raise TmuxError("TMUX_NOT_OPTED_IN", "selected transport is not tmux")
    config = transport_config(task)
    binary = (binary_resolver or resolve_binary)(task, config)
    descriptor = runtime_descriptor(task, terminal_receipt)
    socket_path = Path(descriptor["socket_path"])
    _require_private_directory(Path(descriptor["socket_dir"]))
    spec_path = Path(descriptor["spec_path"])
    spec = {
        "schema_version": 1,
        "task_id": task.task_id,
        "attempt": task.attempt,
        "transport_id": descriptor["id"],
        "session_name": descriptor["session_name"],
        "socket_path": descriptor["socket_path"],
        "socket_dir": descriptor["socket_dir"],
        "transport_receipt": descriptor["transport_receipt"],
        "pane_receipt": descriptor["pane_receipt"],
        "terminal_receipt": descriptor["terminal_receipt"],
        "spec_path": descriptor["spec_path"],
        "native_command": list(native_command),
        "tmux_binary": binary,
        "created_at": utc_now(),
    }
    _validate_spec(spec)
    lock_path = spec_path.with_suffix(".prepare.lock")
    with _prepare_lock(lock_path):
        atomic_write_json(spec_path, spec)
    return {
        **descriptor,
        "spec_sha256": sha256_file(spec_path),
        "tmux_binary": binary,
    }


def terminal_command(
    task: Any,
    terminal_receipt: Path,
    native_command: Sequence[str],
    title: str,
    *,
    transport: str | None = None,
    binary_resolver: Callable[[Any, Mapping[str, Any]], dict[str, Any]] | None = None,
) -> list[str]:
    prepared = prepare_launch(
        task,
        terminal_receipt,
        native_command,
        transport=transport,
        binary_resolver=binary_resolver,
    )
    return terminal_attach_command(
        terminal_receipt,
        title,
        Path(prepared["spec_path"]),
    )


def terminal_attach_command(
    terminal_receipt: Path,
    title: str,
    spec_path: Path,
) -> list[str]:
    attach = [
        sys.executable,
        str(Path(__file__).resolve()),
        "attach",
        str(spec_path),
    ]
    return [
        sys.executable,
        str(Path(__file__).resolve().with_name("devroom_tui.py")),
        "devroom-tui-title-restore",
        title,
        str(terminal_receipt),
        *attach,
    ]


def connected_clients(runtime: Mapping[str, Any]) -> list[dict[str, Any]]:
    receipt = load_transport(runtime)
    descriptor = runtime.get("tmux_transport")
    if not receipt or not isinstance(descriptor, dict):
        return []
    spec = read_json(Path(descriptor["spec_path"]))
    _validate_spec(spec)
    completed = _run(
        tmux_argv(
            Path(spec["tmux_binary"]["path"]),
            Path(spec["socket_path"]),
            "list-clients",
            "-F",
            "#{client_tty}|#{client_pid}|#{client_session}",
        ),
        cwd=Path(spec["socket_dir"]),
        env=_safe_launch_environment(),
    )
    if completed.returncode == 1 and not completed.stdout.strip():
        return []
    _require_ok(completed, "list-clients")
    clients: list[dict[str, Any]] = []
    for line in completed.stdout.splitlines():
        parts = line.split("|")
        if (
            len(parts) != 3
            or not TTY_RE.fullmatch(parts[0])
            or not parts[1].isdigit()
            or parts[2] != spec["session_name"]
        ):
            raise TmuxError("TMUX_CLIENT_IDENTITY", "malformed client identity")
        clients.append(
            {"tty": parts[0], "pid": int(parts[1]), "session": parts[2]}
        )
    return clients


def _safe_launch_environment() -> dict[str, str]:
    env = sanitized_environment()
    env["LANG"] = "C.UTF-8"
    env["LC_ALL"] = "C.UTF-8"
    env["LC_CTYPE"] = "C.UTF-8"
    env["TERM"] = "xterm-256color"
    env.pop("TMUX", None)
    env.pop("TMUX_PANE", None)
    env.pop("TMUX_TMPDIR", None)
    return env


def tmux_argv(binary: Path, socket_path: Path, *arguments: str) -> list[str]:
    if not binary.is_absolute() or not socket_path.is_absolute():
        raise TmuxError("TMUX_ARGUMENT_UNSAFE", "binary and socket must be absolute")
    if len(os.fsencode(str(socket_path))) > UNIX_SOCKET_PATH_LIMIT:
        raise TmuxError("TMUX_SOCKET_TOO_LONG", str(socket_path))
    return [
        str(binary),
        "-S",
        str(socket_path),
        "-f",
        "/dev/null",
        *arguments,
    ]


def _run(
    argv: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    timeout: float = 10.0,
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            list(argv),
            cwd=cwd,
            env=dict(env),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise TmuxError("TMUX_COMMAND_FAILED", f"{type(exc).__name__}: {exc}") from exc


def _run_attach(
    argv: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    timeout: float | None = None,
) -> subprocess.CompletedProcess[str]:
    """Attach through the caller's TTY without buffering pane screen content."""

    try:
        return subprocess.run(
            list(argv),
            cwd=cwd,
            env=dict(env),
            stdin=None,
            stdout=None,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise TmuxError("TMUX_ATTACH_FAILED", f"{type(exc).__name__}: {exc}") from exc


def _require_ok(
    completed: subprocess.CompletedProcess[str], operation: str
) -> str:
    if completed.returncode != 0:
        raise TmuxError(
            "TMUX_COMMAND_FAILED",
            f"{operation} exited {completed.returncode}: "
            f"{completed.stderr.strip()[:500]}",
        )
    return completed.stdout.strip()


def parse_identity(text: str) -> dict[str, Any]:
    fields = text.strip().split("|")
    if len(fields) != 7:
        raise TmuxError("TMUX_IDENTITY_INVALID", "identity has wrong field count")
    name, session_id, pane_id, pane_pid, pane_tty, server_pid, dead = fields
    if (
        not name
        or not SESSION_RE.fullmatch(session_id)
        or not PANE_RE.fullmatch(pane_id)
        or not pane_pid.isdigit()
        or not int(pane_pid) > 1
        or not TTY_RE.fullmatch(pane_tty)
        or not server_pid.isdigit()
        or not int(server_pid) > 1
        or dead not in {"0", "1"}
    ):
        raise TmuxError("TMUX_IDENTITY_INVALID", "identity fields are malformed")
    return {
        "session_name": name,
        "session_id": session_id,
        "pane_id": pane_id,
        "pane_pid": int(pane_pid),
        "pane_tty": pane_tty,
        "server_pid": int(server_pid),
        "pane_dead": dead == "1",
    }


def _identity(
    binary: Path,
    spec: Mapping[str, Any],
    env: Mapping[str, str],
    cwd: Path,
) -> dict[str, Any] | None:
    completed = _run(
        tmux_argv(
            binary,
            Path(spec["socket_path"]),
            "display-message",
            "-p",
            "-t",
            f"={spec['session_name']}:",
            IDENTITY_FORMAT,
        ),
        cwd=cwd,
        env=env,
    )
    if completed.returncode != 0:
        return None
    return parse_identity(completed.stdout)


def process_fingerprint(pid: Any) -> str | None:
    current, _ = observe_process(pid)
    return current


def observe_process(pid: Any) -> tuple[str | None, bool]:
    if not isinstance(pid, int) or pid <= 1:
        return None, False
    try:
        completed = subprocess.run(
            ["/bin/ps", "-ww", "-p", str(pid), "-o", "lstart=,command="],
            env=ps_environment(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return _observe_process_libproc(pid)
    value = completed.stdout.strip()
    if completed.returncode == 0 and value:
        return value, True
    if completed.returncode in {0, 1} and not value:
        return None, True
    return _observe_process_libproc(pid)


def _observe_process_libproc(pid: int) -> tuple[str | None, bool]:
    """Fallback process identity using macOS libproc instead of ``ps``."""

    try:
        libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    except OSError:
        return None, False
    info = _ProcBsdInfo()
    size = ctypes.sizeof(info)
    libproc.proc_pidinfo.argtypes = [
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_uint64,
        ctypes.c_void_p,
        ctypes.c_int,
    ]
    libproc.proc_pidinfo.restype = ctypes.c_int
    ctypes.set_errno(0)
    observed_size = libproc.proc_pidinfo(
        int(pid), 3, 0, ctypes.byref(info), size
    )
    if observed_size <= 0:
        return None, ctypes.get_errno() in {0, 3}
    path_buffer = ctypes.create_string_buffer(4096)
    libproc.proc_pidpath.argtypes = [
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    libproc.proc_pidpath.restype = ctypes.c_int
    ctypes.set_errno(0)
    path_size = libproc.proc_pidpath(int(pid), path_buffer, len(path_buffer))
    if path_size <= 0:
        return None, ctypes.get_errno() in {0, 3}
    executable = path_buffer.value.decode("utf-8", "surrogateescape")
    return (
        (
            f"{info.pbi_start_tvsec}.{info.pbi_start_tvusec:06d} "
            f"{executable}"
        ),
        True,
    )


def process_owned(pid: Any, fingerprint: Any) -> bool:
    return (
        isinstance(pid, int)
        and pid > 1
        and isinstance(fingerprint, str)
        and bool(fingerprint)
        and fingerprint_matches(fingerprint, process_fingerprint(pid))
    )


def _base_receipt(spec: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "task_id": spec["task_id"],
        "attempt": spec["attempt"],
        "transport": "tmux",
        "transport_id": spec["transport_id"],
        "spec_path": spec["spec_path"],
        "spec_sha256": spec_digest(spec),
        "session_name": spec["session_name"],
        "socket_path": spec["socket_path"],
        "updated_at": utc_now(),
    }


def _update_receipt(
    spec: Mapping[str, Any], **updates: Any
) -> dict[str, Any]:
    path = Path(spec["transport_receipt"])
    current: dict[str, Any] = {}
    if path.is_file():
        with contextlib.suppress(TmuxError):
            current = read_json(path)
    value = {**_base_receipt(spec), **current, **updates, "updated_at": utc_now()}
    atomic_write_json(path, value)
    return value


def _update_pane_receipt(
    spec: Mapping[str, Any], **updates: Any
) -> dict[str, Any]:
    path = Path(spec["pane_receipt"])
    current: dict[str, Any] = {}
    if path.is_file():
        with contextlib.suppress(TmuxError):
            current = read_json(path)
    value = {**_base_receipt(spec), **current, **updates, "updated_at": utc_now()}
    atomic_write_json(path, value)
    return value


def _remove_stale_socket(socket_path: Path, socket_dir: Path) -> None:
    try:
        details = socket_path.lstat()
    except FileNotFoundError:
        return
    _require_private_directory(socket_dir)
    if (
        details.st_uid != os.geteuid()
        or stat.S_ISLNK(details.st_mode)
        or not stat.S_ISSOCK(details.st_mode)
    ):
        raise TmuxError("TMUX_SOCKET_UNSAFE", f"refusing stale path {socket_path}")
    socket_path.unlink()


def _wait_pane_receipt(
    receipt_path: Path,
    *,
    expected_digest: str,
    timeout: float,
) -> dict[str, Any]:
    deadline = time.monotonic() + max(0.0, timeout)
    while time.monotonic() < deadline:
        if receipt_path.is_file():
            receipt = read_json(receipt_path)
            if (
                receipt.get("spec_sha256") == expected_digest
                and receipt.get("state") in {"RUNNING", "RESTORED", "FAILED"}
            ):
                return receipt
        time.sleep(0.05)
    raise TmuxError("TMUX_PANE_START_TIMEOUT", str(receipt_path))


def _start_or_reuse_session(
    spec: Mapping[str, Any],
    binary: Path,
    env: Mapping[str, str],
    cwd: Path,
) -> tuple[dict[str, Any], bool]:
    socket_path = Path(spec["socket_path"])
    existing = _identity(binary, spec, env, cwd)
    if existing is not None:
        if existing["session_name"] != spec["session_name"]:
            raise TmuxError("TMUX_SESSION_IDENTITY", "wrong existing session")
        return existing, False

    probe = _run(
        tmux_argv(binary, socket_path, "list-sessions"),
        cwd=cwd,
        env=env,
    )
    if probe.returncode not in {0, 1}:
        raise TmuxError(
            "TMUX_SERVER_UNKNOWN",
            f"list-sessions exited {probe.returncode}",
        )
    if probe.returncode == 0:
        raise TmuxError(
            "TMUX_SERVER_IDENTITY",
            "private server has an unexpected session identity",
        )
    _remove_stale_socket(socket_path, Path(spec["socket_dir"]))
    pane_argv = [
        sys.executable,
        str(Path(__file__).resolve()),
        "pane",
        spec["spec_path"],
    ]
    created = _run(
        tmux_argv(
            binary,
            socket_path,
            "new-session",
            "-d",
            "-s",
            spec["session_name"],
            "--",
            *pane_argv,
        ),
        cwd=cwd,
        env=env,
        timeout=10,
    )
    _require_ok(created, "new-session")
    for option, value in (
        ("remain-on-exit", "off"),
        ("destroy-unattached", "off"),
    ):
        configured = _run(
            tmux_argv(
                binary,
                socket_path,
                "set-option",
                "-t",
                f"={spec['session_name']}:",
                option,
                value,
            ),
            cwd=cwd,
            env=env,
        )
        _require_ok(configured, f"set-option {option}")
    identity = _identity(binary, spec, env, cwd)
    if identity is None:
        raise TmuxError("TMUX_SESSION_MISSING", spec["session_name"])
    if identity["session_name"] != spec["session_name"]:
        raise TmuxError("TMUX_SESSION_IDENTITY", "new session identity mismatch")
    return identity, True


def _attach_status_code(returncode: int, receipt: Mapping[str, Any]) -> int:
    if receipt.get("state") == "RESTORED" and isinstance(
        receipt.get("exit_code"), int
    ):
        return int(receipt["exit_code"])
    if returncode:
        return returncode
    return 0


def attach(
    spec_path: Path,
    *,
    runner: Callable[..., subprocess.CompletedProcess[str]] = _run_attach,
) -> int:
    spec = read_json(spec_path)
    _validate_spec(spec)
    binary = Path(spec["tmux_binary"]["path"])
    env = _safe_launch_environment()
    cwd = Path(spec["socket_dir"])
    try:
        identity, created = _start_or_reuse_session(spec, binary, env, cwd)
        _update_receipt(
            spec,
            state="ATTACHING",
            created_session=created,
            **identity,
            server_pid_fingerprint=process_fingerprint(identity["server_pid"]),
        )
        pane_receipt = _wait_pane_receipt(
            Path(spec["pane_receipt"]),
            expected_digest=spec_digest(spec),
            timeout=12,
        )
        attached = _update_receipt(
            spec,
            state="ATTACHED",
            client_pid=os.getpid(),
            client_tty=(os.ttyname(0) if os.isatty(0) else None),
            pane_state=pane_receipt.get("state"),
        )
        del attached
        completed = runner(
            tmux_argv(
                binary,
                Path(spec["socket_path"]),
                "attach-session",
                "-t",
                f"={spec['session_name']}",
            ),
            cwd=cwd,
            env=env,
            timeout=None,
        )
        final_pane = read_json(Path(spec["pane_receipt"]))
        current = _identity(binary, spec, env, cwd)
        state = "DETACHED" if current is not None else final_pane.get("state", "STOPPED")
        if completed.returncode != 0 and current is not None:
            state = "CLIENT_LOST"
        _update_receipt(
            spec,
            state=state,
            client_exit_code=completed.returncode,
            client_ended_at=utc_now(),
            live_after_client=current is not None,
            pane_state=final_pane.get("state"),
            client_stderr=(
                (completed.stderr or "").strip()[:500]
                if completed.returncode
                else None
            ),
        )
        return _attach_status_code(completed.returncode, final_pane)
    except BaseException as exc:
        _update_receipt(
            spec,
            state="FAILED",
            error={
                "type": type(exc).__name__,
                "code": getattr(exc, "code", None),
                "message": str(exc)[:500],
            },
        )
        cleanup_private_server(spec)
        raise


def _child_exit_code(returncode: int) -> int:
    return returncode if returncode >= 0 else 128 + abs(returncode)


def _pane(
    spec_path: Path,
    *,
    popen: Callable[..., subprocess.Popen[Any]] = subprocess.Popen,
) -> int:
    spec = read_json(spec_path)
    _validate_spec(spec)
    pane_id = os.environ.get("TMUX_PANE")
    if not isinstance(pane_id, str) or not PANE_RE.fullmatch(pane_id):
        raise TmuxError("TMUX_PANE_IDENTITY", "pane is missing TMUX_PANE")
    pane_tty = os.ttyname(0) if os.isatty(0) else None
    if pane_tty is None or not TTY_RE.fullmatch(pane_tty):
        raise TmuxError("TMUX_PANE_IDENTITY", "pane has no exact PTY")
    child: subprocess.Popen[Any] | None = None
    requested: int | None = None
    previous_handlers: dict[int, Any] = {}

    def on_signal(signum: int, _frame: Any) -> None:
        nonlocal requested
        requested = signum

    for signum in (signal.SIGUSR1, signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        previous_handlers[signum] = signal.getsignal(signum)
        signal.signal(signum, on_signal)
    try:
        child = popen(
            spec["native_command"],
            stdin=None,
            stdout=None,
            stderr=None,
            close_fds=True,
        )
        fingerprint = process_fingerprint(child.pid)
        if fingerprint is None:
            raise TmuxError("TMUX_PANE_IDENTITY", "cannot fingerprint native TUI")
        _update_pane_receipt(
            spec,
            state="RUNNING",
            pane_id=pane_id,
            pane_tty=pane_tty,
            pane_supervisor_pid=os.getpid(),
            pane_supervisor_pid_fingerprint=process_fingerprint(os.getpid()),
            tui_pid=child.pid,
            tui_pid_fingerprint=fingerprint,
        )
        while child.poll() is None:
            if requested == signal.SIGUSR1:
                requested = None
                with contextlib.suppress(ProcessLookupError, OSError):
                    child.send_signal(signal.SIGINT)
            elif requested is not None:
                pending, requested = requested, None
                with contextlib.suppress(ProcessLookupError, OSError):
                    child.send_signal(signal.SIGTERM if pending == signal.SIGHUP else pending)
            time.sleep(0.05)
        code = _child_exit_code(int(child.returncode))
        _update_pane_receipt(
            spec,
            state="RESTORED",
            tui_pid=child.pid,
            tui_pid_fingerprint=fingerprint,
            pane_id=pane_id,
            pane_tty=pane_tty,
            exit_code=code,
            exited_at=utc_now(),
        )
        return code
    except BaseException as exc:
        if child is not None and child.poll() is None:
            with contextlib.suppress(OSError):
                child.terminate()
            with contextlib.suppress(subprocess.TimeoutExpired):
                child.wait(timeout=3)
        _update_pane_receipt(
            spec,
            state="FAILED",
            pane_id=pane_id,
            pane_tty=pane_tty,
            error={
                "type": type(exc).__name__,
                "code": getattr(exc, "code", None),
                "message": str(exc)[:500],
            },
        )
        return 126
    finally:
        for signum, handler in previous_handlers.items():
            signal.signal(signum, handler)


def load_transport(runtime: Mapping[str, Any]) -> dict[str, Any]:
    descriptor = runtime.get("tmux_transport")
    if not isinstance(descriptor, dict):
        return {}
    path = descriptor.get("transport_receipt")
    if not isinstance(path, str) or not Path(path).is_file():
        return {}
    try:
        receipt = read_json(Path(path))
    except TmuxError:
        return {}
    if (
        receipt.get("task_id") != descriptor.get("task_id")
        or receipt.get("attempt") != descriptor.get("attempt")
        or receipt.get("transport_id") != descriptor.get("id")
        or receipt.get("socket_path") != descriptor.get("socket_path")
        or receipt.get("session_name") != descriptor.get("session_name")
    ):
        return {}
    pane_path = descriptor.get("pane_receipt")
    if isinstance(pane_path, str) and Path(pane_path).is_file():
        try:
            pane = read_json(Path(pane_path))
        except TmuxError:
            return {}
        if (
            pane.get("task_id") != descriptor.get("task_id")
            or pane.get("attempt") != descriptor.get("attempt")
            or pane.get("transport_id") != descriptor.get("id")
            or pane.get("spec_sha256") != receipt.get("spec_sha256")
        ):
            return {}
        receipt = {**receipt, "pane_receipt": pane}
    return receipt


def refresh_runtime(runtime: dict[str, Any]) -> dict[str, Any]:
    receipt = load_transport(runtime)
    if not receipt:
        return runtime
    pane = receipt.get("pane_receipt")
    if not isinstance(pane, dict):
        pane = receipt
    if pane.get("state") in {"RUNNING", "RESTORED", "FAILED"}:
        for source, target in (
            ("tui_pid", "tui_pid"),
            ("tui_pid_fingerprint", "tui_pid_fingerprint"),
            ("pane_supervisor_pid", "tui_supervisor_pid"),
            (
                "pane_supervisor_pid_fingerprint",
                "tui_supervisor_pid_fingerprint",
            ),
        ):
            if pane.get(source) is not None:
                runtime[target] = pane[source]
    runtime["tmux_transport"].update(
        {
            "state": receipt.get("state"),
            "session_id": receipt.get("session_id"),
            "pane_id": receipt.get("pane_id"),
            "pane_tty": receipt.get("pane_tty"),
            "server_pid": receipt.get("server_pid"),
            "server_pid_fingerprint": receipt.get("server_pid_fingerprint"),
        }
    )
    return runtime


def verify_runtime(runtime: Mapping[str, Any]) -> bool:
    descriptor = runtime.get("tmux_transport")
    receipt = load_transport(runtime)
    if not isinstance(descriptor, dict) or not receipt:
        return False
    socket_path = Path(descriptor["socket_path"])
    if not socket_path.is_absolute() or not socket_path.is_socket():
        return False
    try:
        _require_private_directory(Path(descriptor["socket_dir"]))
    except TmuxError:
        return False
    pane = receipt.get("pane_receipt")
    if not isinstance(pane, dict):
        pane = receipt
    if pane.get("state") != "RUNNING":
        return False
    if (
        pane.get("spec_sha256")
        != sha256_from_spec_path(Path(descriptor.get("spec_path", "")))
    ):
        return False
    tui_pid = pane.get("tui_pid")
    if not process_owned(tui_pid, pane.get("tui_pid_fingerprint")):
        return False
    supervisor_pid = pane.get("pane_supervisor_pid")
    if not process_owned(
        supervisor_pid, pane.get("pane_supervisor_pid_fingerprint")
    ):
        return False
    if (
        runtime.get("tui_pid") != tui_pid
        or runtime.get("tui_pid_fingerprint") != pane.get("tui_pid_fingerprint")
        or runtime.get("tui_supervisor_pid") != supervisor_pid
        or runtime.get("tui_supervisor_pid_fingerprint")
        != pane.get("pane_supervisor_pid_fingerprint")
    ):
        return False
    server_pid = receipt.get("server_pid")
    if not process_owned(server_pid, receipt.get("server_pid_fingerprint")):
        return False
    return (
        receipt.get("pane_id") == pane.get("pane_id")
        and receipt.get("pane_tty") == pane.get("pane_tty")
    )


def sha256_from_spec_path(path: Path) -> str | None:
    try:
        spec = read_json(path)
        _validate_spec(spec)
    except TmuxError:
        return None
    return spec_digest(spec)


def owned_processes(runtime: Mapping[str, Any]) -> list[dict[str, Any]]:
    receipt = load_transport(runtime)
    pane = receipt.get("pane_receipt")
    if not isinstance(pane, dict):
        pane = receipt
    records: list[dict[str, Any]] = []
    for label, pid, fingerprint in (
        (
            "tmux_tui",
            pane.get("tui_pid"),
            pane.get("tui_pid_fingerprint"),
        ),
        (
            "tmux_pane_supervisor",
            pane.get("pane_supervisor_pid"),
            pane.get("pane_supervisor_pid_fingerprint"),
        ),
        (
            "tmux_server",
            receipt.get("server_pid"),
            receipt.get("server_pid_fingerprint"),
        ),
    ):
        if process_owned(pid, fingerprint):
            records.append(
                {"process": label, "pid": pid, "fingerprint": fingerprint}
            )
    return records


def process_exit_receipt(runtime: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(runtime.get("tmux_transport"), dict):
        return {"probe_complete": True, "stopped": True, "processes": []}
    receipt = load_transport(runtime)
    pane = receipt.get("pane_receipt")
    if not isinstance(pane, dict):
        pane = receipt
    recorded = (
        (
            "tmux_tui",
            pane.get("tui_pid"),
            pane.get("tui_pid_fingerprint"),
        ),
        (
            "tmux_pane_supervisor",
            pane.get("pane_supervisor_pid"),
            pane.get("pane_supervisor_pid_fingerprint"),
        ),
        (
            "tmux_server",
            receipt.get("server_pid"),
            receipt.get("server_pid_fingerprint"),
        ),
    )
    results: list[dict[str, Any]] = []
    complete = True
    stopped = True
    for label, pid, fingerprint in recorded:
        if pid is None and fingerprint is None:
            continue
        current, probe_complete = observe_process(pid)
        owned = probe_complete and fingerprint_matches(fingerprint, current)
        exited = probe_complete and fingerprint_exit_proven(fingerprint, current)
        results.append(
            {
                "process": label,
                "recorded_pid": pid,
                "recorded_fingerprint": fingerprint,
                "current_fingerprint": current,
                "owned": owned,
                "exited": exited,
                "state": "OWNED" if owned else "EXITED" if exited else "UNKNOWN",
                "probe_complete": probe_complete,
            }
        )
        complete = complete and probe_complete
        stopped = stopped and exited
    return {
        "probe_complete": complete,
        "stopped": stopped,
        "processes": results,
    }


def _wait_process_exit(
    pid: Any, fingerprint: Any, timeout: float
) -> bool:
    deadline = time.monotonic() + max(0.0, timeout)
    while time.monotonic() < deadline:
        current, complete = observe_process(pid)
        if complete and fingerprint_exit_proven(fingerprint, current):
            return True
        time.sleep(0.05)
    current, complete = observe_process(pid)
    return complete and fingerprint_exit_proven(fingerprint, current)


def cleanup_private_server(spec: Mapping[str, Any]) -> dict[str, Any]:
    binary = Path(spec["tmux_binary"]["path"])
    socket_path = Path(spec["socket_path"])
    env = _safe_launch_environment()
    cwd = Path(spec["socket_dir"])
    commands: list[dict[str, Any]] = []
    kill_server_code: int | None = None
    for arguments in (
        ("kill-session", "-t", f"={spec['session_name']}"),
        ("kill-server",),
    ):
        completed = _run(
            tmux_argv(binary, socket_path, *arguments),
            cwd=cwd,
            env=env,
        )
        commands.append(
            {"arguments": list(arguments), "exit_code": completed.returncode}
        )
        if arguments[0] == "kill-server":
            kill_server_code = completed.returncode
    deadline = time.monotonic() + 5
    while socket_path.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    stale_removed = False
    if socket_path.exists() and kill_server_code in {0, 1}:
        _remove_stale_socket(socket_path, Path(spec["socket_dir"]))
        stale_removed = True
    elif socket_path.exists():
        return {
            "state": "FAILED",
            "socket_path": str(socket_path),
            "socket_absent": False,
            "stale_socket_removed": False,
            "commands": commands,
        }
    socket_dir_removed = False
    socket_dir = Path(spec["socket_dir"])
    if socket_dir.parent == Path("/private/tmp") and socket_dir.name.startswith("pdt-"):
        with contextlib.suppress(OSError):
            socket_dir.rmdir()
            socket_dir_removed = True
    return {
        "state": "CLEANED" if not socket_path.exists() else "FAILED",
        "socket_path": str(socket_path),
        "socket_absent": not socket_path.exists(),
        "stale_socket_removed": stale_removed,
        "socket_dir_removed": socket_dir_removed,
        "commands": commands,
    }


def stop(
    runtime: dict[str, Any],
    *,
    reason: str = "stop",
    timeout: float = 8.0,
) -> dict[str, Any]:
    descriptor = runtime.get("tmux_transport")
    if not isinstance(descriptor, dict):
        return {"state": "NOT_APPLICABLE"}
    spec_path = Path(str(descriptor.get("spec_path", "")))
    spec = read_json(spec_path)
    _validate_spec(spec)
    receipt = load_transport(runtime)
    if not receipt:
        raise TmuxError("TMUX_RECEIPT_INVALID", "runtime receipt is missing")
    if (
        spec.get("task_id") != descriptor.get("task_id")
        or spec.get("attempt") != descriptor.get("attempt")
        or spec.get("transport_id") != descriptor.get("id")
        or spec.get("socket_path") != descriptor.get("socket_path")
        or spec.get("session_name") != descriptor.get("session_name")
        or spec_digest(spec) != receipt.get("spec_sha256")
    ):
        raise TmuxError(
            "TMUX_SPEC_IDENTITY",
            "runtime transport does not match its prepared spec",
        )
    pane = receipt.get("pane_receipt")
    if not isinstance(pane, dict):
        pane = receipt
    supervisor_pid = pane.get("pane_supervisor_pid")
    supervisor_fingerprint = pane.get("pane_supervisor_pid_fingerprint")
    signals: list[str] = []
    if process_owned(supervisor_pid, supervisor_fingerprint):
        with contextlib.suppress(OSError):
            os.kill(supervisor_pid, signal.SIGUSR1)
        signals.append("pane_supervisor_sigusr1")
        if not _wait_process_exit(supervisor_pid, supervisor_fingerprint, timeout):
            with contextlib.suppress(OSError):
                os.kill(supervisor_pid, signal.SIGTERM)
            signals.append("pane_supervisor_sigterm")
            if not _wait_process_exit(supervisor_pid, supervisor_fingerprint, 3):
                raise TmuxError(
                    "TMUX_STOP_TIMEOUT",
                    f"pane supervisor {supervisor_pid} did not exit",
                )
    cleanup = cleanup_private_server(spec)
    if cleanup["state"] != "CLEANED":
        raise TmuxError("TMUX_CLEANUP_FAILED", cleanup["socket_path"])
    restored_pane = load_transport(runtime).get("pane_receipt")
    pane_identity = (
        "pane_id", "pane_tty", "tui_pid", "tui_pid_fingerprint",
        "pane_supervisor_pid", "pane_supervisor_pid_fingerprint",
    )
    updates = {}
    # The pane may record restoration while stop() waits for its supervisor.
    if (
        isinstance(restored_pane, dict)
        and restored_pane.get("state") == "RESTORED"
        and restored_pane.get("spec_sha256") == receipt.get("spec_sha256")
        and all(restored_pane.get(key) == pane.get(key) for key in pane_identity)
    ):
        updates["pane_state"] = "RESTORED"
    final = _update_receipt(
        spec,
        state="STOPPED",
        stop_reason=reason,
        stop_signals=signals,
        cleanup=cleanup,
        **updates,
    )
    runtime.setdefault("tmux_stop_history", []).append(final)
    runtime["tmux_transport"].update(
        {"state": "STOPPED", "stop_reason": reason, "cleanup": cleanup}
    )
    return final


def restart(
    runtime: dict[str, Any],
    task: Any,
    new_terminal_receipt: Path,
    native_command: Sequence[str],
    *,
    reason: str = "restart",
    binary_resolver: Callable[[Any, Mapping[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    stopped = stop(runtime, reason=reason)
    prepared = prepare_launch(
        task,
        new_terminal_receipt,
        native_command,
        binary_resolver=binary_resolver,
    )
    return {"previous": stopped, "next": prepared}


def _main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="devroom_tmux")
    subparsers = parser.add_subparsers(dest="command", required=True)
    attach_parser = subparsers.add_parser("attach")
    attach_parser.add_argument("spec")
    pane_parser = subparsers.add_parser("pane")
    pane_parser.add_argument("spec")
    args = parser.parse_args(argv)
    try:
        if args.command == "attach":
            return attach(Path(args.spec))
        return _pane(Path(args.spec))
    except TmuxError as exc:
        print(str(exc), file=sys.stderr)
        return 125


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(_main())
