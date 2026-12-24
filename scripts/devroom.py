#!/usr/bin/env python3
"""Small local controller for visible Codex worker sessions."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
import copy
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Iterable, Mapping

import devroom_admission as admission
from devroom_admission import AdmissionError, AdmissionStore
from devroom_events import EventError, EventInbox, ListenerLease
import devroom_lab as lab
import devroom_lifecycle as lifecycle
from devroom_process_identity import fingerprint_matches, ps_environment
from devroom_native_execution import NativeJobError
import devroom_tmux
import devroom_tui
import devroom_cua as cua
import devroom_guest_dispatch as guest_dispatch

try:
    from websockets.exceptions import ConnectionClosed
except ImportError:
    class ConnectionClosed(Exception):
        """Fallback for an installation without websockets."""


ROOT = Path(__file__).resolve().parents[1]
TASKS = ROOT / "tasks"
CONFIG = ROOT / "config"
SECRET_ENV_NAMES = {
    "CODEX_API_KEY",
    "CODEX_ACCESS_TOKEN",
    "CODEX_SQLITE_HOME",
    "DEEPSEEK_API_KEY",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
}
TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
TERMINAL_TURN_STATUSES = {"completed", "failed", "interrupted"}
TERMINAL_TASK_STATUSES = {
    "READY_FOR_REVIEW",
    "NEEDS_INPUT",
    "BLOCKED",
    "FAILED",
    "ACCEPTED",
    "STOPPED",
    "WAIT_OWNER_RELEASED",
    "ADMISSION_REQUIRED",
}
WORKER_RESULT_STATUSES = {"READY_FOR_REVIEW", "NEEDS_INPUT", "BLOCKED", "FAILED"}
PRESERVED_CHECKPOINT_STATUSES = {"STOPPED", "FAILED"}
UNIX_SOCKET_PATH_LIMIT = 100
INITIALIZATION_MARKER = (
    "Local Dev Room initialization marker. "
    "Wait for the task packet before doing any work."
)
V3_ENABLEMENT_SCHEMA_VERSION = 1
V3_ENABLEMENT_SCHEMA = {
    "schema_version": 1,
    "mode": "admission",
    "provider_capacity": {},
    "legacy_event_wait": {
        "enabled": False,
        "task_ids": [],
    },
}
LOGIN_PROVIDER = "openai-login"
LOGIN_SERVER_PROVIDER = "openai"
LOGIN_WORKER_TYPE = "fallback_login"
LOGIN_ACCOUNT_KEY_ID = "openai-login-account"
LOGIN_POLICY_RELATIVE_PATH = Path("config/worker-login.json")
LOGIN_HOME_RELATIVE_PATH = Path("config/codex/fallback-login")
LOGIN_AUTH_REQUIRED_REASON = (
    "Login Worker requires ChatGPT sign-in in config/codex/fallback-login"
)
LOGIN_AUTH_RECHECK_SECONDS = 30
QUEUED_RUNTIME_STATUSES = {"QUEUED", "ADMISSION_RETRY"}
UNRESOLVED_LAUNCH_STATUSES = {
    "STARTING_SERVER",
    "SERVER_STARTED",
    "THREAD_CREATED",
    "INITIALIZATION_INJECTED",
    "TUI_PRESENT",
    "PACKET_UPDATED",
    "TURN_SEND_PENDING",
}
CONTINUATION_ACTIVE_STATUS = "CONTINUATION_ACTIVE"
WAIT_OWNER_RELEASED_STATUS = "WAIT_OWNER_RELEASED"
ADMISSION_REQUIRED_STATUS = "ADMISSION_REQUIRED"
TERMINAL_CLOSE_BACKOFF = (1, 2, 4)
TERMINAL_CLOSED_STATES = {"CLOSED", "ALREADY_CLOSED"}
LIFECYCLE_PENDING_STATUSES = {
    "CLOSE_PENDING",
    "ACCEPT_PENDING_STOP",
    "ACCEPT_PENDING_RELEASE",
    "STOP_PENDING",
}


class RoomError(RuntimeError):
    """Expected controller failure with a safe user-facing message."""


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _path_within(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _absolute(path: str | Path, base: Path | None = None) -> Path:
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        candidate = (base or ROOT) / candidate
    return candidate.resolve(strict=False)


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temp = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        temp.chmod(mode)
        os.replace(temp, path)
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if temp.exists():
            temp.unlink()


def atomic_write_json(path: Path, value: Any, mode: int = 0o600) -> None:
    content = json.dumps(value, indent=2, sort_keys=False) + "\n"
    _atomic_write_bytes(path, content.encode("utf-8"), mode=mode)


def atomic_write_text(path: Path, value: str, mode: int = 0o600) -> None:
    _atomic_write_bytes(path, value.encode("utf-8"), mode=mode)


def read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise RoomError(f"Missing JSON file: {path}") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise RoomError(f"Invalid JSON file: {path}") from exc
    if not isinstance(value, dict):
        raise RoomError(f"JSON root must be an object: {path}")
    return value


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def result_signature(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"exists": False}
    stat = path.stat()
    return {
        "exists": True,
        "size": stat.st_size,
        "mtime_ns": stat.st_mtime_ns,
        "sha256": sha256_file(path),
    }


def _require_string(data: dict[str, Any], key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        raise RoomError(f"Task field {key!r} must be a non-empty string")
    return value


def _require_string_list(data: dict[str, Any], key: str) -> list[str]:
    value = data.get(key)
    if not isinstance(value, list) or not all(
        isinstance(item, str) and item.strip() for item in value
    ):
        raise RoomError(f"Task field {key!r} must be a list of non-empty strings")
    return list(value)


class TaskContext:
    def __init__(self, path: Path, data: dict[str, Any], root: Path):
        self.path = path
        self.data = data
        self.root = root
        self.task_id = _require_string(data, "task_id")
        self.project_id = _require_string(data, "project_id")
        self.role = _require_string(data, "role")
        self.attempt = self._positive_int("attempt")
        self.cwd = self._absolute_field("cwd")
        self.output_dirs = [self._absolute_value(item) for item in _require_string_list(data, "output_dirs")]
        self.result_path = self._absolute_field("result_path")
        dependencies = data.get("dependencies", [])
        if not isinstance(dependencies, list) or not all(
            isinstance(item, str) and item.strip() for item in dependencies
        ):
            raise RoomError("Task field 'dependencies' must be a list of non-empty strings")
        self.dependencies = list(dependencies)
        worker = data.get("worker")
        if not isinstance(worker, dict):
            raise RoomError("Task field 'worker' must be an object")
        self.provider = str(data.get("provider") or "deepseek")
        worker_type = worker.get("type")
        if worker_type is not None and (
            not isinstance(worker_type, str) or not worker_type.strip()
        ):
            raise RoomError("Task worker.type must be a non-empty string")
        self.worker_type = (
            worker_type.strip().casefold() if isinstance(worker_type, str) else None
        )
        if self.provider == LOGIN_PROVIDER:
            if self.worker_type not in {None, LOGIN_WORKER_TYPE}:
                raise RoomError(
                    "openai-login tasks require Worker type FALLBACK_LOGIN"
                )
            if "credential_slot" in worker:
                raise RoomError(
                    "openai-login tasks must not specify worker.credential_slot"
                )
            if worker.get("credential_key_id") is not None:
                raise RoomError(
                    "openai-login tasks must not specify worker.credential_key_id"
                )
            model = worker.get("model")
            if model is not None and (
                not isinstance(model, str) or not model.strip()
            ):
                raise RoomError(
                    "Task worker.model must be a non-empty string when supplied"
                )
            self.model = (
                model.strip()
                if isinstance(model, str) and model.strip() != "default"
                else None
            )
            self.credential_slot = None
            self.credential_key_id = None
        else:
            self.model = _require_string(worker, "model")
            slot = worker.get("credential_slot")
            if not isinstance(slot, int) or slot < 1:
                raise RoomError(
                    "Task worker.credential_slot must be a positive integer"
                )
            self.credential_slot = slot
            key_id = worker.get("credential_key_id")
            if key_id is not None and (
                not isinstance(key_id, str) or not key_id.strip()
            ):
                raise RoomError(
                    "Task worker.credential_key_id must be a non-empty string"
                )
            self.credential_key_id = (
                key_id.strip() if isinstance(key_id, str) else None
            )
        requirements = data.get("resource_requirements", {})
        if not isinstance(requirements, dict):
            raise RoomError("Task field 'resource_requirements' must be an object")
        self.resource_requirements = dict(requirements)
        controller = data.get("controller") or {}
        if not isinstance(controller, dict):
            raise RoomError("Task field 'controller' must be an object")
        self.controller = dict(controller)
        lab_requirement = data.get("lab")
        if lab_requirement is None:
            requirements = data.get("requirements") or {}
            if isinstance(requirements, dict):
                lab_requirement = requirements.get("lab")
        if lab_requirement is not None and not isinstance(lab_requirement, dict):
            raise RoomError("Task field 'lab' must be an object")
        self.lab_requirement = dict(lab_requirement or {})
        continuation = data.get("continuation")
        if continuation is not None and not isinstance(continuation, dict):
            raise RoomError("Task field 'continuation' must be an object")
        self.continuation = dict(continuation or {})
        cleanup = data.get("cleanup")
        if cleanup is not None and not isinstance(cleanup, list):
            raise RoomError("Task field 'cleanup' must be a list")
        self.cleanup = list(cleanup or [])
        self.write_paths = _require_string_list(data, "write_paths")
        self.read_paths = _require_string_list(data, "read_paths")
        acceptance = data.get("acceptance")
        if not isinstance(acceptance, list) or not acceptance:
            raise RoomError("Task field 'acceptance' must be a non-empty list")
        self.acceptance = acceptance
        self.worker_id = re.sub(r"[^a-z0-9._-]+", "-", self.task_id.lower()).strip("-")
        if not self.worker_id:
            raise RoomError("Task ID cannot be converted to a safe worker ID")

    @property
    def task_dir(self) -> Path:
        return self.path.parent

    def _positive_int(self, key: str) -> int:
        value = self.data.get(key)
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise RoomError(f"Task field {key!r} must be a positive integer")
        return value

    def _absolute_value(self, value: str) -> Path:
        path = Path(value).expanduser()
        if not path.is_absolute():
            raise RoomError(f"Path must be absolute: {value}")
        return path.resolve(strict=False)

    def _absolute_field(self, key: str) -> Path:
        return self._absolute_value(_require_string(self.data, key))


def _validate_task_paths(task: TaskContext) -> None:
    root = task.root
    if not _path_within(task.path, root / "tasks"):
        raise RoomError("Task packet must live under the room's tasks directory")
    if task.path.parent.name != task.task_id:
        raise RoomError("Task directory name must equal task_id")
    if not _path_within(task.cwd, root) or not task.cwd.is_dir():
        raise RoomError("Task cwd must be an existing directory under the room root")
    if len(task.output_dirs) != len(set(task.output_dirs)):
        raise RoomError("Task output_dirs contains duplicates")
    for output_dir in task.output_dirs:
        if not _path_within(output_dir, root):
            raise RoomError(f"Output directory escapes the room root: {output_dir}")
    if not any(_path_within(task.result_path, output) for output in task.output_dirs):
        raise RoomError("result_path must be inside one of output_dirs")
    if not _path_within(task.result_path, task.task_dir):
        raise RoomError("result_path must remain inside this task directory")

    for entry in task.write_paths:
        declared = Path(entry).expanduser()
        absolute = declared if declared.is_absolute() else task.cwd / declared
        absolute = absolute.resolve(strict=False)
        if not _path_within(absolute, root):
            raise RoomError(f"Write path escapes the room root: {entry}")

    try:
        cua.task_scope(task)
    except cua.ScopeError as exc:
        raise RoomError(str(exc)) from exc

    check_ids: set[str] = set()
    for check in task.acceptance:
        if not isinstance(check, dict):
            raise RoomError("Each acceptance check must be an object")
        check_id = _require_string(check, "id")
        if check_id in check_ids:
            raise RoomError(f"Duplicate acceptance ID: {check_id}")
        check_ids.add(check_id)
        command = check.get("command_argv")
        if not isinstance(command, list) or not command or not all(
            isinstance(item, str) and item for item in command
        ):
            raise RoomError(f"Acceptance {check_id} has invalid command_argv")


def _duplicate_task_ids(task: TaskContext) -> list[Path]:
    duplicates: list[Path] = []
    tasks_root = task.root / "tasks"
    if not tasks_root.is_dir():
        return duplicates
    for candidate in tasks_root.glob("*/task.json"):
        if candidate.resolve(strict=False) == task.path:
            continue
        try:
            value = json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(value, dict) and value.get("task_id") == task.task_id:
            duplicates.append(candidate)
    return duplicates


def load_task(path: str | Path, root: Path | None = None, *, registered=False) -> TaskContext:
    root = ROOT if root is None else root
    root = root.resolve(strict=False)
    task_path = _absolute(path, root)
    if not TASK_ID_RE.match(task_path.parent.name):
        raise RoomError("Task directory name is not a safe task ID")
    data = read_json(task_path)
    task = TaskContext(task_path, data, root)
    _validate_task_paths(task)
    duplicates = [] if registered else _duplicate_task_ids(task)
    if duplicates:
        raise RoomError(f"Duplicate task_id found in {len(duplicates)} other task packet(s)")
    return task


def task_context(task_id: str, root: Path | None = None) -> TaskContext:
    root = ROOT if root is None else root
    if not TASK_ID_RE.match(task_id):
        raise RoomError("Invalid task ID")
    return load_task(root / "tasks" / task_id / "task.json", root=root)


def runtime_path(task: TaskContext) -> Path:
    return task.task_dir / "runtime.json"


def load_runtime(task: TaskContext) -> dict[str, Any]:
    value = read_json(runtime_path(task))
    if value.get("task_id") != task.task_id:
        raise RoomError("runtime.json task_id does not match the task packet")
    if not isinstance(value.get("attempt"), int):
        raise RoomError("runtime.json has no valid attempt")
    return value


def save_runtime(task: TaskContext, value: dict[str, Any]) -> None:
    value = dict(value)
    value["task_id"] = task.task_id
    value["checkpoint_at"] = utc_now()
    atomic_write_json(runtime_path(task), value)


def _load_credential_helper(root: Path) -> Any:
    helper_path = root / "scripts/deepseek_credential.py"
    if not helper_path.is_file():
        raise RoomError(f"Credential helper is missing: {helper_path}")
    spec = importlib.util.spec_from_file_location(
        f"devroom_credential_{hashlib.sha256(str(root).encode()).hexdigest()[:12]}",
        helper_path,
    )
    if spec is None or spec.loader is None:
        raise RoomError("Credential helper could not be loaded")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def credential_inventory(root: Path) -> dict[str, Any]:
    helper = _load_credential_helper(root)
    try:
        inventory = helper.credential_inventory(root)
    except Exception as exc:
        raise RoomError(
            "Credential inventory is unavailable; repair key.txt through the credential helper"
        ) from exc
    if not isinstance(inventory, dict) or not isinstance(
        inventory.get("credentials"), list
    ):
        raise RoomError("Credential helper returned an invalid inventory")
    return inventory


def load_login_policy(root: Path = ROOT) -> dict[str, Any]:
    path = root.resolve(strict=False) / LOGIN_POLICY_RELATIVE_PATH
    if not path.is_file():
        return {
            "schema_version": 1,
            "enabled": False,
            "project_ids": [],
            "include_registered_projects": False,
            "excluded_project_ids": [],
            "verified_account_models": [],
        }
    raw = read_json(path)
    if raw.get("schema_version") != 1:
        raise RoomError("Unsupported config/worker-login.json schema_version")
    enabled = raw.get("enabled", False)
    project_ids = raw.get("project_ids", [])
    include_registered_projects = raw.get("include_registered_projects", False)
    excluded_project_ids = raw.get("excluded_project_ids", [])
    verified_models = raw.get("verified_account_models", [])
    if not isinstance(enabled, bool):
        raise RoomError("config/worker-login.json enabled must be boolean")
    if not isinstance(project_ids, list) or not all(
        isinstance(item, str) and item.strip() for item in project_ids
    ):
        raise RoomError(
            "config/worker-login.json project_ids must be non-empty strings"
        )
    if len(project_ids) != len(set(project_ids)):
        raise RoomError("config/worker-login.json project_ids contains duplicates")
    if not isinstance(include_registered_projects, bool):
        raise RoomError(
            "config/worker-login.json include_registered_projects must be boolean"
        )
    if not isinstance(excluded_project_ids, list) or not all(
        isinstance(item, str) and item.strip() for item in excluded_project_ids
    ):
        raise RoomError(
            "config/worker-login.json excluded_project_ids must be non-empty strings"
        )
    if len(excluded_project_ids) != len(set(excluded_project_ids)):
        raise RoomError(
            "config/worker-login.json excluded_project_ids contains duplicates"
        )
    if not isinstance(verified_models, list) or not all(
        isinstance(item, str) and item.strip() for item in verified_models
    ):
        raise RoomError(
            "config/worker-login.json verified_account_models must be "
            "non-empty strings"
        )
    if len(verified_models) != len(set(verified_models)):
        raise RoomError(
            "config/worker-login.json verified_account_models contains duplicates"
        )
    return {
        "schema_version": 1,
        "enabled": enabled,
        "project_ids": list(project_ids),
        "include_registered_projects": include_registered_projects,
        "excluded_project_ids": list(excluded_project_ids),
        "verified_account_models": list(verified_models),
    }


def _login_registered_project_binding(task: TaskContext) -> dict[str, Any] | None:
    from devroom_boss import BossRegistry

    registry = BossRegistry(task.root)
    try:
        binding = registry.snapshot().get(task.project_id)
        if not isinstance(binding, dict) or binding.get("status") != "ACTIVE":
            return None
        checkpoint = registry.checkpoint_path(task.project_id)
        expected_checkpoint = str(checkpoint)
        if (
            binding.get("checkpoint") != expected_checkpoint
            or task.data.get("project_checkpoint") != expected_checkpoint
        ):
            return None
        record = registry.checkpoint(task.project_id)
    except (EventError, OSError, ValueError):
        return None
    if (
        not record
        or record.get("canonical_path") != binding.get("workspace")
        or str(record.get("status", "")).upper() in {"ARCHIVED", "COMPLETED"}
    ):
        return None
    return binding


def _assert_login_dispatch_allowed(task: TaskContext) -> None:
    if task.provider != LOGIN_PROVIDER:
        return
    policy = load_login_policy(task.root)
    if not policy["enabled"] or task.project_id in policy["excluded_project_ids"]:
        raise RoomError(
            "openai-login is disabled for this project by config/worker-login.json"
        )
    if (
        task.project_id not in policy["project_ids"]
        and (
            not policy["include_registered_projects"]
            or _login_registered_project_binding(task) is None
        )
    ):
        raise RoomError(
            "openai-login is disabled for this project by config/worker-login.json"
        )
    if (
        task.model is not None
        and task.model not in policy["verified_account_models"]
    ):
        raise RoomError(
            "openai-login task model is not explicitly verified for this account"
        )


def _login_home(task: TaskContext) -> Path:
    return task.root.resolve(strict=False) / LOGIN_HOME_RELATIVE_PATH


def _server_provider(task: TaskContext) -> str:
    return (
        LOGIN_SERVER_PROVIDER
        if task.provider == LOGIN_PROVIDER
        else "deepseek"
    )


def _record_thread_identity(
    runtime: dict[str, Any],
    task: TaskContext,
    response: dict[str, Any],
) -> None:
    model = response.get("model")
    provider = response.get("modelProvider")
    if (
        not isinstance(model, str)
        or not model.strip()
        or not isinstance(provider, str)
        or not provider.strip()
    ):
        raise RoomError("App-server returned no sanitized model/provider identity")
    model = "".join(character for character in model if character.isprintable()).strip()[:200]
    provider = "".join(
        character for character in provider if character.isprintable()
    ).strip()[:100]
    if not model or not provider:
        raise RoomError("App-server returned an invalid model/provider identity")
    runtime["model"] = model
    runtime["model_provider"] = provider
    if task.provider == LOGIN_PROVIDER:
        runtime["login_effective_model"] = model
        runtime["login_effective_provider"] = provider


def load_v3_enablement(root: Path = ROOT) -> dict[str, Any]:
    room_path = root / "config/room.json"
    if room_path.is_file():
        room = read_json(room_path)
        workers = room.get("workers") or {}
        if not isinstance(workers, dict):
            raise RoomError("config/room.json workers must be an object")
        raw = workers.get("v3")
    else:
        raw = None
    if raw is None:
        return copy.deepcopy(V3_ENABLEMENT_SCHEMA)
    if not isinstance(raw, dict):
        raise RoomError("workers.v3 enablement must be an object")
    if raw.get("schema_version") != V3_ENABLEMENT_SCHEMA_VERSION:
        raise RoomError("Unsupported workers.v3 schema_version")
    mode = raw.get("mode", "admission")
    if mode not in {"admission", "legacy_event_wait"}:
        raise RoomError("workers.v3 mode must be admission or legacy_event_wait")
    legacy = raw.get("legacy_event_wait", {})
    if not isinstance(legacy, dict):
        raise RoomError("workers.v3.legacy_event_wait must be an object")
    enabled = legacy.get("enabled", False)
    task_ids = legacy.get("task_ids", [])
    if not isinstance(enabled, bool):
        raise RoomError("workers.v3.legacy_event_wait.enabled must be boolean")
    if not isinstance(task_ids, list) or not all(
        isinstance(item, str) and TASK_ID_RE.match(item) for item in task_ids
    ):
        raise RoomError("workers.v3.legacy_event_wait.task_ids must be task IDs")
    capacity = raw.get("provider_capacity", {})
    if not isinstance(capacity, dict):
        raise RoomError("workers.v3.provider_capacity must be an object")
    for provider_name, value in capacity.items():
        if (
            not isinstance(provider_name, str)
            or not provider_name
            or isinstance(value, bool)
            or not isinstance(value, int)
            or value < 1
        ):
            raise RoomError(
                "workers.v3.provider_capacity values must be positive integers"
            )
    keys = raw.get("keys", [])
    if not isinstance(keys, list) or not all(isinstance(item, dict) for item in keys):
        raise RoomError("workers.v3.keys must be a list of objects")
    cooldown_until = raw.get("cooldown_until", {})
    if not isinstance(cooldown_until, dict):
        raise RoomError("workers.v3.cooldown_until must be an object")
    return {
        "schema_version": V3_ENABLEMENT_SCHEMA_VERSION,
        "mode": mode,
        "provider_capacity": copy.deepcopy(capacity),
        "legacy_event_wait": {
            "enabled": enabled,
            "task_ids": list(task_ids),
        },
        "keys": copy.deepcopy(keys),
        "cooldown_until": copy.deepcopy(cooldown_until),
    }


def _task_uses_legacy_event_wait(task: TaskContext) -> bool:
    requested = task.controller.get("mode")
    legacy = task.data.get("legacy_event_wait")
    return requested == "legacy_event_wait" or legacy is True


def _assert_legacy_dispatch_allowed(task: TaskContext, *, explicit: bool) -> None:
    policy = load_v3_enablement(task.root)
    if not explicit or not _task_uses_legacy_event_wait(task):
        raise RoomError(
            "Legacy EVENT_WAIT dispatch requires an explicit legacy task packet and CLI policy"
        )
    if AdmissionStore(task.root).scheduler_mode()["mode"] == "SOLO":
        raise RoomError("SOLO requires Scheduler admission for new Worker dispatches")
    allowed = policy["legacy_event_wait"]
    if not allowed["enabled"] or task.task_id not in allowed["task_ids"]:
        raise RoomError(
            "Legacy EVENT_WAIT dispatch is not explicitly enabled for this task"
        )


def _credential_entry(task: TaskContext) -> dict[str, Any]:
    if task.provider == LOGIN_PROVIDER:
        return {
            "key_id": LOGIN_ACCOUNT_KEY_ID,
            "provider": LOGIN_PROVIDER,
            "synthetic": True,
        }
    inventory = credential_inventory(task.root)
    credentials = inventory["credentials"]
    selected = None
    if task.credential_key_id:
        selected = next(
            (
                item
                for item in credentials
                if item.get("key_id") == task.credential_key_id
            ),
            None,
        )
    else:
        selected = next(
            (
                item
                for item in credentials
                if item.get("credential_slot") == task.credential_slot
            ),
            None,
        )
    if selected is None:
        raise RoomError(
            "Task credential is absent from the current stable credential inventory"
        )
    return dict(selected)


def _admission_keys(root: Path) -> list[dict[str, Any]]:
    policy = load_v3_enablement(root)
    login_policy = load_login_policy(root)
    capacity = policy.get("provider_capacity") or {}
    overrides = {
        item.get("id"): item
        for item in policy.get("keys", [])
        if isinstance(item, dict) and isinstance(item.get("id"), str)
    }
    cooldowns = policy.get("cooldown_until") or {}
    try:
        dynamic_cooldowns = AdmissionStore(root).read_queue().get("key_cooldowns", {})
    except AdmissionError:
        dynamic_cooldowns = {}
    if not isinstance(dynamic_cooldowns, dict):
        dynamic_cooldowns = {}
    result: list[dict[str, Any]] = []
    try:
        credentials = credential_inventory(root)["credentials"]
    except RoomError as exc:
        if not login_policy["enabled"]:
            raise
        credentials = []
    for entry in credentials:
        key_id = str(entry["key_id"])
        override = overrides.get(key_id, {})
        provider = str(override.get("provider") or "deepseek")
        metadata: dict[str, Any] = {
            "id": key_id,
            "provider": provider,
            "enabled": override.get("enabled", True),
        }
        explicit_capacity = override.get("max_concurrency")
        if explicit_capacity is None:
            explicit_capacity = capacity.get(provider)
        if explicit_capacity is not None:
            metadata["max_concurrency"] = explicit_capacity
        configured_cooldown = override.get(
            "cooldown_until", cooldowns.get(key_id)
        )
        dynamic = dynamic_cooldowns.get(key_id)
        dynamic_until = dynamic.get("cooldown_until") if isinstance(dynamic, dict) else None
        cooldown_values: list[float] = []
        try:
            for value in (configured_cooldown, dynamic_until):
                normalized = admission.normalize_cooldown(value)
                if normalized is not None:
                    cooldown_values.append(normalized)
        except AdmissionError as exc:
            raise RoomError(str(exc)) from exc
        if cooldown_values:
            metadata["cooldown_until"] = max(cooldown_values)
        result.append(metadata)
    if any(item["id"] == LOGIN_ACCOUNT_KEY_ID for item in result):
        raise RoomError(
            f"Reserved synthetic account key collides with {LOGIN_ACCOUNT_KEY_ID}"
        )
    if login_policy["enabled"]:
        result.append(
            {
                "id": LOGIN_ACCOUNT_KEY_ID,
                "provider": LOGIN_PROVIDER,
                "enabled": True,
                "max_concurrency": 1,
                "synthetic_account_pool": True,
            }
        )
    return result


def _keys_for_task_provider(
    keys: list[dict[str, Any]],
    provider: str,
) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for item in keys:
        if not isinstance(item, dict):
            if provider == "deepseek":
                result.append(item)
            continue
        key_provider = item.get("provider")
        if provider == LOGIN_PROVIDER:
            if key_provider == LOGIN_PROVIDER:
                result.append(item)
        elif provider == "deepseek":
            if key_provider in {None, "deepseek"}:
                result.append(item)
        elif key_provider in {None, provider}:
            result.append(item)
    return result


def _packet_digest(task: TaskContext) -> str:
    return hashlib.sha256(json.dumps(task.data, sort_keys=True).encode()).hexdigest()


def _admission_task_record(task: TaskContext) -> dict[str, Any]:
    _assert_login_dispatch_allowed(task)
    selection = _select_lab_for_task(task)
    return {
        "task_id": task.task_id,
        "project_id": task.project_id,
        "attempt": task.attempt,
        "cwd": str(task.cwd),
        "worktree": str(task.data.get("worktree") or task.cwd),
        "dependencies": list(task.dependencies),
        "write_paths": list(task.write_paths),
        "output_dirs": [str(path) for path in task.output_dirs],
        "shared_resources": list(dict.fromkeys([
            *(task.data.get("shared_resources") or []),
            *selection.get("shared_resources", []),
        ])),
        "resource_claims": task.data.get("resource_claims", {}),
        "lab_claims": selection.get("resource_claims", {}),
        "lab_request": selection.get("request"),
        "lab_environment": (selection.get("selected") or {}).get("id"),
        "packet_sha256": _packet_digest(task),
        "resource_requirements": dict(task.resource_requirements),
        "provider": task.provider,
    }


def _normalize_lab_requirement(task: TaskContext) -> dict[str, Any] | None:
    if not task.lab_requirement:
        return None
    raw = task.lab_requirement
    platform_name = raw.get("platform")
    architecture = raw.get("arch")
    capabilities = raw.get("capabilities", [])
    verified_only = raw.get("verified_only", False)
    runner = raw.get("runner")
    if platform_name is not None and (
        not isinstance(platform_name, str) or not platform_name.strip()
    ):
        raise RoomError("Task lab.platform must be a non-empty string")
    if architecture is not None and (
        not isinstance(architecture, str) or not architecture.strip()
    ):
        raise RoomError("Task lab.arch must be a non-empty string")
    if not isinstance(capabilities, list) or not all(
        isinstance(value, str) and value.strip() for value in capabilities
    ):
        raise RoomError("Task lab.capabilities must be a list of strings")
    if not isinstance(verified_only, bool):
        raise RoomError("Task lab.verified_only must be boolean")
    if runner is not None and not isinstance(runner, (str, dict)):
        raise RoomError("Task lab.runner must be a string or object")
    return {
        "platform": platform_name.strip() if isinstance(platform_name, str) else None,
        "arch": architecture.strip() if isinstance(architecture, str) else None,
        "capabilities": sorted({value.strip().lower() for value in capabilities}),
        "verified_only": verified_only,
        "runner": copy.deepcopy(runner),
        **({"docker": copy.deepcopy(raw["docker"])} if "docker" in raw else {}),
    }


def _native_ios_lifecycle_recipe(task: TaskContext) -> str | None:
    from devroom_native_execution import IOS_NATIVE_LIFECYCLE_RECIPES, PROTOCOL

    job = task.data.get("native_job")
    if not isinstance(job, dict) or job.get("protocol") != PROTOCOL:
        return None
    tests = job.get("tests")
    recipe_ids = [job.get("recipe")]
    if isinstance(tests, list):
        recipe_ids.extend(item.get("recipe") for item in tests if isinstance(item, dict))
    lifecycle = [item for item in recipe_ids if item in IOS_NATIVE_LIFECYCLE_RECIPES]
    if len(lifecycle) > 1:
        raise RoomError("Native job requires exactly one simulator lifecycle recipe")
    return lifecycle[0] if lifecycle else None


def _uses_native_ios_lifecycle(task: TaskContext) -> bool:
    return _native_ios_lifecycle_recipe(task) is not None


def _exact_mobile_runner_inventory_id(
    requirement: dict[str, Any] | None,
) -> str | None:
    runner = requirement.get("runner") if requirement is not None else None
    if isinstance(runner, str) and runner.startswith(("ios-sim-", "android-avd-")):
        return runner
    return None


def _select_lab_for_task(task: TaskContext, *, inventory=None, environment_id=None,
                         legacy=False) -> dict[str, Any]:
    requirement = _normalize_lab_requirement(task)
    native_ios_recipe = _native_ios_lifecycle_recipe(task)
    if native_ios_recipe is not None:
        from devroom_native_execution import IOS_XCUITEST_LIFECYCLE_RECIPES, _ios_target_profile

        target = _ios_target_profile(native_ios_recipe)
        if (
            native_ios_recipe in IOS_XCUITEST_LIFECYCLE_RECIPES
            and task.project_id != "room-demo-000000000001"
        ):
            raise RoomError("XCUITest fixture recipe is scoped to the Dev Room project")
        if (
            requirement is None
            or requirement["platform"] != "ios"
            or requirement["runner"] not in (target.udid, target.lab_environment)
            or task.data.get("lab_environment") != target.lab_environment
            or environment_id not in (None, target.lab_environment)
        ):
            raise RoomError("Native iOS lifecycle requires the exact simulator admission")
        environment_id = target.lab_environment
    if requirement is None:
        return {
            "schema_version": 1,
            "required": False,
            "selected": None,
            "shared_resources": [],
        }
    exact_mobile_id = _exact_mobile_runner_inventory_id(requirement)
    if exact_mobile_id is not None:
        explicit_environment_ids = (
            task.data.get("lab_environment"),
            environment_id,
        )
        if any(
            value is not None and value != exact_mobile_id
            for value in explicit_environment_ids
        ):
            raise RoomError(
                "Exact mobile lab runner conflicts with the explicit lab environment"
            )
    inventory_path = task.root / "lab-inventory.json"
    if not inventory_path.is_file():
        return {
            "schema_version": 1,
            "required": True,
            "selected": None,
            "shared_resources": [],
            "reason": "lab inventory is unavailable",
            "request": requirement,
        }
    try:
        data = lab.load_inventory(inventory_path) if inventory is None else inventory
        matches = lab.select_environments(
            data,
            platform_name=requirement["platform"],
            architecture=requirement["arch"],
            capabilities=requirement["capabilities"],
            verified_only=requirement["verified_only"],
            include_busy=True,
        )
        if exact_mobile_id is not None:
            matches = [item for item in matches if item["id"] == exact_mobile_id]
        if environment_id:
            matches = [item for item in matches if item["id"] == environment_id]
        vm_job = task.data.get("vm_job")
        if isinstance(vm_job, dict) and vm_job.get("protocol") == "devroom-vm-job-v1":
            matches = [item for item in matches if item.get("kind") == "vm"
                       and item.get("uuid") == requirement["runner"]]
    except lab.LabError as exc:
        return {
            "schema_version": 1,
            "required": True,
            "selected": None,
            "shared_resources": [],
            "reason": f"lab selection failed: {exc}",
            "request": requirement,
        }
    if not matches:
        return {
            "schema_version": 1,
            "required": True,
            "selected": None,
            "shared_resources": [],
            "reason": "lab selection has no available matching environment",
            "request": requirement,
        }
    selected = matches[0]
    from devroom_resources import SHARED, docker_resources, environment_claim

    engine = environment_claim(selected["id"])
    reservation_id = lab.stable_reservation_id(selected["id"], "devroom-v3-controller")
    shared_resources = [engine, f"lab:reservation:{reservation_id}"]
    resource_claims = {}
    isolation = None
    if not legacy and selected.get("kind") == "container-runtime":
        try:
            resource_claims, namespace = docker_resources(
                requirement.get("docker", {}), environment_id=selected["id"],
                project_id=task.project_id, task_id=task.task_id, attempt=task.attempt,
            )
        except ValueError as exc:
            raise RoomError(str(exc)) from exc
        isolation = {"namespace": namespace, "compose_project": namespace,
                     "mode": requirement.get("docker", {}).get("mode", "shared"),
                     "fixed_resources": requirement.get("docker", {})}
        shared_resources = []
    elif "docker" in requirement:
        raise RoomError("lab.docker requires a container-runtime environment")
    elif not legacy and selected.get("kind") == "host":
        resource_claims = {engine: SHARED}
        shared_resources = []
    public_selection = {
        "id": selected["id"],
        "name": selected["name"],
        "status": selected["effective_status"],
        "platform": selected["platform"],
        "arch": selected["arch"],
        "capabilities": list(selected["capabilities"]),
        "kind": selected.get("kind"),
        "runtime_version": selected.get("runtime_version"),
        "tools": copy.deepcopy(selected.get("tools", {})),
        "lifecycle": copy.deepcopy(selected.get("lifecycle", {})),
        "runner": copy.deepcopy(requirement["runner"]),
        **({"reservation": copy.deepcopy(selected["reservation"])}
           if selected.get("reservation") else {}),
        **({"reservation_id": reservation_id} if shared_resources else {}),
        **({"docker_isolation": isolation} if isolation else {}),
    }
    return {
        "schema_version": 1,
        "required": True,
        "request": requirement,
        "selected": public_selection,
        "shared_resources": shared_resources,
        "resource_claims": resource_claims,
        "alternatives": [
            {"id": item["id"], "status": item["effective_status"]}
            for item in matches[1:6]
        ],
    }


def _admission_owner() -> str:
    return f"devroom-controller-{os.getpid()}"


def _reservation_identity_binding(
    task: TaskContext,
    reservation: dict[str, Any],
) -> dict[str, Any]:
    return {
        "task_id": task.task_id,
        "project_id": task.project_id,
        "attempt": reservation.get("attempt"),
        "key_id": reservation.get("key_id"),
        "provider": reservation.get("provider"),
        "cwd": str(task.cwd),
        "worktree": str(
            _absolute(task.data.get("worktree") or task.cwd, task.cwd)
        ),
    }


def _runtime_credential_binding(
    task: TaskContext,
    key_id: str,
    *,
    credential_slot: int | None = None,
) -> dict[str, Any]:
    if task.provider == LOGIN_PROVIDER:
        if key_id != LOGIN_ACCOUNT_KEY_ID:
            raise RoomError("Login Worker admission did not select its account pool")
        return {
            "key_id": LOGIN_ACCOUNT_KEY_ID,
            "provider": LOGIN_PROVIDER,
            "root": str(task.root.resolve(strict=False)),
            "synthetic": True,
        }
    actual_slot = credential_slot
    if actual_slot is None:
        try:
            actual_slot = next(
                (
                    int(item["credential_slot"])
                    for item in credential_inventory(task.root)["credentials"]
                    if item.get("key_id") == key_id
                ),
                None,
            )
        except (KeyError, TypeError, ValueError, RoomError):
            actual_slot = None
    binding = {
        "key_id": key_id,
        "provider": task.provider,
        "root": str(task.root.resolve(strict=False)),
    }
    if isinstance(actual_slot, int) and actual_slot > 0:
        binding["credential_slot"] = actual_slot
    return binding


def _verify_runtime_credential(
    task: TaskContext,
    runtime: dict[str, Any],
) -> dict[str, Any]:
    binding = runtime.get("credential_binding")
    if not isinstance(binding, dict):
        raise RoomError("V3 checkpoint has no credential binding")
    if isinstance(runtime.get("credential_block"), dict):
        raise RoomError(
            "Bound credential is blocked by a definitive provider failure; "
            "repair or replace it before resuming"
        )
    key_id = binding.get("key_id")
    root_value = binding.get("root")
    if (
        not isinstance(key_id, str)
        or not key_id
        or root_value != str(task.root.resolve(strict=False))
    ):
        raise RoomError("V3 credential binding does not match the room root")
    binding_provider = binding.get("provider")
    if binding_provider is not None and binding_provider != task.provider:
        raise RoomError("V3 credential binding provider changed from the task")
    if task.provider == LOGIN_PROVIDER:
        if (
            key_id != LOGIN_ACCOUNT_KEY_ID
            or binding.get("provider") != LOGIN_PROVIDER
            or binding.get("synthetic") is not True
            or "credential_slot" in binding
        ):
            raise RoomError(
                "Login Worker credential binding is not the immutable account pool"
            )
        reservation_id = runtime.get("reservation_id")
        if not isinstance(reservation_id, str):
            raise RoomError("Login Worker runtime has no admission reservation")
        reservation = _active_reservation_for_task(task, reservation_id)
        if reservation is None:
            raise RoomError("Login Worker reservation is no longer active")
        reservation_attempt = reservation.get("attempt")
        if (
            not isinstance(reservation_attempt, int)
            or isinstance(reservation_attempt, bool)
            or reservation_attempt < 1
            or isinstance(task.attempt, bool)
            or task.attempt < reservation_attempt
        ):
            raise RoomError(
                "Login Worker task attempt predates its original reservation"
            )
        stored_reservation_attempt = runtime.get(
            "reservation_attempt", reservation_attempt
        )
        if stored_reservation_attempt != reservation_attempt:
            raise RoomError(
                "Login Worker original reservation attempt changed"
            )
        expected = _reservation_identity_binding(task, reservation)
        if any(reservation.get(field) != value for field, value in expected.items()):
            raise RoomError(
                "Login Worker reservation binding changed from the task packet"
            )
        stored_binding = runtime.get("reservation_binding")
        if stored_binding is not None and stored_binding != expected:
            raise RoomError("Login Worker archived reservation binding changed")
        runtime["reservation_attempt"] = reservation_attempt
        runtime["reservation_binding"] = expected
        expected_home = _login_home(task)
        if (
            runtime.get("worker_home") is not None
            and Path(str(runtime["worker_home"])).resolve(strict=False)
            != expected_home.resolve(strict=False)
        ):
            raise RoomError("Login Worker runtime uses a non-isolated Codex home")
        return runtime
    helper = task.root / "scripts/deepseek_credential.py"
    completed = subprocess.run(
        [
            sys.executable,
            str(helper),
            "--key-id",
            key_id,
            "--root",
            str(task.root),
            "--check",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=10,
        check=False,
    )
    if completed.returncode != 0:
        raise RoomError(
            "Bound credential is unavailable, removed, or no longer valid"
        )
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise RoomError("Credential helper returned invalid binding metadata") from exc
    if (
        payload.get("status") != "OK"
        or payload.get("key_id") != key_id
    ):
        raise RoomError("Credential helper returned a different key binding")
    admission_key = next(
        (
            item
            for item in _admission_keys(task.root)
            if item.get("id") == key_id
        ),
        None,
    )
    if admission_key is None or admission_key.get("enabled") is not True:
        raise RoomError("Bound credential is disabled in the V3 admission policy")
    cooldown = admission_key.get("cooldown_until")
    if (
        isinstance(cooldown, (int, float))
        and not isinstance(cooldown, bool)
        and float(cooldown) > time.time()
    ):
        raise RoomError("Bound credential is in provider cooldown")
    binding["credential_slot"] = payload.get("selected_slot")
    runtime["credential_binding"] = binding
    return runtime


def _materialize_bound_worker_home(
    task: TaskContext,
    runtime: dict[str, Any],
) -> Path:
    binding = runtime.get("credential_binding")
    if binding is None and runtime.get("controller_mode") != "admission":
        return materialize_worker_home(task)
    runtime = _verify_runtime_credential(task, runtime)
    if task.provider == LOGIN_PROVIDER:
        worker_home, profile_current = _login_followup_profile(task)
        if not profile_current:
            worker_home = materialize_login_worker_home(task)
        runtime["worker_home"] = str(worker_home)
        receipt = login_status_receipt(task, worker_home)
        runtime["login_status"] = receipt
        runtime["login_auth_gate"] = _login_gate(
            task,
            worker_home,
            receipt,
        )
        if receipt.get("ready") is not True:
            raise RoomError(
                "Login Worker official ChatGPT login is required"
            )
        return worker_home
    return materialize_worker_home(
        task,
        credential_key_id=str(runtime["credential_binding"]["key_id"]),
    )


def _runtime_process_records(runtime: dict[str, Any]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if guest_dispatch.is_guest_runtime(runtime):
        pid = runtime.get("pid")
        fingerprint = runtime.get("pid_fingerprint")
        if guest_dispatch.process_is_owned(pid, fingerprint):
            return [{"pid": pid, "fingerprint": fingerprint}]
        return []
    for pid_key, fingerprint_key in (
        ("pid", "pid_fingerprint"),
        ("tui_pid", "tui_pid_fingerprint"),
        ("tui_supervisor_pid", "tui_supervisor_pid_fingerprint"),
    ):
        pid = runtime.get(pid_key)
        fingerprint = runtime.get(fingerprint_key)
        if process_is_owned(pid, fingerprint):
            records.append({"pid": pid, "fingerprint": fingerprint})
    known = {(item["pid"], item["fingerprint"]) for item in records}
    for item in devroom_tmux.owned_processes(runtime):
        key = (item["pid"], item["fingerprint"])
        if key not in known:
            records.append({"pid": item["pid"], "fingerprint": item["fingerprint"]})
            known.add(key)
    return records


def _active_reservation_for_task(
    task: TaskContext,
    reservation_id: str | None = None,
) -> dict[str, Any] | None:
    queue = AdmissionStore(task.root).read_queue()
    for item in queue["reservations"].values():
        if (
            isinstance(item, dict)
            and item.get("task_id") == task.task_id
            and item.get("state") in {"reserved", "launched"}
            and (reservation_id is None or item.get("reservation_id") == reservation_id)
        ):
            return item
    return None


def _reservation_record(
    task: TaskContext,
    reservation_id: str,
) -> dict[str, Any] | None:
    queue = AdmissionStore(task.root).read_queue()
    item = queue["reservations"].get(reservation_id)
    return item if isinstance(item, dict) else None


def _require_active_reservation(
    task: TaskContext,
    runtime: dict[str, Any],
) -> dict[str, Any] | None:
    if (
        runtime.get("credential_binding") is None
        and runtime.get("controller_mode") != "admission"
    ):
        return None
    reservation_id = runtime.get("reservation_id")
    if not isinstance(reservation_id, str):
        raise RoomError("V3 runtime has no active admission reservation")
    reservation = _active_reservation_for_task(task, reservation_id)
    if reservation is None:
        raise RoomError(
            "V3 runtime has no active reservation; resume/followup cannot restart unreserved"
        )
    return reservation


def _assert_turn_send_reconciled(runtime: dict[str, Any]) -> None:
    if runtime.get("status") in {"TURN_SEND_PENDING", "TURN_SEND_UNKNOWN"} or (
        runtime.get("status") == "FAILED"
        and runtime.get("failed_rpc_method") == "turn/start"
    ):
        raise RoomError(
            "The previous turn send has an unknown outcome; reconcile the thread before retrying"
        )


def _turn_send_client_user_message_id(task: TaskContext, purpose: str) -> str:
    safe_purpose = re.sub(r"[^a-z0-9-]+", "-", purpose.lower()).strip("-")[:24]
    return f"devroom-{safe_purpose}-{task.task_id[:24]}-a{task.attempt}"


def _persist_turn_send_pending(
    task: TaskContext,
    runtime: dict[str, Any],
    *,
    purpose: str,
    prompt: str,
    client_user_message_id: str | None = None,
) -> str:
    client_id = client_user_message_id or _turn_send_client_user_message_id(
        task, purpose
    )
    runtime["status"] = "TURN_SEND_PENDING"
    runtime["pending_turn_send"] = {
        "schema_version": 1,
        "purpose": purpose,
        "client_user_message_id": client_id,
        "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
        "base_turn_id": runtime.get("turn_id"),
        "state": "SENDING",
        "recorded_at": utc_now(),
    }
    save_runtime(task, runtime)
    return client_id


def _mark_turn_send_ack(
    runtime: dict[str, Any],
    turn_id: str,
    *,
    recovered: bool = False,
) -> None:
    runtime["turn_id"] = turn_id
    runtime["status"] = "ACK"
    pending = runtime.get("pending_turn_send")
    if isinstance(pending, dict):
        pending.update(
            {
                "state": "RECOVERED" if recovered else "ACK",
                "turn_id": turn_id,
                "acknowledged_at": utc_now(),
            }
        )
        if recovered:
            pending["recovered_at"] = utc_now()


def _turn_send_unknown_event(
    task: TaskContext,
    runtime: dict[str, Any],
    *,
    reason: str,
) -> dict[str, Any]:
    pending = runtime.get("pending_turn_send") or {}
    client_id = str(pending.get("client_user_message_id") or "NO_CLIENT_ID")[:100]
    inbox = _event_inbox(task.root)
    return _incident_event(
        inbox,
        task,
        runtime,
        incident_key=(
            f"turn-send:{task.task_id}:{task.attempt}:"
            f"{client_id}:{reason}"
        ),
        summary=(
            "Turn send outcome is unresolved; reservation retained and no duplicate "
            "follow-up will be sent"
        ),
        details={
            "operation": "turn_send_reconcile",
            "reason": reason,
            "client_user_message_id": client_id,
        },
    )


def _persist_turn_send_unknown(
    task: TaskContext,
    runtime: dict[str, Any],
    *,
    reason: str,
) -> dict[str, Any]:
    runtime["status"] = "TURN_SEND_UNKNOWN"
    pending = runtime.get("pending_turn_send")
    if isinstance(pending, dict):
        pending["state"] = "UNKNOWN"
        pending["unknown_reason"] = reason
    save_runtime(task, runtime)
    return _turn_send_unknown_event(task, runtime, reason=reason)


def _reconcile_pending_turn_send(
    task: TaskContext,
    runtime: dict[str, Any],
) -> dict[str, Any]:
    pending = runtime.get("pending_turn_send")
    if not isinstance(pending, dict):
        _persist_turn_send_unknown(
            task,
            runtime,
            reason="missing_pending_send_receipt",
        )
        return runtime
    client_id = pending.get("client_user_message_id")
    prompt_sha256 = pending.get("prompt_sha256")
    if not isinstance(client_id, str) or not isinstance(prompt_sha256, str):
        _persist_turn_send_unknown(
            task,
            runtime,
            reason="invalid_pending_send_receipt",
        )
        return runtime
    try:
        with _connect_session(task, runtime, timeout=5, open_timeout=3) as ws:
            deferred: list[dict[str, Any]] = []

            def on_message(message: dict[str, Any]) -> None:
                if "method" in message and "id" in message:
                    _reply_unsupported_request(ws, message)
                deferred.append(message)

            thread_resume(
                ws,
                task,
                str(runtime["thread_id"]),
                on_message=on_message,
                deferred=deferred,
                timeout=5,
                exclude_turns=True,
            )
            response = thread_turns_list(
                ws,
                str(runtime["thread_id"]),
                limit=20,
                items_view="full",
                sort_direction="desc",
                on_message=on_message,
                deferred=deferred,
                timeout=5,
            )
            turns = response.get("data") or []
            matches = [
                turn
                for turn in turns
                if isinstance(turn, dict)
                and _turn_followup_matches(turn, "", str(client_id))
            ]
            if not matches:
                matches = [
                    turn
                    for turn in turns
                    if isinstance(turn, dict)
                    and _turn_user_message_prompt_sha256(turn) == prompt_sha256
                ]
    except (KeyError, OSError, RoomError, TimeoutError, TypeError, EventError):
        _persist_turn_send_unknown(
            task,
            runtime,
            reason="native_reconciliation_unavailable",
        )
        return runtime
    if len(matches) != 1 or not isinstance(matches[0].get("id"), str):
        _persist_turn_send_unknown(
            task,
            runtime,
            reason="no_unique_exact_turn" if not matches else "multiple_exact_turns",
        )
        return runtime
    _mark_turn_send_ack(runtime, str(matches[0]["id"]), recovered=True)
    save_runtime(task, runtime)
    _event_inbox(task.root).resolve_incidents(f"turn-send:{task.task_id}:")
    return runtime


@contextlib.contextmanager
def attempt_lock(task_dir: Path) -> Iterable[None]:
    lock_path = task_dir / "dispatch.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+") as handle:
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RoomError("Another dispatch operation owns this task") from exc
        handle.seek(0)
        handle.truncate()
        handle.write(f"{os.getpid()} {utc_now()}\n")
        handle.flush()
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def verify_output_dirs(task: TaskContext) -> None:
    for output_dir in task.output_dirs:
        output_dir.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(prefix=".devroom-write-probe.", dir=output_dir)
        probe = Path(name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(b"write probe\n")
                handle.flush()
                os.fsync(handle.fileno())
        finally:
            if probe.exists():
                probe.unlink()


def clean_environment(codex_home: Path, base: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        key: value
        for key, value in (base or os.environ).items()
        if key not in SECRET_ENV_NAMES
    }
    env["CODEX_HOME"] = str(codex_home)
    return env


def codex_binary() -> str:
    binary = shutil.which("codex")
    if binary:
        return str(Path(binary).resolve())
    fallback = Path("/opt/homebrew/bin/codex")
    if fallback.exists():
        return str(fallback)
    raise RoomError("Codex CLI was not found")


def materialize_worker_home(
    task: TaskContext,
    template: Path | None = None,
    root: Path | None = None,
    credential_key_id: str | None = None,
) -> Path:
    if task.provider == LOGIN_PROVIDER:
        raise RoomError(
            "openai-login must use the isolated fallback-login Codex home"
        )
    root = (root or task.root).resolve(strict=False)
    template = template or root / "config/templates/worker.toml"
    model_catalog = root / "config/model-catalog/deepseek.json"
    helper = root / "scripts/deepseek_credential.py"
    if not template.is_file():
        raise RoomError(f"Worker config template is missing: {template}")
    if not model_catalog.is_file():
        raise RoomError(f"Model catalog is missing: {model_catalog}")
    if not helper.is_file():
        raise RoomError(f"Credential helper is missing: {helper}")

    try:
        import tomllib
        import tomli_w
    except ImportError as exc:
        raise RoomError(
            "Config rendering requires Python 3.11+ and the pinned tomli-w dependency"
        ) from exc

    worker_home = root / "config/codex/workers" / task.worker_id
    worker_home.mkdir(parents=True, exist_ok=True)
    worker_home.chmod(0o700)
    # Parse the template before inserting paths so quotes or backslashes in the
    # room location never become TOML syntax.
    config = tomllib.loads(template.read_text(encoding="utf-8"))
    config["model"] = task.model
    config["model_catalog_json"] = str(model_catalog)
    config["web_search"] = "disabled"
    agents = config.setdefault("agents", {})
    if not isinstance(agents, dict):
        raise RoomError("Worker template has an invalid [agents] table")
    agents["enabled"] = False
    shell_policy = config.setdefault("shell_environment_policy", {})
    if not isinstance(shell_policy, dict):
        raise RoomError("Worker template has an invalid shell environment policy")
    shell_policy.setdefault("inherit", "core")
    shell_policy["exclude"] = sorted(SECRET_ENV_NAMES)
    provider = config.get("model_providers", {}).get("deepseek")
    if not isinstance(provider, dict):
        raise RoomError("Worker template has no DeepSeek provider")
    auth = provider.get("auth")
    if not isinstance(auth, dict):
        raise RoomError("Worker template has no command-backed auth")
    auth["command"] = str(Path(sys.executable).resolve())
    if credential_key_id:
        auth["args"] = [
            str(root / "scripts/deepseek_credential.py"),
            "--key-id",
            credential_key_id,
            "--root",
            str(root),
        ]
    else:
        auth["args"] = [
            str(root / "scripts/deepseek_credential.py"),
            "--slot",
            str(task.credential_slot),
        ]
    try:
        cua.render_worker_config(task, root, model_catalog, worker_home, config, atomic_write_text)
    except cua.ScopeError as exc:
        raise RoomError(str(exc)) from exc
    config_path = worker_home / "config.toml"
    atomic_write_text(config_path, tomli_w.dumps(config), mode=0o600)
    tools_path = root / "config/tools.json"
    if tools_path.is_file():
        from devroom_worker_tools import render_selected

        render_selected(task.data, root, worker_home, tools_path, atomic_write_text)

    verification = tomllib.loads(config_path.read_text(encoding="utf-8"))
    if verification.get("model") != task.model:
        raise RoomError("Rendered worker model does not match the task")
    if verification.get("model_providers", {}).get("deepseek", {}).get("wire_api") != "responses":
        raise RoomError("Rendered worker provider is not using the Responses wire API")
    if verification.get("agents", {}).get("enabled") is not False:
        raise RoomError("Rendered worker config did not disable agents")
    if verification.get("web_search") != "disabled":
        raise RoomError("Rendered worker config did not disable web search")
    return worker_home


def materialize_login_worker_home(
    task: TaskContext,
    template: Path | None = None,
    root: Path | None = None,
) -> Path:
    if task.provider != LOGIN_PROVIDER:
        raise RoomError("Login Worker home requested for a non-login provider")
    root = (root or task.root).resolve(strict=False)
    expected_home = root / LOGIN_HOME_RELATIVE_PATH
    if expected_home.resolve(strict=False) != expected_home:
        raise RoomError("Login Worker Codex home must not resolve through a symlink")
    template = template or root / "config/templates/worker-login.toml"
    if not template.is_file():
        raise RoomError(f"Login Worker config template is missing: {template}")
    try:
        import tomllib
        import tomli_w
    except ImportError as exc:
        raise RoomError(
            "Config rendering requires Python 3.11+ and the pinned tomli-w dependency"
        ) from exc

    expected_home.mkdir(parents=True, exist_ok=True)
    expected_home.chmod(0o700)
    config = tomllib.loads(template.read_text(encoding="utf-8"))
    config["model_provider"] = LOGIN_SERVER_PROVIDER
    config["forced_login_method"] = "chatgpt"
    config["cli_auth_credentials_store"] = "file"
    config["web_search"] = "disabled"
    if task.model is not None:
        config["model"] = task.model
    else:
        config.pop("model", None)
    agents = config.setdefault("agents", {})
    if not isinstance(agents, dict):
        raise RoomError("Login Worker template has an invalid [agents] table")
    agents["enabled"] = False
    shell_policy = config.setdefault("shell_environment_policy", {})
    if not isinstance(shell_policy, dict):
        raise RoomError(
            "Login Worker template has an invalid shell environment policy"
        )
    shell_policy.setdefault("inherit", "core")
    shell_policy["exclude"] = sorted(SECRET_ENV_NAMES)
    if "model_providers" in config and "deepseek" in config["model_providers"]:
        raise RoomError(
            "Login Worker template must not include the DeepSeek provider"
        )
    try:
        cua.render_worker_config(
            task,
            root,
            root / "config/model-catalog/deepseek.json",
            expected_home,
            config,
            atomic_write_text,
        )
    except cua.ScopeError as exc:
        raise RoomError(str(exc)) from exc
    config_path = expected_home / "config.toml"
    atomic_write_text(config_path, tomli_w.dumps(config), mode=0o600)
    tools_path = root / "config/tools.json"
    if tools_path.is_file():
        from devroom_worker_tools import render_selected

        render_selected(task.data, root, expected_home, tools_path, atomic_write_text)

    verification = tomllib.loads(config_path.read_text(encoding="utf-8"))
    if (
        verification.get("model_provider") != LOGIN_SERVER_PROVIDER
        or verification.get("forced_login_method") != "chatgpt"
        or verification.get("cli_auth_credentials_store") != "file"
    ):
        raise RoomError("Rendered Login Worker is not isolated to ChatGPT file auth")
    if "deepseek" in verification.get("model_providers", {}):
        raise RoomError("Rendered Login Worker retained a DeepSeek provider")
    if task.model is None and "model" in verification:
        raise RoomError("Login Worker config pinned an unverified account model")
    if verification.get("agents", {}).get("enabled") is not False:
        raise RoomError("Rendered Login Worker config did not disable agents")
    if verification.get("web_search") != "disabled":
        raise RoomError("Rendered Login Worker config did not disable web search")
    if (expected_home / "config.toml").stat().st_mode & 0o777 != 0o600:
        raise RoomError("Rendered Login Worker config permissions are not 0600")
    return expected_home


def login_status_receipt(task: TaskContext, worker_home: Path) -> dict[str, Any]:
    expected_home = _login_home(task)
    if (
        worker_home.resolve(strict=False) != expected_home.resolve(strict=False)
        or worker_home != expected_home
    ):
        raise RoomError("Login Worker Codex home is not the exact isolated home")
    binary = Path(codex_binary()).resolve(strict=False)
    env = clean_environment(worker_home)
    if env.get("CODEX_HOME") != str(worker_home):
        raise RoomError("Login Worker status check did not use the isolated home")
    try:
        completed = subprocess.run(
            [str(binary), "login", "status"],
            cwd=task.root,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=20,
            check=False,
        )
        exit_code = completed.returncode
        status_text = " ".join(
            f"{completed.stdout or ''} {completed.stderr or ''}".casefold().split()
        )[:4096]
    except (OSError, subprocess.SubprocessError):
        exit_code = None
        status_text = ""
    if exit_code is None:
        state = "STATUS_UNAVAILABLE"
    elif exit_code != 0:
        state = (
            "NOT_LOGGED_IN"
            if "not logged in" in status_text
            else "STATUS_NOT_READY"
        )
    elif "api key" in status_text or "api-key" in status_text:
        state = "NON_CHATGPT_AUTH"
    elif "chatgpt" in status_text:
        state = "CHATGPT_AUTHENTICATED"
    else:
        state = "AUTH_METHOD_UNVERIFIED"
    receipt = {
        "state": state,
        "ready": state == "CHATGPT_AUTHENTICATED",
        "exit_code": exit_code,
        "binary": str(binary),
        "worker_home": str(worker_home),
        "config_sha256": sha256_file(worker_home / "config.toml"),
        "checked_at": utc_now(),
        "raw_output_persisted": False,
    }
    if binary.is_file():
        receipt["binary_sha256"] = sha256_file(binary)
    return receipt


def _readonly_login_profile_receipt(task: TaskContext) -> dict[str, Any]:
    home = _login_home(task)
    base = {
        "ready": False,
        "exit_code": None,
        "worker_home": str(home),
        "raw_output_persisted": False,
        "read_only": True,
    }
    if (
        home.is_symlink()
        or not home.is_dir()
        or home.resolve(strict=False) != home
    ):
        return {**base, "state": "PROFILE_REQUIRED", "reason": "home_missing_or_unsafe"}
    try:
        home_stat = home.stat()
    except OSError:
        return {**base, "state": "PROFILE_REQUIRED", "reason": "home_unreadable"}
    if home_stat.st_uid != os.geteuid() or home_stat.st_mode & 0o077:
        return {
            **base,
            "state": "PROFILE_REQUIRED",
            "reason": "home_permissions_unsafe",
        }
    config_path = home / "config.toml"
    if config_path.is_symlink() or not config_path.is_file():
        return {**base, "state": "PROFILE_REQUIRED", "reason": "config_missing_or_unsafe"}
    try:
        config_stat = config_path.stat()
        if config_stat.st_uid != os.geteuid() or config_stat.st_mode & 0o077:
            return {
                **base,
                "state": "PROFILE_REQUIRED",
                "reason": "config_permissions_unsafe",
            }
        import tomllib

        config = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {**base, "state": "PROFILE_REQUIRED", "reason": "config_invalid"}
    if (
        config.get("model_provider") != LOGIN_SERVER_PROVIDER
        or config.get("forced_login_method") != "chatgpt"
        or config.get("cli_auth_credentials_store") != "file"
        or "deepseek" in config.get("model_providers", {})
    ):
        return {
            **base,
            "state": "PROFILE_REQUIRED",
            "reason": "auth_settings_invalid",
        }
    return {
        **base,
        "state": "PROFILE_READY",
        "ready": True,
        "config_sha256": sha256_file(config_path),
    }


def _login_gate(
    task: TaskContext,
    worker_home: Path,
    receipt: dict[str, Any],
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "task_id": task.task_id,
        "attempt": task.attempt,
        "state": "READY" if receipt.get("ready") is True else "AUTH_REQUIRED",
        "receipt": receipt,
        "checked_at": utc_now(),
        "valid_until_epoch": time.time() + LOGIN_AUTH_RECHECK_SECONDS,
        "worker_home": str(worker_home),
    }


def _login_auth_gate(
    task: TaskContext,
    runtime: dict[str, Any] | None = None,
    *,
    force: bool = False,
) -> tuple[Path, dict[str, Any]]:
    now = time.time()
    expected_home = _login_home(task)
    cached = (runtime or {}).get("login_auth_gate")
    if (
        not force
        and isinstance(cached, dict)
        and cached.get("task_id") == task.task_id
        and cached.get("attempt") == task.attempt
        and cached.get("worker_home") == str(expected_home)
        and isinstance(cached.get("valid_until_epoch"), (int, float))
        and not isinstance(cached.get("valid_until_epoch"), bool)
        and now < float(cached["valid_until_epoch"])
    ):
        return expected_home, copy.deepcopy(cached)
    profile_receipt = _readonly_login_profile_receipt(task)
    receipt = (
        login_status_receipt(task, expected_home)
        if profile_receipt.get("ready") is True
        else profile_receipt
    )
    return expected_home, _login_gate(task, expected_home, receipt)


def _admitted_login_gate(
    task: TaskContext,
    runtime: dict[str, Any],
    reservation: dict[str, Any],
) -> tuple[Path, dict[str, Any]]:
    if (
        reservation.get("key_id") != LOGIN_ACCOUNT_KEY_ID
        or reservation.get("provider") != LOGIN_PROVIDER
        or reservation.get("task_id") != task.task_id
        or reservation.get("project_id") != task.project_id
        or reservation.get("state") not in {"reserved", "launched"}
        or reservation.get("owner") != runtime.get("reservation_owner")
    ):
        raise RoomError(
            "Login profile rendering requires the task's active account reservation"
        )
    worker_home = materialize_login_worker_home(task)
    receipt = login_status_receipt(task, worker_home)
    return worker_home, _login_gate(task, worker_home, receipt)


def _login_followup_profile(task: TaskContext) -> tuple[Path, bool]:
    home = _login_home(task)
    receipt = _readonly_login_profile_receipt(task)
    if receipt.get("ready") is not True:
        return home, False
    scope = cua.task_scope(task)
    if scope is None:
        return home, True
    installed_skill = home / "skills/background-computer-use/SKILL.md"
    if not installed_skill.is_file():
        return home, False
    try:
        import tomllib

        config = tomllib.loads((home / "config.toml").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return home, False
    return home, isinstance(config.get("mcp_servers", {}).get(cua.MCP_ID), dict)


def _queue_login_auth_required(
    task: TaskContext,
    gate: dict[str, Any],
) -> dict[str, Any]:
    runtime = _queue_runtime(
        task,
        reason=LOGIN_AUTH_REQUIRED_REASON,
        admission={"auth_gate": gate},
        state="WAITING_RESOURCE",
    )
    runtime.update(
        {
            "status": "QUEUED",
            "scheduler_state": "WAITING_RESOURCE",
            "queue_reason": LOGIN_AUTH_REQUIRED_REASON,
            "login_auth_gate": gate,
            "login_status": gate["receipt"],
            "worker_home": gate["worker_home"],
        }
    )
    if gate.get("state") == "AUTH_REQUIRED":
        runtime.setdefault("auth_required_at", utc_now())
    else:
        runtime.pop("auth_required_at", None)
    save_runtime(task, runtime)
    return runtime


def _release_login_auth_required_reservation(
    task: TaskContext,
    runtime: dict[str, Any],
    reservation: dict[str, Any],
    store: AdmissionStore,
    gate: dict[str, Any],
) -> dict[str, Any]:
    try:
        released = store.release(
            reservation["reservation_id"],
            owner=reservation["owner"],
            owned_processes_stopped=True,
        )
    except AdmissionError as exc:
        runtime["status"] = "FAILED"
        runtime["error"] = {
            "type": "AdmissionError",
            "message": str(exc)[:500],
        }
        save_runtime(task, runtime)
        raise RoomError(
            "Login authentication changed before launch and its reservation "
            "could not be released safely"
        ) from exc
    runtime["login_auth_release"] = {
        "reservation_id": reservation["reservation_id"],
        "reservation_attempt": reservation.get("attempt"),
        "released_at": released.get("released_at"),
        "state": released.get("state"),
    }
    for key in (
        "reservation_id",
        "reservation_owner",
        "credential_binding",
        "reservation_binding",
    ):
        runtime.pop(key, None)
    runtime.update(
        {
            "status": "QUEUED",
            "scheduler_state": "WAITING_RESOURCE",
            "queue_reason": LOGIN_AUTH_REQUIRED_REASON,
            "login_auth_gate": gate,
            "login_status": gate["receipt"],
            "worker_home": gate["worker_home"],
            "auth_required_at": utc_now(),
            "admission": {"auth_gate": gate},
        }
    )
    save_runtime(task, runtime)
    return runtime


def strict_config_preflight(task: TaskContext, worker_home: Path) -> None:
    binary = codex_binary()
    command = [binary, "--strict-config", "app-server", "--print-startup-config"]
    completed = subprocess.run(
        command,
        cwd=task.root,
        env=clean_environment(worker_home),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=20,
        check=False,
    )
    log_path = task.task_dir / "preflight.log"
    log_text = completed.stdout[-65536:] + completed.stderr[-65536:]
    atomic_write_text(log_path, log_text, mode=0o600)
    if completed.returncode != 0:
        raise RoomError(f"Strict config preflight failed with exit {completed.returncode}")


def _unix_socket_path_fits(path: Path) -> bool:
    return len(os.fsencode(str(path))) <= UNIX_SOCKET_PATH_LIMIT


def _select_client_socket(public_socket: Path, actual_socket: Path) -> Path:
    return public_socket if _unix_socket_path_fits(public_socket) else actual_socket


def runtime_socket_path(runtime: dict[str, Any]) -> Path:
    for key in ("socket_client", "socket", "socket_actual", "socket_native"):
        value = runtime.get(key)
        if isinstance(value, str):
            candidate = Path(value)
            if _unix_socket_path_fits(candidate):
                return candidate
    raise RoomError("Checkpoint has no Unix socket path short enough for a client")


def _ensure_private_socket_dir(path: Path, *, preserve_existing_mode: bool = False) -> None:
    existed = path.exists() or path.is_symlink()
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    details = path.lstat()
    if stat.S_ISLNK(details.st_mode) or not stat.S_ISDIR(details.st_mode):
        raise RoomError(f"Socket path component is not a private directory: {path}")
    if details.st_uid != os.geteuid():
        raise RoomError(f"Socket directory is not owned by the current user: {path}")
    if preserve_existing_mode and existed:
        return
    if stat.S_IMODE(details.st_mode) != 0o700:
        path.chmod(0o700)
        details = path.lstat()
    if stat.S_IMODE(details.st_mode) != 0o700 or details.st_uid != os.geteuid():
        raise RoomError(f"Socket directory permissions are not private: {path}")


def _native_codex_socket_dir() -> Path:
    return Path("/private/tmp") / f"codex-daemon-{os.geteuid()}"


def _validate_private_socket_directory(path: Path) -> None:
    try:
        details = path.lstat()
    except OSError as exc:
        raise RoomError(f"Socket directory is missing or inaccessible: {path}") from exc
    if stat.S_ISLNK(details.st_mode) or not stat.S_ISDIR(details.st_mode):
        raise RoomError(f"Socket directory is not a private directory: {path}")
    if details.st_uid != os.geteuid() or stat.S_IMODE(details.st_mode) != 0o700:
        raise RoomError(f"Socket directory is not privately owned: {path}")


def _validate_native_alias_target(path: Path, *, require_socket: bool = True) -> Path:
    raw_target = Path(os.readlink(path))
    native_dir = _native_codex_socket_dir()
    if (
        not raw_target.is_absolute()
        or raw_target.parent != native_dir
        or re.fullmatch(r"[0-9a-f]{64}", raw_target.name) is None
    ):
        raise RoomError(f"App-server symlink points outside the native private socket directory: {path}")
    try:
        _validate_private_socket_directory(native_dir)
    except RoomError:
        if require_socket or native_dir.exists():
            raise
        return raw_target
    try:
        details = raw_target.lstat()
    except FileNotFoundError:
        if require_socket:
            raise RoomError(f"Native app-server endpoint is missing: {raw_target}")
        return raw_target
    if stat.S_ISLNK(details.st_mode):
        raise RoomError(f"Native app-server endpoint must not be another symlink: {raw_target}")
    if require_socket and not stat.S_ISSOCK(details.st_mode):
        raise RoomError(f"Native app-server endpoint is not a Unix socket: {raw_target}")
    if details.st_uid != os.geteuid():
        raise RoomError(f"Native app-server endpoint is not owned by the current user: {raw_target}")
    if require_socket and stat.S_IMODE(details.st_mode) & 0o022:
        raise RoomError(f"Native app-server socket is writable by another user: {raw_target}")
    return raw_target


def _validate_owned_socket(path: Path) -> dict[str, Any]:
    details = path.lstat()
    if details.st_uid != os.geteuid():
        raise RoomError(f"App-server endpoint is not owned by the current user: {path}")
    _validate_private_socket_directory(path.parent)
    if stat.S_ISLNK(details.st_mode):
        native = _validate_native_alias_target(path)
        native_details = native.lstat()
        return {
            "kind": "native-alias",
            "requested": str(path),
            "native": str(native),
            "requested_owner_uid": details.st_uid,
            "native_owner_uid": native_details.st_uid,
            "native_directory_mode": "0700",
            "native_socket_mode": f"{stat.S_IMODE(native_details.st_mode):04o}",
        }
    if not stat.S_ISSOCK(details.st_mode):
        raise RoomError(f"App-server endpoint is not a Unix socket or native alias: {path}")
    if stat.S_IMODE(details.st_mode) != 0o600:
        path.chmod(0o600)
        details = path.lstat()
    if stat.S_IMODE(details.st_mode) != 0o600:
        raise RoomError(f"App-server socket permissions are not private: {path}")
    return {
        "kind": "direct-socket",
        "requested": str(path),
        "native": str(path),
        "requested_owner_uid": details.st_uid,
        "native_owner_uid": details.st_uid,
        "native_directory_mode": "0700",
        "native_socket_mode": "0600",
    }


def _remove_owned_requested_endpoint(path: Path) -> None:
    details = path.lstat()
    if details.st_uid != os.geteuid():
        raise RoomError("Existing app-server endpoint is not owned by the current user")
    _validate_private_socket_directory(path.parent)
    if stat.S_ISLNK(details.st_mode):
        _validate_native_alias_target(path, require_socket=False)
        path.unlink()
        return
    if stat.S_ISSOCK(details.st_mode):
        path.unlink()
        return
    raise RoomError("Unexpected non-socket file occupies the app-server endpoint")


def _terminate_started_server(server: subprocess.Popen[Any]) -> None:
    if server.poll() is None:
        server.terminate()
        try:
            server.wait(timeout=3)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=3)


def _socket_location(task: TaskContext) -> tuple[Path, Path, dict[str, Any]]:
    task_dir = task.task_dir
    digest = hashlib.sha256(str(task_dir).encode("utf-8")).hexdigest()[:16]
    public = task_dir / "app-server.sock"
    room_runtime = task.root / "runtime"
    room_socket_root = room_runtime / "s"
    room_actual_dir = room_socket_root / digest
    room_actual = room_actual_dir / "server.sock"
    short_root = (
        Path("/private/tmp")
        if Path("/private/tmp").is_dir()
        else Path(tempfile.gettempdir())
    )
    short_actual_dir = short_root / f"devroom-{os.getuid()}-{digest}"
    short_actual = short_actual_dir / "server.sock"

    if _unix_socket_path_fits(public) and _unix_socket_path_fits(room_actual):
        transport = "room"
        reason = "both_public_and_actual_paths_fit"
        provenance = str(room_actual)
        _ensure_private_socket_dir(room_runtime, preserve_existing_mode=True)
        _ensure_private_socket_dir(room_socket_root)
        _ensure_private_socket_dir(room_actual_dir)
        actual_dir = room_actual_dir
        actual = room_actual
    else:
        transport = "private-short"
        reason = "public_or_actual_path_too_long"
        provenance = str(short_actual)
        _ensure_private_socket_dir(short_actual_dir)
        actual_dir = short_actual_dir
        actual = short_actual

    if not _unix_socket_path_fits(actual):
        raise RoomError("No Unix socket path short enough for the app-server transport")
    if public.is_symlink():
        public_details = public.lstat()
        if public_details.st_uid != os.geteuid():
            raise RoomError("Task socket symlink is not owned by the current user")
        target = public.resolve(strict=False)
        allowed_old_targets = {
            actual.resolve(strict=False),
            short_actual.resolve(strict=False),
        }
        if target not in allowed_old_targets:
            raise RoomError("Task socket symlink points to an unexpected endpoint")
        if target != actual.resolve(strict=False):
            public.unlink()
            os.symlink(actual, public)
    elif public.exists():
        raise RoomError("Task socket path already exists and is not owned by this checkpoint")
    else:
        os.symlink(actual, public)
    client_socket = _select_client_socket(public, actual)
    return public, actual, {
        "transport": transport,
        "reason": reason,
        "provenance": provenance,
        "directory": str(actual_dir),
        "public": str(public),
        "actual": str(actual),
        "path_limit_bytes": UNIX_SOCKET_PATH_LIMIT,
        "actual_path_bytes": len(os.fsencode(str(actual))),
        "public_path_bytes": len(os.fsencode(str(public))),
        "client_socket": str(client_socket),
        "room_alias": str(public),
        "listener_socket": str(actual),
        "owner_uid": os.geteuid(),
        "directory_mode": "0700",
        "socket_mode": "0600",
    }


def _process_fingerprint(pid: int) -> str:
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
    return completed.stdout.strip() if completed.returncode == 0 else ""


def process_is_owned(pid: Any, fingerprint: Any) -> bool:
    if not isinstance(pid, int) or pid <= 1 or not isinstance(fingerprint, str) or not fingerprint:
        return False
    return fingerprint_matches(fingerprint, _process_fingerprint(pid))


def _wait_for_socket(server: subprocess.Popen[Any], socket_path: Path, timeout: float = 12) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if server.poll() is not None:
            raise RoomError(f"App-server stopped during startup with exit {server.returncode}")
        if socket_path.is_socket():
            return
        time.sleep(0.125)
    raise RoomError("App-server did not create its Unix socket")


def start_server(task: TaskContext, worker_home: Path) -> dict[str, Any]:
    public_socket, actual_socket, socket_transport = _socket_location(task)
    client_socket = _select_client_socket(public_socket, actual_socket)
    if actual_socket.exists() or actual_socket.is_socket() or actual_socket.is_symlink():
        _remove_owned_requested_endpoint(actual_socket)
    log_path = task.task_dir / "server.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    server: subprocess.Popen[Any] | None = None
    try:
        with log_path.open("ab") as log:
            server = subprocess.Popen(
                [
                    codex_binary(),
                    "--strict-config",
                    "app-server",
                    "--listen",
                    f"unix://{actual_socket}",
                ],
                cwd=task.root,
                env=clean_environment(worker_home),
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=log,
                start_new_session=True,
            )
        _wait_for_socket(server, actual_socket)
        endpoint = _validate_owned_socket(actual_socket)
        fingerprint = _process_fingerprint(server.pid)
        if not fingerprint:
            raise RoomError("Could not fingerprint the app-server process")
        transport = dict(socket_transport)
        transport.update(
            {
                "kind": endpoint["kind"],
                "client_socket": str(client_socket),
                "room_alias": str(public_socket),
                "requested_alias": endpoint["requested"],
                "native_socket": endpoint["native"],
                "native_owner_uid": endpoint["native_owner_uid"],
                "native_directory_mode": endpoint["native_directory_mode"],
                "native_socket_mode": endpoint["native_socket_mode"],
            }
        )
        return {
            "pid": server.pid,
            "pid_fingerprint": fingerprint,
            "socket": str(client_socket),
            "socket_client": str(client_socket),
            "socket_public": str(public_socket),
            "socket_actual": str(actual_socket),
            "socket_native": endpoint["native"],
            "socket_transport": transport,
            "server_log": str(log_path),
        }
    except Exception:
        if server is not None:
            _terminate_started_server(server)
        raise


def _unix_connect(socket_path: Path, *, open_timeout: float = 8):
    try:
        from websockets.sync.client import unix_connect
    except ImportError as exc:
        raise RoomError(
            "Unix WebSocket support requires the pinned websockets dependency"
        ) from exc
    return unix_connect(
        str(socket_path),
        uri="ws://localhost",
        open_timeout=open_timeout,
        max_size=16 * 1024 * 1024,
    )


def _preserve_interleaved_message(ws: Any, message: dict[str, Any]) -> None:
    try:
        queued = getattr(ws, "_devroom_deferred_messages", None)
        if not isinstance(queued, list):
            queued = []
            setattr(ws, "_devroom_deferred_messages", queued)
        queued.append(message)
    except (AttributeError, TypeError):
        return


def rpc(
    ws: Any,
    request_id: int,
    method: str,
    params: dict[str, Any],
    timeout: float = 30,
    *,
    on_message: Callable[[dict[str, Any]], None] | None = None,
    deferred: list[dict[str, Any]] | None = None,
    classify_provider_failures: bool = True,
) -> dict[str, Any]:
    ws.send(json.dumps({"id": request_id, "method": method, "params": params}))
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RoomError(f"RPC timed out: {method}")
        message = json.loads(ws.recv(timeout=remaining))
        if "method" in message or message.get("id") != request_id:
            if on_message is not None:
                on_message(message)
            elif deferred is not None:
                deferred.append(message)
            else:
                _preserve_interleaved_message(ws, message)
                if "method" in message and "id" in message:
                    _reply_unsupported_request(ws, message)
            continue
        if "error" in message:
            error = message.get("error") or {}
            failure = RoomError(
                f"RPC failed: {method} ({error.get('code', 'unknown')})"
            )
            kind = error.get("type") or error.get("name") or error.get("kind")
            status = error.get("status") or error.get("http_status")
            try:
                if classify_provider_failures:
                    classification = _load_credential_helper(
                        ROOT
                    ).classify_provider_failure(
                        status,
                        kind,
                    )
                else:
                    raise LookupError("provider failure classifier disabled")
            except Exception:
                classification = {
                    "category": "unknown",
                    "retryable": False,
                    "action": "inspect_safe_provider_error_metadata",
                    "respect_retry_after": False,
                    "backoff": None,
                    "initial_delay_seconds": None,
                    "max_delay_seconds": None,
                    "retry_scope": "none",
                    "rotate_or_switch_credentials": False,
                }
            setattr(
                failure,
                "safe_classification",
                classification,
            )
            setattr(failure, "rpc_method", method)
            raise failure
        result = message.get("result")
        if not isinstance(result, dict):
            raise RoomError(f"RPC returned an invalid result: {method}")
        return result


def initialize(
    ws: Any,
    client_name: str,
    *,
    on_message: Callable[[dict[str, Any]], None] | None = None,
    deferred: list[dict[str, Any]] | None = None,
    timeout: float = 30,
) -> None:
    rpc(
        ws,
        1,
        "initialize",
        {
            "clientInfo": {"name": client_name, "version": "1.0"},
            "capabilities": {"experimentalApi": True},
        },
        timeout=timeout,
        on_message=on_message,
        deferred=deferred,
    )
    ws.send(json.dumps({"method": "initialized"}))


def runtime_roots(task: TaskContext) -> list[str]:
    values = [task.cwd, *task.output_dirs]
    unique: list[str] = []
    for value in values:
        text = str(value)
        if text not in unique:
            unique.append(text)
    return unique


def thread_start(ws: Any, task: TaskContext) -> dict[str, Any]:
    provider = _server_provider(task)
    params: dict[str, Any] = {
        "cwd": str(task.cwd),
        "modelProvider": provider,
        "approvalPolicy": "never",
        "sandbox": "workspace-write",
        "historyMode": "paginated",
        "runtimeWorkspaceRoots": runtime_roots(task),
    }
    if task.model is not None:
        params["model"] = task.model
    response = rpc(
        ws,
        2,
        "thread/start",
        params,
        classify_provider_failures=task.provider != LOGIN_PROVIDER,
    )
    if (
        response.get("modelProvider") != provider
        or (
            task.model is not None
            and response.get("model") != task.model
        )
    ):
        raise RoomError("App-server did not create the requested Worker thread")
    thread = response.get("thread")
    if not isinstance(thread, dict) or not isinstance(thread.get("id"), str):
        raise RoomError("thread/start returned no thread ID")
    return response


def thread_inject_initialization(ws: Any, thread_id: str) -> None:
    rpc(
        ws,
        21,
        "thread/inject_items",
        {
            "threadId": thread_id,
            "items": [
                {
                    "type": "message",
                    "role": "user",
                    "content": [{"type": "input_text", "text": INITIALIZATION_MARKER}],
                }
            ],
        },
    )


def thread_read(
    ws: Any,
    thread_id: str,
    *,
    on_message: Callable[[dict[str, Any]], None] | None = None,
    deferred: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    response = rpc(
        ws,
        3,
        "thread/read",
        {"threadId": thread_id, "includeTurns": True},
        on_message=on_message,
        deferred=deferred,
    )
    thread = response.get("thread")
    if not isinstance(thread, dict) or thread.get("id") != thread_id:
        raise RoomError("thread/read did not return the exact mapped thread")
    return response


def thread_resume(
    ws: Any,
    task: TaskContext,
    thread_id: str,
    *,
    on_message: Callable[[dict[str, Any]], None] | None = None,
    deferred: list[dict[str, Any]] | None = None,
    timeout: float = 30,
    exclude_turns: bool = False,
) -> dict[str, Any]:
    provider = _server_provider(task)
    params: dict[str, Any] = {
        "threadId": thread_id,
        "cwd": str(task.cwd),
        "modelProvider": provider,
        "approvalPolicy": "never",
        "sandbox": "workspace-write",
        "runtimeWorkspaceRoots": runtime_roots(task),
    }
    if task.model is not None:
        params["model"] = task.model
    if exclude_turns:
        params["excludeTurns"] = True
    response = rpc(
        ws,
        4,
        "thread/resume",
        params,
        timeout=timeout,
        on_message=on_message,
        deferred=deferred,
        classify_provider_failures=task.provider != LOGIN_PROVIDER,
    )
    if (
        response.get("modelProvider") != provider
        or (
            task.model is not None
            and response.get("model") != task.model
        )
    ):
        raise RoomError("thread/resume returned the wrong provider or model")
    thread = response.get("thread")
    if not isinstance(thread, dict) or thread.get("id") != thread_id:
        raise RoomError("thread/resume returned the wrong thread")
    return response


def thread_turns_list(
    ws: Any,
    thread_id: str,
    *,
    limit: int = 10,
    items_view: str = "notLoaded",
    sort_direction: str = "desc",
    on_message: Callable[[dict[str, Any]], None] | None = None,
    deferred: list[dict[str, Any]] | None = None,
    timeout: float = 30,
) -> dict[str, Any]:
    if limit < 1:
        raise RoomError("thread/turns/list limit must be positive")
    if items_view not in {"notLoaded", "summary", "full"}:
        raise RoomError("thread/turns/list itemsView is invalid")
    if sort_direction not in {"asc", "desc"}:
        raise RoomError("thread/turns/list sortDirection is invalid")
    response = rpc(
        ws,
        6,
        "thread/turns/list",
        {
            "threadId": thread_id,
            "limit": limit,
            "itemsView": items_view,
            "sortDirection": sort_direction,
        },
        timeout=timeout,
        on_message=on_message,
        deferred=deferred,
    )
    if not isinstance(response.get("data"), list):
        raise RoomError("thread/turns/list returned no turn data")
    return response


def turn_start(
    ws: Any,
    thread_id: str,
    prompt: str,
    *,
    client_user_message_id: str | None = None,
    task: TaskContext | None = None,
) -> dict[str, Any]:
    params: dict[str, Any] = {
        "threadId": thread_id,
        "input": [{"type": "text", "text": prompt}],
    }
    if client_user_message_id is not None:
        params["clientUserMessageId"] = client_user_message_id
    response = rpc(
        ws,
        5,
        "turn/start",
        params,
        classify_provider_failures=(
            task is None or task.provider != LOGIN_PROVIDER
        ),
    )
    turn = response.get("turn")
    if not isinstance(turn, dict) or not isinstance(turn.get("id"), str):
        raise RoomError("turn/start did not acknowledge a turn ID")
    return turn


def find_turn(thread_response: dict[str, Any], turn_id: str) -> dict[str, Any] | None:
    thread = thread_response.get("thread") or {}
    turns = thread.get("turns") or []
    if not isinstance(turns, list):
        return None
    for turn in turns:
        if isinstance(turn, dict) and turn.get("id") == turn_id:
            return turn
    return None


def find_turn_in_list(turns_response: dict[str, Any], turn_id: str) -> dict[str, Any] | None:
    turns = turns_response.get("data") or []
    if not isinstance(turns, list):
        return None
    for turn in turns:
        if isinstance(turn, dict) and turn.get("id") == turn_id:
            return turn
    return None


def tui_launch_command(
    task: TaskContext,
    worker_home: Path,
    socket_path: Path,
    thread_id: str,
    title: str | None = None,
    *,
    codex_path: str | None = None,
    terminal_receipt: Path | None = None,
    transport: str | None = None,
) -> list[str]:
    environment_unsets: list[str] = []
    for name in sorted(SECRET_ENV_NAMES):
        environment_unsets.extend(["-u", name])
    native_command = [
        "/usr/bin/env",
        *environment_unsets,
        f"CODEX_HOME={worker_home}",
        codex_path or codex_binary(),
        "--strict-config",
        "--remote",
        f"unix://{socket_path}",
        "resume",
        thread_id,
    ]
    if title is None:
        return native_command
    try:
        selected = (
            transport
            if transport is not None
            else devroom_tmux.task_transport(task)
        )
        if selected not in devroom_tmux.TRANSPORT_MODES:
            raise devroom_tmux.TmuxError(
                "TMUX_TRANSPORT_SELECTION_INVALID",
                "transport must be 'terminal' or 'tmux'",
            )
        tmux_enabled = selected == "tmux"
    except devroom_tmux.TmuxError as exc:
        raise RoomError(str(exc)) from exc
    if tmux_enabled:
        if terminal_receipt is None:
            raise RoomError("tmux TUI launch requires an outer Terminal receipt")
        try:
            return devroom_tmux.terminal_command(
                task,
                terminal_receipt,
                native_command,
                title,
                transport=selected,
            )
        except devroom_tmux.TmuxError as exc:
            raise RoomError(str(exc)) from exc
    return [
        sys.executable,
        str(Path(__file__).with_name("devroom_tui.py")),
        "devroom-tui-title-restore",
        title,
        str(terminal_receipt) if terminal_receipt else "-",
        *native_command,
    ]


def _tui_command_matches(
    command: str,
    thread_id: str,
    socket_path: Path,
    *,
    expected_binary: str | None = None,
) -> bool:
    if expected_binary is not None and not command.startswith(f"{expected_binary} "):
        return False
    return command.endswith(
        f"--remote unix://{socket_path} resume {thread_id}"
    )


def _tty_process_records(
    tty: str,
    *,
    exclude_pid: int | None = None,
) -> tuple[list[dict[str, Any]], bool]:
    try:
        completed = subprocess.run(
            ["/bin/ps", "-ww", "-t", tty, "-o", "pid=,lstart=,command="],
            env=ps_environment(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return [], False
    if completed.returncode not in {0, 1}:
        return [], False
    records: list[dict[str, Any]] = []
    for line in completed.stdout.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        fields = stripped.split(maxsplit=1)
        if not fields or not fields[0].isdigit():
            return [], False
        pid = int(fields[0])
        fingerprint = fields[1] if len(fields) > 1 else ""
        if not fingerprint or fingerprint.split(maxsplit=5)[-1].startswith("/bin/ps "):
            continue
        if exclude_pid is not None and pid == exclude_pid:
            continue
        records.append({"pid": pid, "fingerprint": fingerprint, "tty": tty})
    return records, True


def _tui_supervisor_receipt(runtime: dict[str, Any]) -> dict[str, Any]:
    path = runtime.get("tui_terminal_receipt")
    if isinstance(path, str):
        try:
            data = read_json(Path(path))
        except RoomError:
            return {}
        if data.get("tty") == runtime.get("tty"):
            return data
    return {}


def _refresh_tui_processes(runtime: dict[str, Any]) -> None:
    """Bind the launcher and child even if the native CLI failed during startup."""
    if isinstance(runtime.get("tmux_transport"), dict):
        devroom_tmux.refresh_runtime(runtime)
        if runtime.get("tui_pid") is not None:
            return
        info = _tui_supervisor_receipt(runtime)
        pid = info.get("pid")
        if runtime.get("tui_supervisor_pid") is None and isinstance(pid, int) and pid > 1:
            current, _ = _observe_process(pid, "startup")
            if current is not None:
                marker = (
                    f"devroom-tui-title-restore {runtime['tui_title']} "
                    f"{runtime['tui_terminal_receipt']} "
                )
                if marker in current["fingerprint"]:
                    runtime["tui_supervisor_pid"] = pid
                    runtime["tui_supervisor_pid_fingerprint"] = current["fingerprint"]
        return
    info = _tui_supervisor_receipt(runtime)
    for prefix, key in (("tui_supervisor_", "pid"), ("tui_", "tui_pid")):
        pid_key, fingerprint_key = prefix + "pid", prefix + "pid_fingerprint"
        if runtime.get(pid_key) is not None:
            continue
        pid = info.get(key)
        if not isinstance(pid, int) or pid <= 1:
            continue
        current, complete = _observe_process(pid, "startup")
        if current is not None:
            fingerprint = current["fingerprint"]
            if prefix == "tui_supervisor_":
                expected = f"devroom-tui-title-restore {runtime['tui_title']} {runtime['tui_terminal_receipt']} "
                if expected not in fingerprint:
                    continue
            else:
                if not _tui_command_matches(
                    fingerprint.split(maxsplit=5)[-1],
                    runtime["thread_id"],
                    runtime_socket_path(runtime),
                    expected_binary=runtime["tui_binary"],
                ):
                    continue
            runtime.update({pid_key: pid, fingerprint_key: fingerprint})
            if runtime.get("tui_launch"):
                runtime["tui_launch"][pid_key] = pid
        elif complete and info.get("state") == "RESTORED":
            # The supervisor reaped the child before writing this receipt.
            runtime.update({pid_key: pid, fingerprint_key: "exited before discovery"})
            if runtime.get("tui_launch"):
                runtime["tui_launch"][pid_key] = pid


def _open_background_terminal(
    script: Path, receipt: Path, launch: str, title: str,
) -> subprocess.CompletedProcess[str]:
    command_file = receipt.with_suffix(".command")
    tty_file = receipt.with_suffix(".tty")
    # Publish the per-launch title before the TTY becomes eligible for lookup.
    # The PTY supervisor also restores the title when Codex exits.
    atomic_write_text(
        command_file,
        "#!/bin/sh\nset -e\n"
        f"printf '\\033]0;%s\\007' {shlex.quote(title)}\n"
        f"/usr/bin/tty > {shlex.quote(str(tty_file))}\n"
        f"exec {launch}\n",
        mode=0o700,
    )
    shared = {
        "stdin": subprocess.DEVNULL, "capture_output": True, "text": True, "check": False,
    }
    opened = subprocess.run(
        ["/usr/bin/open", "-g", "-b", "com.apple.Terminal", str(command_file)],
        timeout=8, **shared,
    )
    if opened.returncode:
        return opened
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if tty_file.is_file():
            tty = tty_file.read_text(encoding="utf-8").strip()
            if re.fullmatch(r"/dev/ttys[0-9]+", tty):
                identified = subprocess.run(
                    ["/usr/bin/osascript", str(script), tty, title], timeout=8, **shared,
                )
                if identified.returncode or identified.stdout.strip() != "PENDING":
                    return identified
        time.sleep(0.1)
    raise RoomError("Background Terminal opened without an exact Worker TTY receipt")


def open_tui(
    task: TaskContext,
    worker_home: Path,
    socket_path: Path,
    thread_id: str,
    runtime: dict[str, Any],
    timeout: float = 15,
    *,
    reason: str = "dispatch",
) -> dict[str, Any]:
    _assert_worker_can_run(task, runtime)
    try:
        selected_transport = devroom_tmux.pin_transport(task, runtime)
    except devroom_tmux.TmuxError as exc:
        raise RoomError(str(exc)) from exc
    tmux_enabled = selected_transport == "tmux"
    tmux_reattach = bool(
        tmux_enabled
        and isinstance(runtime.get("tmux_transport"), dict)
        and verify_tui_exact(runtime)
    )
    if runtime.get("tui_terminal_receipt") and not tmux_reattach:
        _assert_previous_tui_gone(runtime)
    background = task.data.get("cua") is not None or task.data.get("terminal_background", True) is not False
    script_name = "devroom_terminal_background.applescript" if background else "devroom_terminal.applescript"
    script = task.root / "scripts" / script_name
    if not script.is_file():
        raise RoomError(f"Terminal AppleScript is missing: {script}")
    codex_executable = codex_binary()
    fd, path = tempfile.mkstemp(prefix="tui-terminal-", suffix=".json", dir=task.task_dir)
    os.close(fd)
    receipt = Path(path)
    launch_id = receipt.stem.removeprefix("tui-terminal-")
    title = f"PHONG DEV CODEX · {task.task_id} · attempt {task.attempt} · {task.worker_id} · {launch_id}"
    if runtime.get("tui_launch"):
        runtime.setdefault("tui_launch_history", []).append(runtime["tui_launch"])
    runtime["tui_launch"] = {
        "id": launch_id, "task_id": task.task_id, "attempt": task.attempt,
        "thread_id": thread_id, "reason": reason, "at": utc_now(),
        "server_pid": runtime.get("pid"), "state": "REQUESTED",
        "title": title, "receipt": path,
    }
    if tmux_reattach:
        spec_path = runtime["tmux_transport"].get("spec_path")
        if not isinstance(spec_path, str) or not Path(spec_path).is_file():
            raise RoomError("tmux reattach has no exact prepared launch spec")
        runtime["tui_launch"]["transport_reused"] = True
        launch = shlex.join(
            devroom_tmux.terminal_attach_command(
                receipt,
                title,
                Path(spec_path),
            )
        )
        for key in ("tty", "window_id", "terminal_close", "terminal_close_issued",
                    "terminal_close_attempts", "tty_restore",
                    "tui_terminal_binding"):
            runtime.pop(key, None)
        runtime["tmux_transport"]["terminal_receipt"] = path
    else:
        launch = shlex.join(
            tui_launch_command(
                task, worker_home, socket_path, thread_id, title,
                codex_path=codex_executable, terminal_receipt=receipt,
                transport=selected_transport,
            )
        )
    for key in (
        "tty", "window_id", "terminal_close", "terminal_close_issued",
        "terminal_close_attempts", "tty_restore", "tui_terminal_binding",
    ):
        runtime.pop(key, None)
    if not tmux_reattach:
        for key in (
            "tui_pid", "tui_pid_fingerprint", "tui_supervisor_pid",
            "tui_supervisor_pid_fingerprint", "tmux_transport",
            "tmux_stop_history",
        ):
            runtime.pop(key, None)
    if tmux_enabled and not tmux_reattach:
        try:
            runtime["tmux_transport"] = devroom_tmux.runtime_descriptor(task, receipt)
        except devroom_tmux.TmuxError as exc:
            raise RoomError(str(exc)) from exc
    runtime.update({"tui_title": title, "tui_binary": codex_executable, "tui_terminal_receipt": path})
    save_runtime(task, runtime)
    try:
        if background:
            try:
                completed = _open_background_terminal(script, receipt, launch, title)
            finally:
                tty_file = receipt.with_suffix(".tty")
                if tty_file.is_file():
                    tty = tty_file.read_text(encoding="utf-8").strip()
                    if re.fullmatch(r"/dev/ttys[0-9]+", tty):
                        runtime["tty"] = tty
                        save_runtime(task, runtime)
        else:
            completed = subprocess.run(
                ["/usr/bin/osascript", str(script), launch, title],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, timeout=20, check=False,
            )
    except subprocess.TimeoutExpired as exc:
        raise RoomError("Terminal.app launch timed out; verify macOS Automation permission") from exc
    if completed.returncode != 0:
        raise RoomError("Terminal.app launch failed; verify macOS Automation permission")
    fields = completed.stdout.strip().split("|")
    if len(fields) != 2 or not fields[0].isdigit() or not fields[1]:
        raise RoomError("Terminal.app returned an invalid window/TTY receipt")
    runtime.update({"window_id": int(fields[0]), "tty": fields[1]})
    runtime["tui_launch"].update(window_id=int(fields[0]), tty=fields[1], state="WINDOW_OPEN")
    allowed, complete = _tty_process_records(runtime["tty"])
    marker = f"devroom-tui-title-restore {title} {path} "
    runtime["allowed_tty_processes"] = [
        process for process in allowed if marker not in process["fingerprint"]
    ] if complete else []
    save_runtime(task, runtime)
    deadline = time.monotonic() + timeout
    visible_since = None
    while time.monotonic() < deadline:
        _refresh_tui_processes(runtime)
        tmux_client_ready = True
        tmux_clients: list[dict[str, Any]] = []
        if tmux_enabled:
            try:
                tmux_clients = devroom_tmux.connected_clients(runtime)
                tmux_client_ready = bool(tmux_clients)
            except devroom_tmux.TmuxError:
                tmux_client_ready = False
        if verify_tui_exact(runtime) and tmux_client_ready:
            if visible_since is None:
                visible_since = time.monotonic()
            elif time.monotonic() - visible_since >= 0.3:
                allowed, complete = _tty_process_records(
                    runtime["tty"], exclude_pid=runtime.get("tui_supervisor_pid"),
                )
                if complete:
                    runtime["allowed_tty_processes"] = allowed
                    binding = (
                        _capture_tmux_terminal_binding(
                            runtime,
                            clients=tmux_clients,
                        )
                        if tmux_enabled
                        else None
                    )
                    if not tmux_enabled or binding:
                        if binding:
                            runtime["tui_terminal_binding"] = binding
                        runtime["tui_launch"]["state"] = "ATTACHED"
                        save_runtime(task, runtime)
                        return runtime
        else:
            visible_since = None
        if _tui_supervisor_receipt(runtime).get("state") == "RESTORED":
            break
        time.sleep(0.1)
    runtime["tui_launch"]["state"] = "ATTACH_FAILED"
    save_runtime(task, runtime)
    raise RoomError("Native TUI did not remain attached to the exact thread")


def verify_tui_exact(runtime: dict[str, Any]) -> bool:
    if isinstance(runtime.get("tmux_transport"), dict):
        return devroom_tmux.verify_runtime(runtime)
    pid = runtime.get("tui_pid")
    fingerprint = runtime.get("tui_pid_fingerprint")
    if not process_is_owned(pid, fingerprint):
        return False
    try:
        tty = str(runtime["tty"])
        thread_id = str(runtime["thread_id"])
        socket_path = runtime_socket_path(runtime)
    except (KeyError, OSError, RoomError, subprocess.SubprocessError):
        return False
    if not _tui_command_matches(str(fingerprint), thread_id, socket_path):
        return False
    if runtime.get("tui_terminal_receipt"):
        info = _tui_supervisor_receipt(runtime)
        return (
            info.get("state") == "RUNNING"
            and info.get("tui_pid") == pid
            and info.get("pid") == runtime.get("tui_supervisor_pid")
            and process_is_owned(info.get("pid"), runtime.get("tui_supervisor_pid_fingerprint"))
        )
    tty_processes, probe_complete = _tty_process_records(tty)
    return probe_complete and any(
        process.get("pid") == pid and fingerprint_matches(fingerprint, process.get("fingerprint"))
        for process in tty_processes
    )


def _workspace_prompt(task: TaskContext, followup: bool = False, *, selection=None) -> str:
    phase = "updated task packet" if followup else "task packet"
    followup_instruction = ""
    followup_data = task.data.get("followup")
    if followup and isinstance(followup_data, dict):
        instruction_path = followup_data.get("instruction_path")
        if isinstance(instruction_path, str) and instruction_path:
            followup_instruction = (
                f" Đọc follow-up tại {instruction_path} "
                f"(path tương đối với thư mục chứa {task.path.name}); "
                "ưu tiên instruction này hơn objective gốc khi có khác biệt."
            )
        source = followup_data.get("source")
        if isinstance(source, dict) and isinstance(source.get("event_id"), str):
            followup_instruction += (
                f" EVENT_FOLLOWUP_ID={source['event_id']};"
                " chỉ tiếp tục công việc của câu hỏi này."
            )
    base = (
        f"Bạn là Worker {task.role} của PHÒNG DEV CODEX. Đọc {phase}: {task.path}."
        f"{followup_instruction} "
        "Chỉ đọc và sửa đúng phạm vi task, đọc skill đã chọn, thực hiện tiếp công việc "
        "được task yêu cầu và chỉ tạo file probe/lịch sử nếu task packet yêu cầu. "
        "Không chạy STATE hoặc STEP của BOSS, không đọc key/auth, không mở Worker khác. "
        "Ghi result nguyên tử tại result_path. JSON result phải có các key: "
        "schema_version, task_id, attempt, status, summary, changed_files, commit, tests, "
        "tools_used, remaining_issues, next_action. status chỉ dùng READY_FOR_REVIEW, "
        "NEEDS_INPUT, BLOCKED hoặc FAILED; với NEEDS_INPUT phải có question_id, question, "
        "options, recommendation, checkpoint và kết thúc lượt. Không tự đặt ACCEPTED. "
        "Mỗi phần tử tests phải có check_id, "
        "command_argv đúng acceptance, exit_code, status và evidence_path là file evidence "
        "tuyệt đối đã tồn tại trong task output_dirs. Trong changed_files, dùng đường dẫn "
        "tuyệt đối cho evidence/output và đường dẫn tương đối với task cwd cho source. "
        "Không khai báo test PASS nếu chưa chạy."
    )
    if task.data.get("cua") is not None:
        base += (" Dùng skill background-computer-use trong Worker home và MCP cua-driver."
                 " Chỉ đọc ứng dụng LAB được giao. Gửi kết quả và đường dẫn evidence,"
                 " giữ screenshot, cây AX và raw log trong output của task.")
    if selection is None and followup and runtime_path(task).is_file():
        selection = load_runtime(task).get("lab_selection")
    if selection is None:
        selection = _select_lab_for_task(task)
    if selection.get("required"):
        if selection.get("selected") is None:
            return (
                base
                + " LAB_SELECTION=UNAVAILABLE;"
                + f" reason={selection.get('reason')}. Không giả định môi trường."
            )
        if "docker_isolation" in selection["selected"]:
            base += (
                " Docker dùng namespace đã cấp cho tên container, Compose --project-name,"
                " network, volume, database/schema, image/test data và output nằm trong scope."
                " Chỉ dùng tên cố định và host port đã khai báo trong fixed_resources."
                " Dùng port động nếu chưa khai báo. Chỉ dọn tài nguyên do task sở hữu."
                " Chỉ thao tác ảnh hưởng toàn engine nếu mode là exclusive."
            )
        return (
            base
            + " LAB_SELECTION="
            + json.dumps(selection["selected"], sort_keys=True)
            + "; dùng đúng environment/tools/lifecycle đã chọn."
        )
    return base


def _owned_processes(runtime: dict[str, Any]) -> list[int]:
    pids: list[int] = []
    if guest_dispatch.is_guest_runtime(runtime):
        pid = runtime.get("pid")
        if guest_dispatch.process_is_owned(pid, runtime.get("pid_fingerprint")):
            return [pid]
        return []
    for pid_key, fingerprint_key in (
        ("pid", "pid_fingerprint"),
        ("tui_pid", "tui_pid_fingerprint"),
        ("tui_supervisor_pid", "tui_supervisor_pid_fingerprint"),
    ):
        pid = runtime.get(pid_key)
        if process_is_owned(pid, runtime.get(fingerprint_key)):
            pids.append(pid)
    for item in devroom_tmux.owned_processes(runtime):
        if item["pid"] not in pids:
            pids.append(item["pid"])
    return pids


def _signal_owned(pid: Any, fingerprint: Any, sig: signal.Signals) -> bool:
    if not process_is_owned(pid, fingerprint):
        return False
    try:
        os.kill(pid, sig)
    except (ProcessLookupError, PermissionError):
        return False
    return True


def _stop_runtime_processes(runtime: dict[str, Any]) -> list[str]:
    sent = []
    if guest_dispatch.is_guest_runtime(runtime):
        pid = runtime.get("pid")
        fingerprint = runtime.get("pid_fingerprint")
        if guest_dispatch.process_is_owned(pid, fingerprint):
            try:
                os.kill(pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
            else:
                sent.append("guest_supervisor_graceful")
        return sent
    if isinstance(runtime.get("tmux_transport"), dict):
        try:
            transport = devroom_tmux.stop(runtime, reason="worker_stop")
            sent.append("tmux_session_cleanup")
            runtime["tmux_transport_stop"] = transport
        except devroom_tmux.TmuxError as exc:
            sent.append("tmux_cleanup_failed")
            runtime["tmux_transport_stop"] = {
                "state": "FAILED",
                "code": exc.code,
                "message": exc.detail[:500],
            }
    tui_exited = False
    if _signal_owned(
        runtime.get("tui_supervisor_pid"),
        runtime.get("tui_supervisor_pid_fingerprint"),
        signal.SIGUSR1,
    ):
        sent.append("tui_quit")
        # Leave the server connected while the UI requests native shutdown.
        tui_exited = _wait_for_owned_exit(
            runtime, timeout=devroom_tui.QUIT_TIMEOUT + 1, processes={"tui", "tui_supervisor"}
        )["stopped"]
    if _signal_owned(runtime.get("pid"), runtime.get("pid_fingerprint"), signal.SIGTERM):
        sent.append("server_graceful")
    if not tui_exited and process_is_owned(runtime.get("tui_pid"), runtime.get("tui_pid_fingerprint")):
        if "tui_quit" not in sent:
            # Existing workers have no private PTY. Let the server drain first.
            _wait_for_owned_exit(runtime, timeout=2, processes={"tui"})
        if _signal_owned(runtime.get("tui_pid"), runtime.get("tui_pid_fingerprint"), signal.SIGTERM):
            sent.append("tui_sigterm")
    return sent


def _resolve_write_target(task: TaskContext, value: str) -> Path:
    declared = Path(value).expanduser()
    if declared.is_absolute():
        return declared.resolve(strict=False)
    return (task.cwd / declared).resolve(strict=False)


def _write_target_in_scope(task: TaskContext, candidate: Path) -> bool:
    if not _path_within(candidate, task.root):
        return False
    for entry in task.write_paths:
        target = _resolve_write_target(task, entry)
        if entry.endswith("/") or entry.endswith(os.sep):
            if _path_within(candidate, target):
                return True
        elif candidate == target:
            return True
        elif target.is_dir() and _path_within(candidate, target):
            return True
    return False


def _legacy_task_relative_output(task: TaskContext, value: str) -> Path | None:
    declared = Path(value).expanduser()
    if declared.is_absolute() or os.path.normpath(value) != value:
        return None
    if any(part == ".." for part in declared.parts):
        return None

    cwd_candidate = _resolve_write_target(task, value)
    if cwd_candidate.exists():
        return None

    task_candidate = (task.task_dir / declared).resolve(strict=False)
    if task_candidate == task.task_dir or not _path_within(task_candidate, task.task_dir):
        return None
    if not task_candidate.is_file():
        return None
    if not any(_path_within(task_candidate, output) for output in task.output_dirs):
        return None
    if not _write_target_in_scope(task, task_candidate):
        return None
    return task_candidate


def changed_file_in_scope(task: TaskContext, value: str) -> bool:
    candidate = _resolve_write_target(task, value)
    if _write_target_in_scope(task, candidate):
        return True
    return _legacy_task_relative_output(task, value) is not None


def _evidence_in_task(task: TaskContext, value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    path = _absolute(value, task.root)
    return (
        path.is_file()
        and _path_within(path, task.task_dir)
        and any(_path_within(path, output) for output in task.output_dirs)
    )


def validate_result(
    task: TaskContext,
    baseline: dict[str, Any] | None,
) -> dict[str, Any]:
    signature = result_signature(task.result_path)
    if not signature.get("exists"):
        return {"state": "MISSING", "errors": [], "signature": signature}
    if baseline and baseline.get("exists") and baseline.get("sha256") == signature.get("sha256"):
        return {"state": "STALE", "errors": ["result.json is unchanged from the turn baseline"], "signature": signature}
    try:
        result = read_json(task.result_path)
    except RoomError:
        return {"state": "INVALID", "errors": ["result.json is unreadable"], "signature": signature}

    errors: list[str] = []
    if result.get("schema_version") != 1:
        errors.append("schema_version must be 1")
    if result.get("task_id") != task.task_id:
        errors.append("task_id mismatch")
    if result.get("attempt") != task.attempt:
        errors.append("attempt mismatch")
    result_status = result.get("status")
    if result_status not in WORKER_RESULT_STATUSES:
        errors.append("invalid result status")

    summary = result.get("summary")
    if not isinstance(summary, str) or not summary.strip():
        errors.append("summary must be a non-empty string")
    commit = result.get("commit")
    if "commit" in result and commit is not None and (
        not isinstance(commit, str) or not commit.strip()
    ):
        errors.append("commit must be null or a non-empty string")
    next_action = result.get("next_action")
    if "next_action" in result and (
        not isinstance(next_action, str) or not next_action.strip()
    ):
        errors.append("next_action must be a non-empty string when present")
    for field in ("tools_used", "remaining_issues"):
        value = result.get(field)
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            errors.append(f"{field} must be a string list")

    if result_status == "NEEDS_INPUT":
        for field in ("question_id", "question", "recommendation", "checkpoint"):
            value = result.get(field)
            if not isinstance(value, str) or not value.strip():
                errors.append(f"{field} must be a non-empty string for NEEDS_INPUT")
        options = result.get("options", [])
        if not isinstance(options, list) or not all(
            isinstance(item, str) and item.strip() for item in options
        ):
            errors.append("options must be a string list for NEEDS_INPUT")

    changed_files = result.get("changed_files")
    if not isinstance(changed_files, list) or not all(isinstance(item, str) for item in changed_files):
        errors.append("changed_files must be a string list")
    else:
        for changed in changed_files:
            if not changed_file_in_scope(task, changed):
                errors.append(f"changed file is outside task scope: {changed}")

    by_check: dict[str, dict[str, Any]] = {}
    tests = result.get("tests")
    if not isinstance(tests, list):
        errors.append("tests must be a list")
        tests = []
    acceptance_by_id = {str(check["id"]): check for check in task.acceptance}
    for index, test in enumerate(tests):
        if not isinstance(test, dict):
            errors.append(f"tests[{index}] must be an object")
            continue
        check_id = test.get("check_id")
        if not isinstance(check_id, str) or not check_id.strip():
            errors.append(f"tests[{index}].check_id must be a non-empty string")
            continue
        if check_id in by_check:
            errors.append(f"duplicate acceptance evidence: {check_id}")
            continue
        by_check[check_id] = test
        acceptance = acceptance_by_id.get(check_id)
        if acceptance is None:
            errors.append(f"unexpected acceptance evidence: {check_id}")
        elif test.get("command_argv") != acceptance.get("command_argv"):
            errors.append(f"acceptance command mismatch: {check_id}")
        exit_code = test.get("exit_code")
        if not (exit_code is None or (isinstance(exit_code, int) and not isinstance(exit_code, bool))):
            errors.append(f"acceptance exit_code must be an integer or null: {check_id}")
        if not isinstance(test.get("status"), str) or not test["status"].strip():
            errors.append(f"acceptance status must be a non-empty string: {check_id}")
        if not _evidence_in_task(task, test.get("evidence_path")):
            errors.append(f"acceptance evidence path is missing or out of task scope: {check_id}")
    for check in task.acceptance:
        check_id = str(check["id"])
        test = by_check.get(check_id)
        if test is None:
            if result_status == "READY_FOR_REVIEW":
                errors.append(f"missing acceptance evidence: {check_id}")
            continue
        if (
            result_status == "READY_FOR_REVIEW"
            and (not isinstance(test.get("exit_code"), int) or test.get("exit_code") != 0)
        ):
            errors.append(f"acceptance did not pass: {check_id}")
        if (
            result_status == "READY_FOR_REVIEW"
            and str(test.get("status", "")).upper() not in {"PASS", "PASSED"}
        ):
            errors.append(f"acceptance status is not PASS: {check_id}")

    if errors:
        state = "INVALID"
    elif result_status == "READY_FOR_REVIEW":
        state = "VALID"
    else:
        state = str(result_status)
    return {
        "state": state,
        "errors": errors,
        "signature": signature,
        "result_status": result_status,
        "result": result,
    }


def _matching_acceptance_receipt(
    task: TaskContext,
    validation: dict[str, Any],
) -> dict[str, Any] | None:
    if validation.get("state") != "VALID":
        return None
    result = validation.get("result")
    result_sha256 = (validation.get("signature") or {}).get("sha256")
    if not isinstance(result, dict) or not isinstance(result_sha256, str):
        return None
    try:
        receipt = read_json(task.task_dir / "acceptance.json")
    except RoomError:
        return None
    if (
        receipt.get("decision") != "ACCEPTED"
        or receipt.get("task_id") != task.task_id
        or receipt.get("attempt") != task.attempt
        or receipt.get("result_sha256") != result_sha256
    ):
        return None

    receipt_checks = receipt.get("checks")
    if not isinstance(receipt_checks, list):
        return None
    checks_by_id: dict[str, dict[str, Any]] = {}
    for check in receipt_checks:
        if not isinstance(check, dict) or not isinstance(check.get("check_id"), str):
            return None
        if check["check_id"] in checks_by_id:
            return None
        checks_by_id[check["check_id"]] = check
    result_tests = {
        test["check_id"]: test
        for test in result.get("tests", [])
        if isinstance(test, dict) and isinstance(test.get("check_id"), str)
    }
    if len(checks_by_id) != len(task.acceptance):
        return None
    for acceptance in task.acceptance:
        check_id = str(acceptance["id"])
        receipt_check = checks_by_id.get(check_id)
        result_test = result_tests.get(check_id)
        if receipt_check is None or result_test is None:
            return None
        if receipt_check.get("command_argv") != acceptance.get("command_argv"):
            return None
        evidence_value = result_test.get("evidence_path")
        if not isinstance(evidence_value, str):
            return None
        evidence = _absolute(evidence_value, task.root)
        try:
            evidence_sha256 = sha256_file(evidence)
        except OSError:
            return None
        if receipt_check.get("evidence_sha256") != evidence_sha256:
            return None
    return receipt


def _suspend_previous_attempt(
    task: TaskContext,
    instruction_path: Path,
    *,
    source: dict[str, Any] | None = None,
) -> TaskContext:
    old_task = copy.deepcopy(task.data)
    old_attempt = task.attempt
    new_attempt = old_attempt + 1
    attempts_dir = task.task_dir / "attempts"
    attempts_dir.mkdir(parents=True, exist_ok=True)
    archive = attempts_dir / str(old_attempt)

    def archive_matches_base() -> bool:
        archived_task = archive / "task.json"
        if not archive.is_dir() or not archived_task.is_file():
            return False
        if sha256_file(archived_task) != sha256_file(task.path):
            return False
        current_runtime = runtime_path(task)
        archived_runtime = archive / "runtime.json"
        if current_runtime.is_file() != archived_runtime.is_file():
            return False
        if current_runtime.is_file():
            archived_identity = read_json(archived_runtime)
            current_identity = read_json(current_runtime)
            for key in ("task_id", "attempt", "thread_id", "turn_id"):
                if key not in archived_identity or key not in current_identity:
                    return False
                if archived_identity.get(key) != current_identity.get(key):
                    return False
            for key in (
                "worker_id",
                "worker_home",
                "model",
                "model_provider",
                "cwd",
                "reservation_attempt",
                "reservation_binding",
                "login_effective_model",
                "login_effective_provider",
            ):
                archived_value = archived_identity.get(key)
                current_value = current_identity.get(key)
                if (archived_value is not None or current_value is not None) and (
                    archived_value != current_value
                ):
                    return False
        if task.result_path.exists():
            archived_result = archive / "result.json"
            if not archived_result.is_file():
                return False
            if sha256_file(archived_result) != sha256_file(task.result_path):
                return False
        return True

    if archive.exists():
        if not archive_matches_base():
            raise RoomError(
                f"Existing attempt archive does not match the base packet: {archive}"
            )
    else:
        staging = Path(
            tempfile.mkdtemp(
                prefix=f".{old_attempt}.staging-",
                dir=attempts_dir,
            )
        )
        try:
            for entry in task.task_dir.iterdir():
                if entry.name == "attempts" or entry.is_symlink():
                    continue
                destination = staging / entry.name
                if entry.is_dir():
                    shutil.copytree(entry, destination)
                elif entry.is_file():
                    shutil.copy2(entry, destination)
            if not (staging / "task.json").is_file():
                raise RoomError("Staged attempt archive is missing task.json")
            os.replace(staging, archive)
        finally:
            if staging.exists():
                shutil.rmtree(staging)

    if not archive_matches_base():
        raise RoomError(f"Promoted attempt archive failed identity validation: {archive}")

    instruction_bytes = instruction_path.read_bytes()
    instruction_rel = Path("followups") / f"attempt-{new_attempt}.md"
    instruction_target = task.task_dir / instruction_rel
    _atomic_write_bytes(instruction_target, instruction_bytes, mode=0o600)

    updated = copy.deepcopy(old_task)
    updated["attempt"] = new_attempt
    followup_receipt = {
        "base_attempt": old_attempt,
        "attempt": new_attempt,
        "instruction_path": str(instruction_rel),
        "instruction_sha256": hashlib.sha256(instruction_bytes).hexdigest(),
    }
    if source:
        followup_receipt["source"] = copy.deepcopy(source)
    updated["followup"] = followup_receipt
    history = updated.get("followup_history")
    if not isinstance(history, list):
        history = []
    history.append(copy.deepcopy(followup_receipt))
    updated["followup_history"] = history
    read_paths = list(updated.get("read_paths") or [])
    if str(instruction_rel) not in read_paths:
        read_paths.append(str(instruction_rel))
    updated["read_paths"] = read_paths
    atomic_write_json(task.path, updated)
    if task.result_path.exists():
        archived_result = archive / "result.json"
        if (
            not archived_result.is_file()
            or sha256_file(archived_result) != sha256_file(task.result_path)
        ):
            raise RoomError("Cannot remove base result without a matching archive copy")
        task.result_path.unlink()
    return load_task(task.path, root=task.root)


def _preserve_guest_retry_result(task: TaskContext, previous_attempt: int) -> None:
    """Keep an exact prior result before the Guest writer publishes exclusively."""
    source = task.result_path
    if source != task.task_dir / "result.json" or source.is_symlink():
        raise RoomError("Guest retry result has an unsafe path")
    if not source.exists():
        return
    if not source.is_file():
        raise RoomError("Guest retry result is not a regular file")
    payload = source.read_bytes()
    prior = read_json(source)
    if prior.get("task_id") != task.task_id or prior.get("attempt") != previous_attempt:
        raise RoomError("Guest retry result identity differs from the stopped attempt")
    archive = task.task_dir / "attempts" / str(previous_attempt)
    if archive.resolve() != archive or archive.is_symlink():
        raise RoomError("Guest retry archive has an unsafe path")
    archive.mkdir(parents=True, exist_ok=True)
    dest = archive / "result.json"
    if dest.is_symlink() or dest.exists() and not dest.is_file():
        raise RoomError("Guest retry archive result has an unsafe path")
    if not dest.exists():
        _atomic_write_bytes(dest, payload, mode=0o600)
    if dest.read_bytes() != payload:
        raise RoomError("Guest retry archive differs from the prior result")
    source.unlink()


def _append_event(task: TaskContext, message: dict[str, Any]) -> None:
    event = {
        "at": utc_now(),
        "method": message.get("method"),
    }
    params = message.get("params") or {}
    if isinstance(params, dict):
        event["thread_id"] = params.get("threadId")
        turn = params.get("turn")
        if isinstance(turn, dict):
            event["turn_id"] = turn.get("id")
            event["turn_status"] = turn.get("status")
        else:
            event["turn_id"] = params.get("turnId")
    path = task.task_dir / "events.jsonl"
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(event, sort_keys=True) + "\n")


@contextlib.contextmanager
def _connect_session(
    task: TaskContext,
    runtime: dict[str, Any],
    *,
    timeout: float = 30,
    open_timeout: float = 8,
):
    socket_path = runtime_socket_path(runtime)
    connector = _unix_connect(socket_path, open_timeout=open_timeout)
    with connector as ws:
        initialize(ws, f"devroom_{task.worker_id}", timeout=timeout)
        yield ws


def _thread_status(task: TaskContext, runtime: dict[str, Any]) -> dict[str, Any]:
    thread_id = runtime.get("thread_id")
    if not isinstance(thread_id, str) or not thread_id:
        return {"state": "NO_THREAD"}
    try:
        with _connect_session(task, runtime) as ws:
            response = thread_read(ws, thread_id)
    except (OSError, RoomError) as exc:
        return {"state": "UNREACHABLE", "error": type(exc).__name__}
    turn_id = runtime.get("turn_id")
    turn = find_turn(response, turn_id) if isinstance(turn_id, str) else None
    status = turn.get("status") if isinstance(turn, dict) else None
    thread = response.get("thread") or {}
    return {
        "state": status or (thread.get("status") or {}).get("type", "UNKNOWN"),
        "thread_status": thread.get("status"),
        "turn": turn,
    }


def _session_is_live(runtime: dict[str, Any]) -> bool:
    return process_is_owned(runtime.get("pid"), runtime.get("pid_fingerprint")) and verify_tui_exact(runtime)


def _assert_worker_can_run(task: TaskContext, runtime: dict[str, Any]) -> None:
    status = runtime.get("status")
    acceptance_path = task.task_dir / "acceptance.json"
    current_acceptance = acceptance_path.is_file() and read_json(acceptance_path).get("attempt") == task.attempt
    if (
        runtime.get("completion_status")
        or runtime.get("cancelled_event_id")
        or status in LIFECYCLE_PENDING_STATUSES | {"STOPPING", "ACCEPTED_CHECKPOINTED"}
        or (current_acceptance and status != CONTINUATION_ACTIVE_STATUS)
    ):
        raise RoomError("Worker is finalized or finalizing; use stop or close for lifecycle work")


def _assert_previous_tui_gone(runtime: dict[str, Any]) -> None:
    _refresh_tui_processes(runtime)
    if not _wait_for_owned_exit(runtime, timeout=2, processes={"tui", "tui_supervisor"})["stopped"]:
        raise RoomError("Previous TUI or its terminal restore process is still active")
    if _terminal_observation(runtime).get("state") != "ABSENT" or not _tty_has_departed(runtime):
        raise RoomError("Previous Terminal window is unresolved; stop the attempt before opening another TUI")


def _ensure_session(
    task: TaskContext,
    worker_home: Path,
    runtime: dict[str, Any],
) -> dict[str, Any]:
    runtime = dict(runtime)
    thread_id = runtime.get("thread_id")
    if not isinstance(thread_id, str) or not thread_id:
        raise RoomError("Checkpoint has no thread ID")
    socket_path = runtime_socket_path(runtime)

    _assert_worker_can_run(task, runtime)
    if runtime.get("tui_terminal_receipt") and not verify_tui_exact(runtime):
        _assert_previous_tui_gone(runtime)

    if not process_is_owned(runtime.get("pid"), runtime.get("pid_fingerprint")):
        server = start_server(task, worker_home)
        runtime.update(server)
        if runtime.get("status") != CONTINUATION_ACTIVE_STATUS:
            runtime["status"] = "SERVER_RESTARTED"
        save_runtime(task, runtime)
    else:
        socket_path = runtime_socket_path(runtime)

    with _connect_session(task, runtime) as ws:
        deferred: list[dict[str, Any]] = []

        def on_message(message: dict[str, Any]) -> None:
            if "method" in message and "id" in message:
                _reply_unsupported_request(ws, message)
            deferred.append(message)

        resume_response = thread_resume(
            ws,
            task,
            thread_id,
            on_message=on_message,
            deferred=deferred,
        )
        _record_thread_identity(runtime, task, resume_response)
        save_runtime(task, runtime)
        thread_read(
            ws,
            thread_id,
            on_message=on_message,
            deferred=deferred,
        )
        inbox = _event_inbox(task.root)
        for message in deferred:
            if "method" in message and "id" in message:
                _unsupported_request_event(inbox, task, runtime, message)

    tui_exact = verify_tui_exact(runtime)
    tmux_reattach = False
    if tui_exact and isinstance(runtime.get("tmux_transport"), dict):
        try:
            tmux_reattach = not devroom_tmux.connected_clients(runtime)
        except devroom_tmux.TmuxError as exc:
            runtime["tmux_client_probe"] = {
                "state": "UNKNOWN",
                "code": exc.code,
                "message": exc.detail[:500],
            }
            raise RoomError(str(exc)) from exc
    if not tui_exact or tmux_reattach:
        previous_launch = runtime.get("tui_launch")
        try:
            runtime.update(open_tui(
                task,
                worker_home,
                runtime_socket_path(runtime),
                thread_id,
                runtime,
                reason="tmux_reattach" if tmux_reattach else "session_recovery",
            ))
        except RoomError as exc:
            if runtime.get("tui_launch") is not previous_launch:
                _record_dispatch_failure(task, runtime, False, exc)
            raise
    if runtime.get("status") != CONTINUATION_ACTIVE_STATUS:
        runtime["status"] = "TUI_PRESENT"
    save_runtime(task, runtime)
    inbox = _event_inbox(task.root)
    inbox.resolve_incidents(f"server:{task.task_id}:")
    inbox.resolve_incidents(f"tui:{task.task_id}:")
    inbox.resolve_incidents(f"connection:{task.task_id}:")
    return runtime


def _resume_server_and_thread(
    task: TaskContext,
    worker_home: Path,
    runtime: dict[str, Any],
) -> dict[str, Any]:
    return _ensure_session(task, worker_home, runtime)


def _record_dispatch_failure(
    task: TaskContext,
    runtime: dict[str, Any],
    tui_opened: bool,
    exc: Exception,
) -> None:
    prior_status = runtime.get("status")
    unresolved_send = prior_status in {"TURN_SEND_PENDING", "TURN_SEND_UNKNOWN"}
    stage = {
        "RESERVED": "LAUNCHER_STARTUP",
        "PREFLIGHT": "LAUNCHER_STARTUP",
        "STARTING_SERVER": "APP_SERVER_STARTUP",
        "SERVER_STARTED": "SOCKET_CONNECTION",
        "THREAD_CREATED": "THREAD_INITIALIZATION",
        "INITIALIZATION_INJECTED": "TERMINAL_ATTACH",
        "TUI_PRESENT": "TURN_DISPATCH",
        "TURN_SEND_PENDING": "TURN_DISPATCH",
        "TURN_SEND_UNKNOWN": "TURN_DISPATCH",
    }.get(prior_status, "LAUNCHER_STARTUP")
    runtime["status"] = "FAILED"
    classification = getattr(exc, "safe_classification", None)
    if isinstance(classification, dict):
        category = classification.get("category")
        if category in {"authentication", "permission", "balance"}:
            stage = "MODEL_AUTHENTICATION"
        elif category in {"rate_limit", "overload", "provider_server_error"}:
            stage = "PROVIDER_FAILURE"
    runtime["error"] = {
        "type": type(exc).__name__, "message": str(exc)[:500], "stage": stage,
    }
    if task.provider != LOGIN_PROVIDER and isinstance(classification, dict):
        runtime["failure_classification"] = classification
        if classification.get("retryable") is True:
            delay = classification.get("initial_delay_seconds")
            if isinstance(delay, int) and delay >= 0:
                runtime["retry_not_before_epoch"] = time.time() + delay
        category = classification.get("category")
        key_id = (runtime.get("credential_binding") or {}).get("key_id")
        if category in {"authentication", "permission", "balance"}:
            runtime["credential_block"] = {
                "key_id": key_id,
                "category": category,
                "action": classification.get("action"),
                "blocked_at": utc_now(),
            }
        elif category in {"rate_limit", "overload"} and isinstance(key_id, str):
            delay = classification.get("initial_delay_seconds")
            if isinstance(delay, int) and delay >= 0:
                cooldown_until = time.time() + delay
                runtime["provider_cooldown_until"] = cooldown_until
                with contextlib.suppress(AdmissionError):
                    AdmissionStore(task.root).set_key_cooldown(
                        key_id,
                        cooldown_until=cooldown_until,
                        reason=str(category),
                    )
    if getattr(exc, "rpc_method", None):
        runtime["failed_rpc_method"] = str(getattr(exc, "rpc_method"))[:100]
    managed_tui = bool(runtime.get("tui_terminal_receipt"))
    preserve_tui = tui_opened and (
        not managed_tui or unresolved_send or runtime.get("failed_rpc_method") == "turn/start"
    )
    runtime["preserve_visible_tui"] = preserve_tui
    save_runtime(task, runtime)
    if managed_tui and not preserve_tui:
        _stop_task_locked(task, runtime, outcome="FAILED")
    elif not tui_opened:
        _stop_runtime_processes(runtime)


def _queue_runtime(
    task: TaskContext,
    *,
    reason: str,
    admission: dict[str, Any] | None = None,
    state: str = "WAITING_RESOURCE",
) -> dict[str, Any]:
    previous_runtime: dict[str, Any] | None = None
    if runtime_path(task).is_file():
        existing = load_runtime(task)
        if existing.get("attempt") == task.attempt:
            previous_runtime = existing
        if (existing.get("attempt") == task.attempt and existing.get("status") == "QUEUED"
                and existing.get("scheduler_state") == state and existing.get("queue_reason") == reason[:1000]):
            already_pinned = existing.get("tui_transport") is not None
            try:
                devroom_tmux.pin_transport(task, existing)
            except devroom_tmux.TmuxError as exc:
                raise RoomError(str(exc)) from exc
            if not already_pinned:
                save_runtime(task, existing)
            return existing
    runtime = {
        "schema_version": 1,
        "task_id": task.task_id,
        "attempt": task.attempt,
        "worker_id": task.worker_id,
        "model": task.model,
        "model_provider": task.provider,
        "cwd": str(task.cwd),
        "output_dirs": [str(path) for path in task.output_dirs],
        "status": "QUEUED",
        "scheduler_state": state,
        "queue_reason": reason[:1000],
        "result_baseline": result_signature(task.result_path),
        "attempt_history": [],
        "admission": admission or {},
    }
    if (
        isinstance(previous_runtime, dict)
        and isinstance(previous_runtime.get("wait_owner_continuation"), dict)
    ):
        runtime["wait_owner_continuation"] = copy.deepcopy(
            previous_runtime["wait_owner_continuation"]
        )
    try:
        devroom_tmux.pin_transport(
            task,
            runtime,
            previous_runtime=previous_runtime,
        )
    except devroom_tmux.TmuxError as exc:
        raise RoomError(str(exc)) from exc
    save_runtime(task, runtime)
    return runtime


def _register_admission_tasks(tasks: list[TaskContext]) -> None:
    if not tasks:
        return
    root = tasks[0].root
    if any(task.root != root for task in tasks):
        raise RoomError("A dispatch batch must use one room root")
    store = AdmissionStore(root)
    current = {item["task_id"]: item for item in store.read_queue()["tasks"]}
    pending = []
    accepted = []
    for task in tasks:
        existing = current.get(task.task_id)
        if (task.task_dir / "acceptance.json").is_file() or (
            isinstance(existing, dict) and existing.get("accepted")
        ):
            accepted.append(task.task_id)
            continue
        if runtime_path(task).is_file():
            runtime = load_runtime(task)
            if runtime.get("status") in LIFECYCLE_PENDING_STATUSES | {"STOPPING", "ACCEPTED_CHECKPOINTED"}:
                raise RoomError(f"Task {task.task_id} still has lifecycle work")
            if runtime.get("attempt") == task.attempt and runtime.get("completion_status"):
                raise RoomError(f"Task {task.task_id} attempt {task.attempt} is already finalized")
        record = _admission_task_record(task)
        if runtime_path(task).is_file():
            if runtime.get("attempt", 0) < task.attempt or (
                runtime.get("status") == "FAILED"
                and runtime.get("admission_release_conclusive") == "preflight_failed"
            ):
                record["retry_runtime_sha256"] = sha256_file(runtime_path(task))
        pending.append(record)
    try:
        if accepted:
            raise AdmissionError(
                "Accepted task(s) cannot be dispatched: " + ", ".join(accepted)
            )
        if pending:
            store.register_tasks(pending)
    except AdmissionError as exc:
        raise RoomError(str(exc)) from exc


def _registered_packet_mismatch(
    task: TaskContext,
    registered: dict[str, Any],
) -> str | None:
    expected = admission.normalize_task(_admission_task_record(task))
    compare_fields = (
        "task_id",
        "project_id",
        "attempt",
        "cwd",
        "worktree",
        "dependencies",
        "write_scopes",
        "output_scopes",
        "provider",
        "requirements",
    )
    if registered.get("resource_claims", {}) != expected["resource_claims"]:
        return "registered resource_claims do not match the current task packet"
    if "lab_request" in registered and registered["lab_request"] != expected["lab_request"]:
        return "registered lab request does not match the current task packet"
    for field in compare_fields:
        if registered.get(field) != expected.get(field):
            return f"registered {field} does not match the current task packet"
    if registered.get("packet_sha256") not in (None, _packet_digest(task)):
        return "registered packet changed after dispatch"
    expected_shared = {
        value
        for value in expected.get("shared_resources", [])
        if not value.startswith("lab:")
    }
    registered_shared = set(registered.get("shared_resources", []))
    unexpected = {
        value
        for value in registered_shared - expected_shared
        if not value.startswith("lab:")
    }
    if expected_shared - registered_shared:
        return "current task shared_resources were not explicitly registered"
    if unexpected:
        return "registered task has unapproved shared resources"
    return None


def _legacy_dispatch(task_path: str | Path) -> dict[str, Any]:
    task = load_task(task_path)
    if task.provider == LOGIN_PROVIDER:
        raise RoomError("openai-login requires admission scheduling, not EVENT_WAIT")
    with attempt_lock(task.task_dir):
        task = load_task(task.path, root=task.root)
        if (task.task_dir / "acceptance.json").is_file():
            raise RoomError("Accepted task cannot be dispatched")
        existing: dict[str, Any] | None = None
        if runtime_path(task).exists():
            existing = load_runtime(task)
            if existing.get("attempt", 0) >= task.attempt:
                raise RoomError(
                    "Task/attempt was already dispatched; use resume or followup"
                )
            if (
                existing.get("status") in LIFECYCLE_PENDING_STATUSES | {"STOPPING", "ACCEPTED_CHECKPOINTED"}
                or not _process_exit_receipt(existing)["stopped"]
            ):
                raise RoomError("Previous attempt is unresolved; refusing another dispatch")
            shutil.copy2(
                runtime_path(task),
                task.task_dir / f"runtime.attempt-{existing['attempt']}.json",
            )

        verify_output_dirs(task)
        worker_home = materialize_worker_home(task)
        strict_config_preflight(task, worker_home)
        baseline = result_signature(task.result_path)
        runtime: dict[str, Any] = {
            "schema_version": 1,
            "task_id": task.task_id,
            "attempt": task.attempt,
            "worker_id": task.worker_id,
            "worker_home": str(worker_home),
            "model": task.model,
            "model_provider": "deepseek",
            "cwd": str(task.cwd),
            "output_dirs": [str(path) for path in task.output_dirs],
            "status": "STARTING_SERVER",
            "controller_mode": "legacy_event_wait",
            "result_baseline": baseline,
            "attempt_history": [],
        }
        try:
            devroom_tmux.pin_transport(
                task,
                runtime,
                previous_runtime=(
                    existing
                    if existing is not None
                    and existing.get("attempt") == task.attempt
                    else None
                ),
            )
        except devroom_tmux.TmuxError as exc:
            raise RoomError(str(exc)) from exc
        save_runtime(task, runtime)
        tui_opened = False
        try:
            runtime.update(start_server(task, worker_home))
            runtime["status"] = "SERVER_STARTED"
            save_runtime(task, runtime)
            with _connect_session(
                task,
                runtime,
                timeout=5,
                open_timeout=3,
            ) as ws:
                response = thread_start(ws, task)
                thread_id = response["thread"]["id"]
                _record_thread_identity(runtime, task, response)
                runtime.update(
                    {
                        "thread_id": thread_id,
                        "runtime_workspace_roots": response.get(
                            "runtimeWorkspaceRoots", []
                        ),
                        "status": "THREAD_CREATED",
                    }
                )
                save_runtime(task, runtime)
                thread_inject_initialization(ws, thread_id)
                runtime["status"] = "INITIALIZATION_INJECTED"
                save_runtime(task, runtime)
                runtime.update(
                    open_tui(
                        task,
                        worker_home,
                        runtime_socket_path(runtime),
                        thread_id,
                        runtime,
                    )
                )
                tui_opened = True
                runtime["status"] = "TUI_PRESENT"
                save_runtime(task, runtime)
                thread_read(ws, thread_id)
                turn = turn_start(
                    ws,
                    thread_id,
                    _workspace_prompt(task),
                    task=task,
                )
            runtime["turn_id"] = turn["id"]
            runtime["status"] = "ACK"
            save_runtime(task, runtime)
            return runtime
        except Exception as exc:
            _record_dispatch_failure(task, runtime, tui_opened, exc)
            raise


def _acquire_task(task, store, keys, scheduled, registered):
    registered = registered or next(
        row for row in store.read_queue()["tasks"] if row["task_id"] == task.task_id
    )
    legacy = "lab_request" not in registered
    environment_id = registered.get("lab_environment")
    if legacy:
        environment_id = next(
            (name.removeprefix("lab:environment:") for name in registered["shared_resources"]
             if name.startswith("lab:environment:")), None
        )
    inventory_path = task.root / "lab-inventory.json"
    inventory_lock = (lab.inventory_lock(inventory_path) if task.lab_requirement
                      and inventory_path.is_file() else contextlib.nullcontext())
    with inventory_lock:
        selection = _select_lab_for_task(task, environment_id=environment_id, legacy=legacy)
        selected = selection.get("selected")
        handoff = None
        active_handoffs = (
            store.read_lab_handoffs(environment_id=environment_id)
            if environment_id
            else []
        )
        if active_handoffs:
            from devroom_lab_handoff import (
                LabHandoffError,
                authorize_borrower_acquisition,
            )

            ledger = active_handoffs[0]
            reason = (
                f"lab environment {environment_id} has active handoff "
                f"state={ledger.get('state')} "
                f"borrower={ledger.get('borrower_task', 'unknown')}; "
                f"legacy holder={ledger.get('lender_task', 'unknown')}"
            )
            try:
                handoff = authorize_borrower_acquisition(
                    task.root,
                    registered,
                    environment_id=environment_id,
                    selected=selected,
                    inventory_locked=True,
                )
            except LabHandoffError as exc:
                return dict(selection, busy=True, reason=f"{reason}; blocker={exc}"), None
        if selection["required"] and not selected:
            return selection, None
        if selected and selected["status"] == "BUSY" and handoff is None:
            holder = selected.get("reservation") or {}
            holder_id = holder.get("reservation_id", "unknown-reservation")
            holder_owner = holder.get("owner", "unknown-owner")
            reason = (
                f"lab resource {selected['id']} is BUSY; "
                f"holder={holder_owner}; scope=lab:environment:{selected['id']}; "
                f"condition=active whole-environment reservation {holder_id}"
            )
            return dict(selection, busy=True, reason=reason), None
        from devroom_resources import EXCLUSIVE

        derived = selection.get("resource_claims", {}) | dict.fromkeys(
            selection.get("shared_resources", []), EXCLUSIVE
        )
        if handoff is not None:
            derived[f"lab:environment:{environment_id}"] = EXCLUSIVE
        return selection, (store.try_acquire(
            task.task_id, keys=keys, owner=_admission_owner(), scheduled=scheduled,
            lab_claims=derived,
            lab_handoff_id=handoff.get("handoff_id") if handoff else None,
        ) if keys else None)


def _complete_wait_owner_continuation(
    task: TaskContext,
    runtime: dict[str, Any],
) -> None:
    continuation = runtime.get("wait_owner_continuation")
    if not (
        isinstance(continuation, dict)
        and continuation.get("state") == "DISPATCH_REQUIRED"
    ):
        return
    inbox = _event_inbox(task.root)
    event_id = str(continuation.get("event_id") or "")
    event = inbox.get(event_id)
    if (
        event.get("type") != "NEEDS_INPUT"
        or event.get("task_id") != task.task_id
        or event.get("attempt") != continuation.get("base_attempt")
        or (event.get("question") or {}).get("question_id")
        != continuation.get("question_id")
        or not inbox.answer_path(event_id).is_file()
        or inbox.decision(event_id).get("decision") != "ANSWERED"
    ):
        raise RoomError(
            "Released Owner continuation lacks its exact durable answer"
        )
    inbox.acknowledge(
        event_id,
        "ANSWERED_AND_FOLLOWED_UP",
        details={
            "base_attempt": continuation.get("base_attempt"),
            "attempt": task.attempt,
            "thread_id": runtime.get("thread_id"),
            "turn_id": runtime.get("turn_id"),
            "continuation_reservation_id": runtime.get("reservation_id"),
        },
    )
    continuation.update(
        {
            "state": "DISPATCHED",
            "attempt": task.attempt,
            "thread_id": runtime.get("thread_id"),
            "turn_id": runtime.get("turn_id"),
            "dispatch_reservation_id": runtime.get("reservation_id"),
        }
    )


def _dispatch_claimed_task(task_path: str | Path, *, root=None, scheduled=False,
                           registered=None, keys=None) -> dict[str, Any]:
    initial = load_task(task_path, root=root, registered=registered is not None)
    _assert_login_dispatch_allowed(initial)
    with attempt_lock(initial.task_dir):
        task = load_task(initial.path, root=initial.root, registered=registered is not None)
        _assert_login_dispatch_allowed(task)
        try:
            guest_route = guest_dispatch.route_for_task(task)
        except guest_dispatch.GuestDispatchError as exc:
            raise RoomError(str(exc)) from exc
        if (task.task_dir / "acceptance.json").is_file():
            raise RoomError("Accepted task cannot be dispatched")
        if registered:
            mismatch = _registered_packet_mismatch(task, registered)
            if mismatch:
                raise RoomError(mismatch)
        existing = load_runtime(task) if runtime_path(task).exists() else None
        wait_owner_continuation = None
        if existing is not None:
            pending_continuation = existing.get("wait_owner_continuation")
            if (
                isinstance(pending_continuation, dict)
                and pending_continuation.get("state") == "DISPATCH_REQUIRED"
            ):
                wait_owner_continuation = copy.deepcopy(pending_continuation)
            if existing.get("attempt", 0) > task.attempt:
                raise RoomError("Runtime attempt is newer than the task packet")
            if existing.get("attempt") == task.attempt:
                status = existing.get("status")
                if _owned_processes(existing):
                    raise RoomError(
                        "Existing task processes are still active; use resume or followup"
                    )
                reservation = _active_reservation_for_task(
                    task, existing.get("reservation_id")
                )
                if reservation is not None:
                    raise RoomError(
                        "Existing V3 reservation is unresolved; reconcile it before redispatch"
                    )
                conclusive_retry = (
                    status == "FAILED"
                    and existing.get("admission_release_conclusive")
                    == "preflight_failed"
                )
                continuation = existing.get("wait_owner_continuation")
                continuation_release = (
                    _reservation_record(
                        task,
                        str((continuation or {}).get("released_reservation_id") or ""),
                    )
                    if isinstance(continuation, dict)
                    else None
                )
                wait_owner_redispatch = bool(
                    status == ADMISSION_REQUIRED_STATUS
                    and isinstance(continuation, dict)
                    and continuation.get("state") == "DISPATCH_REQUIRED"
                    and continuation.get("attempt") == task.attempt
                    and isinstance(continuation_release, dict)
                    and continuation_release.get("state") == "released"
                )
                if (
                    status not in QUEUED_RUNTIME_STATUSES
                    and not conclusive_retry
                    and not wait_owner_redispatch
                ):
                    raise RoomError(
                        "Task/attempt was already dispatched; use resume or followup"
                    )
                if wait_owner_redispatch:
                    wait_owner_continuation = copy.deepcopy(continuation)
            elif existing.get("attempt", 0) < task.attempt:
                if (
                    existing.get("status") in LIFECYCLE_PENDING_STATUSES | {"STOPPING", "ACCEPTED_CHECKPOINTED"}
                    or not _process_exit_receipt(existing)["stopped"]
                    or _active_reservation_for_task(task) is not None
                ):
                    raise RoomError("Previous attempt is unresolved; refusing another dispatch")
                if guest_route is not None:
                    _preserve_guest_retry_result(task, existing["attempt"])
                shutil.copy2(
                    runtime_path(task),
                    task.task_dir / f"runtime.attempt-{existing['attempt']}.json",
                )

        if task.provider == LOGIN_PROVIDER:
            _, auth_gate = _login_auth_gate(task, existing)
            if auth_gate.get("state") != "READY":
                return _queue_login_auth_required(task, auth_gate)

        store = AdmissionStore(task.root)
        if keys is None:
            keys = _admission_keys(task.root)
        public = next(
            (row for row in store.read_queue()["tasks"] if row["task_id"] == task.task_id),
            None,
        )
        if public and public["scheduler_state"] == "WAITING_POLICY":
            return _queue_runtime(
                task, reason=public["block_reasons"][0], admission=public,
                state="WAITING_POLICY",
            )
        task_keys = _keys_for_task_provider(keys, task.provider)
        selection, reservation = _acquire_task(
            task, store, task_keys, scheduled, registered
        )
        if selection.get("required") and (
            selection.get("selected") is None or selection.get("busy")
        ):
            return _queue_runtime(
                task,
                reason=selection.get("reason") or "required lab environment is unavailable",
                admission={"lab": selection},
                state=("WAITING_RESOURCE" if selection.get("busy") else "BLOCKED"),
            )
        if reservation is None:
            queue = store.read_queue(
                keys=task_keys,
                resources=store._resource_snapshot(),
            )
            public = next(
                item for item in queue["tasks"] if item["task_id"] == task.task_id
            )
            reason = "; ".join(public.get("block_reasons") or []) or (
                "no admission slot is currently available"
            )
            return _queue_runtime(
                task, reason=reason, admission=public,
                state=(public["scheduler_state"] if public["scheduler_state"] in {
                    "WAITING_POLICY", "WAITING_DEPENDENCY",
                } else "BLOCKED" if not task_keys else "WAITING_RESOURCE"),
            )

        key_id = str(reservation["key_id"])
        baseline = result_signature(task.result_path)
        runtime: dict[str, Any] = {
            "schema_version": 1,
            "task_id": task.task_id,
            "attempt": task.attempt,
            "worker_id": task.worker_id,
            "model": task.model,
            "model_provider": task.provider,
            "cwd": str(task.cwd),
            "output_dirs": [str(path) for path in task.output_dirs],
            "status": "RESERVED",
            "controller_mode": (
                guest_dispatch.CONTROLLER_MODE
                if guest_route is not None
                else "admission"
            ),
            **({"scheduler_launch": True} if scheduled else {}),
            "result_baseline": baseline,
            "attempt_history": [],
            "reservation_id": reservation["reservation_id"],
            "reservation_owner": reservation["owner"],
            **(
                {
                    "reservation_attempt": reservation.get("attempt"),
                    "reservation_binding": _reservation_identity_binding(
                        task, reservation
                    ),
                }
                if task.provider == LOGIN_PROVIDER
                else {}
            ),
            "credential_binding": _runtime_credential_binding(
                task, key_id
            ),
            "lab_selection": selection,
            "admission": {
                "reservation": reservation,
                "queue_cursor": store.read_queue()["queue_cursor"],
            },
            **(
                {"wait_owner_continuation": wait_owner_continuation}
                if wait_owner_continuation is not None
                else {}
            ),
            **({"guest_worker": guest_route} if guest_route is not None else {}),
        }
        if guest_route is None:
            try:
                devroom_tmux.pin_transport(
                    task,
                    runtime,
                    previous_runtime=(
                        existing
                        if existing is not None
                        and existing.get("attempt") == task.attempt
                        else None
                    ),
                )
            except devroom_tmux.TmuxError as exc:
                runtime["status"] = "FAILED"
                runtime["error"] = {"type": "RoomError", "message": str(exc)[:500]}
                save_runtime(task, runtime)
                try:
                    store.release(
                        reservation["reservation_id"],
                        owner=reservation["owner"],
                        owned_processes_stopped=True,
                    )
                    runtime["admission_release_conclusive"] = "preflight_failed"
                    save_runtime(task, runtime)
                except AdmissionError:
                    pass
                raise RoomError(str(exc)) from exc
        save_runtime(task, runtime)
        if guest_route is not None:
            try:
                runtime["status"] = "STARTING_GUEST"
                save_runtime(task, runtime)
                launched = guest_dispatch.spawn_supervisor(
                    task,
                    task.path,
                    reservation["reservation_id"],
                )
                runtime.update(
                    {
                        "pid": launched["pid"],
                        "pid_fingerprint": launched["pid_fingerprint"],
                        "guest_supervisor": launched,
                        "guest_receipt_path": str(
                            task.task_dir / guest_dispatch.SUPERVISOR_RECEIPT
                        ),
                        "status": "GUEST_RUNNING",
                    }
                )
                save_runtime(task, runtime)
                store.mark_launched(
                    reservation["reservation_id"],
                    owner=reservation["owner"],
                    owned_processes=_runtime_process_records(runtime),
                )
                return runtime
            except Exception as exc:
                runtime["error"] = {
                    "type": type(exc).__name__,
                    "message": str(exc)[:500],
                }
                process = _process_exit_receipt(runtime)
                if not process["stopped"]:
                    _stop_runtime_processes(runtime)
                    process = _wait_for_owned_exit(runtime, timeout=8)
                runtime["process_exit_receipt"] = process
                if process["stopped"]:
                    runtime["status"] = "FAILED"
                    try:
                        store.release(
                            reservation["reservation_id"],
                            owner=reservation["owner"],
                            owned_processes_stopped=True,
                        )
                        runtime["admission_release_conclusive"] = "preflight_failed"
                    except AdmissionError:
                        runtime["release_blocked"] = "reservation_release_not_proven"
                else:
                    runtime["status"] = "STOP_PENDING"
                    runtime["release_blocked"] = "guest_supervisor_exit_not_proven"
                save_runtime(task, runtime)
                raise
        try:
            runtime["context_policy"] = _context_policy_for_task(task)
            verify_output_dirs(task)
            if task.provider == LOGIN_PROVIDER:
                worker_home, auth_gate = _admitted_login_gate(
                    task,
                    runtime,
                    reservation,
                )
                runtime["login_auth_gate"] = auth_gate
                runtime["login_status"] = auth_gate["receipt"]
                if auth_gate.get("state") != "READY":
                    return _release_login_auth_required_reservation(
                        task,
                        runtime,
                        reservation,
                        store,
                        auth_gate,
                    )
            else:
                worker_home = materialize_worker_home(
                    task, credential_key_id=key_id
                )
            runtime["worker_home"] = str(worker_home)
            runtime["status"] = "PREFLIGHT"
            save_runtime(task, runtime)
            strict_config_preflight(task, worker_home)
        except Exception as exc:
            _record_dispatch_failure(task, runtime, False, exc)
            try:
                store.release(
                    reservation["reservation_id"],
                    owner=reservation["owner"],
                    owned_processes_stopped=True,
                )
                runtime["admission_release_conclusive"] = "preflight_failed"
                save_runtime(task, runtime)
            except AdmissionError:
                pass
            raise
        runtime["status"] = "STARTING_SERVER"
        save_runtime(task, runtime)
        tui_opened = False
        try:
            runtime.update(start_server(task, worker_home))
            runtime["status"] = "SERVER_STARTED"
            save_runtime(task, runtime)
            launched = _runtime_process_records(runtime)
            if launched:
                store.mark_launched(
                    reservation["reservation_id"],
                    owner=reservation["owner"],
                    owned_processes=launched,
                )
            with _connect_session(
                task,
                runtime,
                timeout=5,
                open_timeout=3,
            ) as ws:
                response = thread_start(ws, task)
                thread_id = response["thread"]["id"]
                _record_thread_identity(runtime, task, response)
                runtime.update(
                    {
                        "thread_id": thread_id,
                        "runtime_workspace_roots": response.get(
                            "runtimeWorkspaceRoots", []
                        ),
                        "status": "THREAD_CREATED",
                    }
                )
                save_runtime(task, runtime)
                thread_inject_initialization(ws, thread_id)
                runtime["status"] = "INITIALIZATION_INJECTED"
                save_runtime(task, runtime)
                runtime.update(
                    open_tui(
                        task,
                        worker_home,
                        runtime_socket_path(runtime),
                        thread_id,
                        runtime,
                    )
                )
                tui_opened = True
                runtime["status"] = "TUI_PRESENT"
                save_runtime(task, runtime)
                launched = _runtime_process_records(runtime)
                if launched:
                    store.adopt_reservation(
                        reservation["reservation_id"],
                        owner=reservation["owner"],
                        owned_processes=launched,
                    )
                thread_read(ws, thread_id)
                prompt = _workspace_prompt(task, selection=selection)
                client_id = _persist_turn_send_pending(
                    task,
                    runtime,
                    purpose="initial",
                    prompt=prompt,
                )
                turn = turn_start(
                    ws,
                    thread_id,
                    prompt,
                    client_user_message_id=client_id,
                    task=task,
                )
            _mark_turn_send_ack(runtime, turn["id"])
            _complete_wait_owner_continuation(task, runtime)
            save_runtime(task, runtime)
            return runtime
        except Exception as exc:
            _record_dispatch_failure(task, runtime, tui_opened, exc)
            raise


def dispatch_batch(
    task_paths: list[str | Path],
    *,
    legacy_event_wait: bool = False,
) -> dict[str, Any]:
    if not task_paths:
        raise RoomError("dispatch-batch requires at least one task packet")
    tasks = [load_task(path) for path in task_paths]
    guest_routes: dict[str, dict[str, Any] | None] = {}
    for task in tasks:
        try:
            guest_routes[task.task_id] = guest_dispatch.route_for_task(task)
        except guest_dispatch.GuestDispatchError as exc:
            raise RoomError(str(exc)) from exc
    if any(_task_uses_legacy_event_wait(task) for task in tasks):
        if any(route is not None for route in guest_routes.values()):
            raise RoomError("Guest VM jobs require admission scheduling")
        if len(tasks) != 1:
            raise RoomError("Legacy EVENT_WAIT dispatch accepts exactly one task")
        _assert_legacy_dispatch_allowed(tasks[0], explicit=legacy_event_wait)
        return {
            "schema_version": 1,
            "mode": "legacy_event_wait",
            "results": [_legacy_dispatch(tasks[0].path)],
        }
    if legacy_event_wait:
        raise RoomError(
            "--legacy-event-wait requires an explicitly marked legacy task packet"
        )
    _register_admission_tasks(tasks)
    from devroom_scheduler import enabled, start
    if enabled(tasks[0].root):
        start(tasks[0].root)
        return {"schema_version": 1, "mode": "admission", "results": [
            {"task_id": task.task_id, "attempt": task.attempt, "status": "QUEUED",
             "queue_reason": "registered with the room scheduler"} for task in tasks
        ], "failures": []}
    with ThreadPoolExecutor(max_workers=max(1, len(tasks))) as executor:
        futures = [
            executor.submit(_dispatch_claimed_task, task.path) for task in tasks
        ]
        results: list[dict[str, Any]] = []
        failures: list[str] = []
        for task, future in zip(tasks, futures):
            try:
                results.append(future.result())
            except Exception as exc:
                failures.append(f"{task.task_id}: {type(exc).__name__}: {exc}")
        if failures and not results:
            raise RoomError("; ".join(failures)[:2000])
    return {
        "schema_version": 1,
        "mode": "admission",
        "results": results,
        "failures": failures,
    }


def dispatch(
    task_path: str | Path,
    *,
    legacy_event_wait: bool = False,
) -> dict[str, Any]:
    task = load_task(task_path)
    if task.provider == LOGIN_PROVIDER and _task_uses_legacy_event_wait(task):
        raise RoomError("openai-login requires admission scheduling, not EVENT_WAIT")
    if _task_uses_legacy_event_wait(task):
        _assert_legacy_dispatch_allowed(task, explicit=legacy_event_wait)
        return _legacy_dispatch(task.path)
    if legacy_event_wait:
        raise RoomError(
            "--legacy-event-wait requires an explicitly marked legacy task packet"
        )
    return dispatch_batch([task.path])["results"][0]


def drain_admission(
    *,
    root: Path = ROOT,
    task_ids: list[str] | None = None,
    project_ids: set[str] | None = None,
) -> dict[str, Any]:
    root = root.resolve(strict=False)
    from devroom_scheduler import enabled, start
    if enabled(root):
        start(root)
        return {"schema_version": 1, "mode": "background", "results": [], "skipped": []}
    store = AdmissionStore(root)
    queue = store.read_queue()
    paused = set()
    if (root / "runtime/boss/registry.json").is_file():
        from devroom_boss import BossRegistry

        paused = {project for project, binding in BossRegistry(root).snapshot().items()
                  if binding["status"] == "PAUSED"}
    requested = set(task_ids or [])
    registered = {
        item["task_id"]: item
        for item in queue["tasks"]
        if isinstance(item.get("task_id"), str)
    }
    tasks: list[TaskContext] = []
    skipped: list[dict[str, str]] = []
    for task_id in queue["tasks"]:
        task_id_value = task_id.get("task_id")
        if not isinstance(task_id_value, str):
            continue
        if task_ids is not None and task_id_value not in requested:
            continue
        if task_id.get("project_id") in paused:
            continue
        if project_ids is not None and task_id.get("project_id") not in project_ids:
            continue
        if task_id.get("accepted") or task_id.get("reservation_ids"):
            continue
        path = root / "tasks" / task_id_value / "task.json"
        if not path.is_file():
            skipped.append(
                {"task_id": task_id_value, "reason": "registered packet is missing"}
            )
            continue
        try:
            task = load_task(path, root=root)
        except RoomError as exc:
            skipped.append(
                {"task_id": task_id_value, "reason": f"invalid packet: {exc}"}
            )
            continue
        mismatch = _registered_packet_mismatch(task, registered[task_id_value])
        if mismatch is not None:
            skipped.append({"task_id": task_id_value, "reason": mismatch})
            continue
        if task.path.parent.joinpath("acceptance.json").is_file():
            continue
        if runtime_path(task).is_file():
            runtime = load_runtime(task)
            if runtime.get("attempt") != task.attempt:
                skipped.append(
                    {"task_id": task_id_value, "reason": "runtime attempt mismatch"}
                )
                continue
            if runtime.get("status") not in QUEUED_RUNTIME_STATUSES:
                continue
        tasks.append(task)
    if not tasks:
        return {
            "schema_version": 1,
            "mode": "admission",
            "results": [],
            "skipped": skipped,
        }
    result = dispatch_batch([task.path for task in tasks])
    result["skipped"] = skipped
    return result


def followup(task_id: str, instruction_file: str | Path) -> dict[str, Any]:
    task = task_context(task_id)
    instruction_path = _absolute(instruction_file, task.root)
    if not instruction_path.is_file():
        raise RoomError(f"Follow-up instruction file does not exist: {instruction_path}")
    with attempt_lock(task.task_dir):
        task = task_context(task_id)
        runtime = load_runtime(task)
        if runtime.get("attempt") != task.attempt:
            raise RoomError("Task and runtime attempts already differ")
        if guest_dispatch.is_guest_runtime(runtime):
            raise RoomError("Guest VM jobs cannot use a Host model follow-up")
        _assert_worker_can_run(task, runtime)
        if runtime.get("status") == "STOPPED":
            raise RoomError("Cannot follow up a stopped worker")
        _require_active_reservation(task, runtime)
        _assert_turn_send_reconciled(runtime)
        if runtime.get("credential_binding") is not None or runtime.get(
            "controller_mode"
        ) == "admission":
            runtime = _verify_runtime_credential(task, runtime)
            save_runtime(task, runtime)
        worker_home = _materialize_bound_worker_home(task, runtime)
        runtime = _ensure_session(task, worker_home, runtime)
        status = _thread_status(task, runtime)
        if status.get("state") not in TERMINAL_TURN_STATUSES:
            raise RoomError("Current turn is not terminal; wait before sending a follow-up")

        old_runtime = copy.deepcopy(runtime)
        new_task = _suspend_previous_attempt(task, instruction_path)
        history = old_runtime.get("attempt_history")
        if not isinstance(history, list):
            history = []
        history.append(
            {
                "attempt": old_runtime.get("attempt"),
                "thread_id": old_runtime.get("thread_id"),
                "turn_id": old_runtime.get("turn_id"),
                "status": status.get("state"),
                "archived_task": str(task.task_dir / "attempts" / str(task.attempt) / "task.json"),
            }
        )
        runtime.update(
            {
                "attempt": new_task.attempt,
                "attempt_history": history,
                "previous_attempt": task.attempt,
                "status": "FOLLOWUP_PENDING",
                "result_baseline": result_signature(new_task.result_path),
            }
        )
        runtime.pop("error", None)
        save_runtime(new_task, runtime)
        worker_home = _materialize_bound_worker_home(new_task, runtime)
        runtime = _ensure_session(new_task, worker_home, runtime)
        prompt = _workspace_prompt(new_task, followup=True)
        client_id = _persist_turn_send_pending(
            new_task,
            runtime,
            purpose="manual-followup",
            prompt=prompt,
        )
        try:
            with _connect_session(new_task, runtime) as ws:
                thread_read(ws, runtime["thread_id"])
                turn = turn_start(
                    ws,
                    runtime["thread_id"],
                    prompt,
                    client_user_message_id=client_id,
                    task=new_task,
                )
        except Exception as exc:
            runtime["error"] = {
                "type": type(exc).__name__,
                "message": str(exc)[:500],
            }
            _persist_turn_send_unknown(
                new_task,
                runtime,
                reason="native_turn_start_error",
            )
            raise
        _mark_turn_send_ack(runtime, turn["id"])
        save_runtime(new_task, runtime)
        return runtime


def _status_has_launch_evidence(runtime: dict[str, Any]) -> bool:
    for key in (
        "pid",
        "pid_fingerprint",
        "thread_id",
        "turn_id",
        "tui_pid",
        "tui_pid_fingerprint",
        "tui_terminal_receipt",
        "window_id",
        "tty",
    ):
        value = runtime.get(key)
        if value not in (None, "", 0):
            return True
    return False


def _status_admission_receipt(
    task: TaskContext,
    runtime: dict[str, Any],
) -> dict[str, Any]:
    """Read only the durable queue/reservation fields needed for projection."""

    try:
        queue = AdmissionStore(task.root).read_queue()
    except (AdmissionError, OSError, ValueError) as exc:
        return {
            "state": "UNAVAILABLE",
            "error": type(exc).__name__,
            "task": None,
            "reservation": None,
        }
    queue_task = next(
        (
            item
            for item in queue.get("tasks", [])
            if isinstance(item, dict) and item.get("task_id") == task.task_id
        ),
        None,
    )
    reservations = queue.get("reservations", {})
    reservation_id = runtime.get("reservation_id")
    reservation = (
        reservations.get(reservation_id)
        if isinstance(reservations, dict) and isinstance(reservation_id, str)
        else None
    )
    if not isinstance(reservation, dict):
        matching = [
            item
            for item in (
                reservations.values() if isinstance(reservations, dict) else []
            )
            if isinstance(item, dict)
            and item.get("task_id") == task.task_id
            and item.get("attempt") == task.attempt
        ]
        matching.sort(key=lambda item: int(item.get("sequence", 0) or 0))
        reservation = matching[-1] if matching else None
    safe_task = None
    if isinstance(queue_task, dict):
        safe_task = {
            key: queue_task.get(key)
            for key in (
                "task_id",
                "project_id",
                "attempt",
                "status",
                "scheduler_state",
                "accepted",
                "accepted_at",
                "registered_at",
                "reservation_ids",
                "block_reasons",
            )
        }
    safe_reservation = None
    if isinstance(reservation, dict):
        safe_reservation = {
            key: reservation.get(key)
            for key in (
                "reservation_id",
                "task_id",
                "project_id",
                "attempt",
                "state",
                "lease_state",
                "reserved_at",
                "launched_at",
                "released_at",
                "release_proof",
            )
        }
    return {
        "state": "AVAILABLE",
        "task": safe_task,
        "reservation": safe_reservation,
    }


def _projected_status(
    *,
    checkpoint_status: str,
    validation_state: str,
    accepted: bool,
    released: bool,
    queued_only: bool,
    launch_evidence: bool,
    server: bool,
    tui: bool,
    thread_state: str,
) -> tuple[str, str]:
    if checkpoint_status in LIFECYCLE_PENDING_STATUSES | {
        "STOPPING",
        "STOPPED",
    }:
        return checkpoint_status, "durable lifecycle checkpoint"
    if accepted:
        return "ACCEPTED", "matching acceptance receipt"
    if checkpoint_status in {
        WAIT_OWNER_RELEASED_STATUS,
        ADMISSION_REQUIRED_STATUS,
    }:
        return checkpoint_status, "Owner question is durable and its old lease is released"
    if validation_state in {"NEEDS_INPUT", "BLOCKED", "FAILED"}:
        return validation_state, "worker result receipt"
    if checkpoint_status in PRESERVED_CHECKPOINT_STATUSES:
        return checkpoint_status, "preserved worker checkpoint"
    if checkpoint_status == CONTINUATION_ACTIVE_STATUS:
        return checkpoint_status, "accepted continuation still owns its lease"
    if released:
        return "RELEASED", "durable reservation release receipt"
    if queued_only:
        return "QUEUED", "runtime has no launch evidence"
    if (
        checkpoint_status in UNRESOLVED_LAUNCH_STATUSES
        and not launch_evidence
        and not server
    ):
        return "START_PENDING", "launch has not produced a durable server receipt"
    if not server:
        return "SERVER_LOST", "launch receipt exists but the owned server is absent"
    if not tui:
        return "TUI_LOST", "owned server is present but exact TUI identity is absent"
    if validation_state == "VALID" and thread_state == "completed":
        return "READY_FOR_REVIEW", "completed turn and valid worker result"
    if validation_state == "VALID" and thread_state not in TERMINAL_TURN_STATUSES:
        return "TURN_IN_PROGRESS", "mapped turn is still active"
    if validation_state == "INVALID":
        return "RESULT_INVALID", "worker result failed validation"
    if validation_state == "STALE":
        return "RESULT_STALE", "worker result is unchanged from the turn baseline"
    return checkpoint_status, "runtime checkpoint is authoritative"


def _status_labels(
    *,
    status: str,
    queued_only: bool,
    server: bool,
    tui: bool,
    thread_state: str,
) -> tuple[str, str, str]:
    if queued_only:
        return "NOT_STARTED", "NOT_LAUNCHED", "NOT_LAUNCHED"
    terminal_without_process = status in LIFECYCLE_PENDING_STATUSES | {
        "STOPPING",
        "STOPPED",
        "ACCEPTED",
        "RELEASED",
        "FAILED",
        WAIT_OWNER_RELEASED_STATUS,
        ADMISSION_REQUIRED_STATUS,
    }
    server_label = "PRESENT" if server else (
        "NOT_RUNNING" if terminal_without_process else "LOST"
    )
    tui_label = "PRESENT" if tui else (
        "NOT_RUNNING" if terminal_without_process else "LOST"
    )
    turn_label = (
        thread_state
        if server or not terminal_without_process
        else "NOT_RUNNING"
    )
    return turn_label, server_label, tui_label


def _status_receipt(
    task: TaskContext,
    runtime: dict[str, Any],
    admission_receipt: dict[str, Any],
    accepted_receipt: dict[str, Any] | None,
    *,
    server: bool,
    tui: bool,
    thread_state: dict[str, Any],
    reason: str,
) -> dict[str, Any]:
    receipt = {
        "schema_version": 1,
        "task_id": task.task_id,
        "attempt": task.attempt,
        "runtime_attempt": runtime.get("attempt"),
        "runtime_status": runtime.get("status"),
        "checkpoint_at": runtime.get("checkpoint_at"),
        "queue": admission_receipt.get("task"),
        "reservation": admission_receipt.get("reservation"),
        "acceptance": (
            {
                "decision": accepted_receipt.get("decision"),
                "attempt": accepted_receipt.get("attempt"),
                "accepted_at": accepted_receipt.get("accepted_at"),
                "result_sha256": accepted_receipt.get("result_sha256"),
            }
            if isinstance(accepted_receipt, dict)
            else None
        ),
        "process": {"server_present": server, "tui_present": tui},
        "thread_state": thread_state.get("state", "UNKNOWN"),
        "reason": reason,
    }
    return receipt


def _guest_status_summary(
    task: TaskContext,
    runtime: dict[str, Any],
) -> tuple[str, dict[str, Any]]:
    admission_receipt = _status_admission_receipt(task, runtime)
    validation = validate_result(task, runtime.get("result_baseline"))
    accepted_receipt = (
        _matching_acceptance_receipt(task, validation)
        if validation["state"] == "VALID"
        else None
    )
    reservation = admission_receipt.get("reservation")
    runtime_release = runtime.get("admission_release")
    released = bool(
        (
            isinstance(reservation, dict)
            and reservation.get("state") == "released"
        )
        or (
            isinstance(runtime_release, dict)
            and runtime_release.get("state") == "released"
        )
    )
    process_present = guest_dispatch.process_is_owned(
        runtime.get("pid"), runtime.get("pid_fingerprint")
    )
    supervisor_receipt = guest_dispatch.receipt_for_runtime(task, runtime)
    receipt_finished = (
        isinstance(supervisor_receipt, dict)
        and supervisor_receipt.get("state") in {"COMPLETED", "STOPPED"}
    )
    checkpoint_status = runtime.get("status", "UNKNOWN")
    if checkpoint_status in LIFECYCLE_PENDING_STATUSES | {
        "STOPPING",
        "STOPPED",
    }:
        status = checkpoint_status
        reason = "durable guest lifecycle checkpoint"
    elif accepted_receipt is not None or runtime.get("completion_status") == "ACCEPTED":
        status = "ACCEPTED"
        reason = "matching guest acceptance receipt"
    elif validation["state"] in {"NEEDS_INPUT", "BLOCKED", "FAILED"}:
        status = str(validation["state"])
        reason = "guest worker result receipt"
    elif checkpoint_status in PRESERVED_CHECKPOINT_STATUSES:
        status = checkpoint_status
        reason = "preserved guest checkpoint"
    elif released:
        status = "RELEASED"
        reason = "durable guest reservation release receipt"
    elif validation["state"] == "VALID":
        if process_present and not receipt_finished:
            status = "GUEST_FINALIZING"
            reason = "guest result is present while the owned supervisor is finalizing"
        else:
            status = "READY_FOR_REVIEW"
            reason = "valid guest result with no mapped Host thread"
    elif process_present:
        status = "GUEST_RUNNING"
        reason = "owned local guest supervisor is running"
    elif validation["state"] in {"INVALID", "STALE"}:
        status = f"RESULT_{validation['state']}"
        reason = "guest result failed validation"
    elif receipt_finished:
        status = "GUEST_EXITED"
        reason = "guest supervisor exited without a usable result"
    else:
        status = "GUEST_LOST"
        reason = "owned guest supervisor is absent without a terminal receipt"
    thread_state = {
        "state": "GUEST_VM_JOB",
        "supervisor_pid": runtime.get("pid"),
        "supervisor_receipt": supervisor_receipt,
    }
    receipt = _status_receipt(
        task,
        runtime,
        admission_receipt,
        accepted_receipt,
        server=process_present,
        tui=False,
        thread_state=thread_state,
        reason=reason,
    )
    receipt["guest"] = {
        "mode": guest_dispatch.CONTROLLER_MODE,
        "child_present": process_present,
        "supervisor_receipt": supervisor_receipt,
    }
    receipt_sha256 = hashlib.sha256(
        json.dumps(
            receipt,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()
    child_label = "PRESENT" if process_present else (
        "EXITED" if receipt_finished else "LOST"
    )
    line = (
        f"{task.task_id} attempt={task.attempt} status={status} "
        f"turn=GUEST result={validation['state']} "
        f"child={child_label} receipt={receipt_sha256}"
    )
    return line, {
        "state": status,
        "reason": reason,
        "validation": validation,
        "thread": thread_state,
        "server": process_present,
        "tui": False,
        "queued_only": False,
        "admission": admission_receipt,
        "accepted_receipt": accepted_receipt,
        "receipt": receipt,
        "receipt_sha256": receipt_sha256,
        "guest": receipt["guest"],
    }


def status_summary(task_id: str) -> tuple[str, dict[str, Any]]:
    task = task_context(task_id)
    runtime = load_runtime(task)
    if runtime.get("attempt") != task.attempt:
        return (
            f"{task.task_id} attempt={task.attempt} runtime_attempt={runtime.get('attempt')} "
            "status=ATTEMPT_MISMATCH result=NOT_CHECKED tui=UNKNOWN",
            {"state": "ATTEMPT_MISMATCH"},
        )
    if guest_dispatch.is_guest_runtime(runtime):
        return _guest_status_summary(task, runtime)
    checkpoint_status = runtime.get("status", "UNKNOWN")
    launch_evidence = _status_has_launch_evidence(runtime)
    queued_only = (
        checkpoint_status in QUEUED_RUNTIME_STATUSES
        and not launch_evidence
    )
    admission_receipt = _status_admission_receipt(task, runtime)
    if queued_only:
        server = False
        tui = False
        thread_state = {
            "state": "NOT_STARTED",
            "reason": "queued runtime has no server, thread, TUI, or window receipt",
        }
    else:
        server = process_is_owned(
            runtime.get("pid"), runtime.get("pid_fingerprint")
        )
        tui = verify_tui_exact(runtime)
        thread_state = (
            _thread_status(task, runtime)
            if server
            else {"state": "SERVER_LOST"}
        )
    validation = validate_result(task, runtime.get("result_baseline"))
    accepted_receipt = (
        _matching_acceptance_receipt(task, validation)
        if validation["state"] == "VALID"
        else None
    )
    reservation = admission_receipt.get("reservation")
    runtime_release = runtime.get("admission_release")
    released = bool(
        (
            isinstance(reservation, dict)
            and reservation.get("state") == "released"
        )
        or (
            isinstance(runtime_release, dict)
            and runtime_release.get("state") == "released"
        )
    )
    status, reason = _projected_status(
        checkpoint_status=checkpoint_status,
        validation_state=validation["state"],
        accepted=accepted_receipt is not None,
        released=released,
        queued_only=queued_only,
        launch_evidence=launch_evidence,
        server=server,
        tui=tui,
        thread_state=str(thread_state.get("state", "UNKNOWN")),
    )
    turn_label, server_label, tui_label = _status_labels(
        status=status,
        queued_only=queued_only,
        server=server,
        tui=tui,
        thread_state=str(thread_state.get("state", "UNKNOWN")),
    )
    receipt = _status_receipt(
        task,
        runtime,
        admission_receipt,
        accepted_receipt,
        server=server,
        tui=tui,
        thread_state=thread_state,
        reason=reason,
    )
    receipt_sha256 = hashlib.sha256(
        json.dumps(
            receipt,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()
    line = (
        f"{task.task_id} attempt={task.attempt} status={status} "
        f"turn={turn_label} result={validation['state']} "
        f"server={server_label} tui={tui_label} "
        f"receipt={receipt_sha256}"
    )
    return line, {
        "state": status,
        "reason": reason,
        "validation": validation,
        "thread": thread_state,
        "server": server,
        "tui": tui,
        "queued_only": queued_only,
        "admission": admission_receipt,
        "accepted_receipt": accepted_receipt,
        "receipt": receipt,
        "receipt_sha256": receipt_sha256,
    }


@contextlib.contextmanager
def _observed_runtime(task: TaskContext, snapshot: dict[str, Any]) -> Iterable[dict[str, Any] | None]:
    # A listener may receive a final notification while accept/stop owns the
    # task or after CLOSE_PENDING was committed. Merge only a live mapping.
    with contextlib.ExitStack() as stack:
        try:
            stack.enter_context(attempt_lock(task.task_dir))
        except RoomError:
            yield None
            return
        current = load_runtime(task)
        if (
            current.get("completion_status")
            or current.get("status") in LIFECYCLE_PENDING_STATUSES
            | {"STOPPING", "STOPPED", "ACCEPTED", "ACCEPTED_CHECKPOINTED"}
            or any(current.get(key) != snapshot.get(key) for key in ("attempt", "thread_id", "turn_id", "reservation_id"))
        ):
            yield None
        else:
            yield current


def _record_observed_turn_status(task: TaskContext, runtime: dict[str, Any], status: str) -> None:
    with _observed_runtime(task, runtime) as current:
        if current is not None and current.get("status") != CONTINUATION_ACTIVE_STATUS:
            current["status"] = status
            save_runtime(task, current)


def wait_for_task(task_id: str, timeout: float = 30) -> tuple[str, int, dict[str, Any]]:
    if timeout <= 0:
        raise RoomError("wait timeout must be positive")
    task = task_context(task_id)
    runtime = load_runtime(task)
    if runtime.get("attempt") != task.attempt:
        raise RoomError("Task and runtime attempts differ")
    if guest_dispatch.is_guest_runtime(runtime):
        deadline = time.monotonic() + timeout
        while True:
            line, snapshot = status_summary(task_id)
            if snapshot.get("state") in {
                "READY_FOR_REVIEW",
                "NEEDS_INPUT",
                "BLOCKED",
                "FAILED",
                "GUEST_EXITED",
                "GUEST_LOST",
            }:
                return line, 0 if snapshot.get("state") in {
                    "READY_FOR_REVIEW",
                    "NEEDS_INPUT",
                    "BLOCKED",
                    "FAILED",
                } else 2, snapshot
            if time.monotonic() >= deadline:
                return line, 2, snapshot
            time.sleep(min(0.25, max(0.01, deadline - time.monotonic())))
    if not process_is_owned(runtime.get("pid"), runtime.get("pid_fingerprint")):
        line, snapshot = status_summary(task_id)
        return line, 2, snapshot

    thread_id = runtime.get("thread_id")
    turn_id = runtime.get("turn_id")
    deadline = time.monotonic() + timeout
    try:
        with _connect_session(task, runtime) as ws:
            # Resume the exact thread to subscribe this connection to its turn
            # notifications before waiting. thread/read alone is not a subscription.
            thread_resume(ws, task, thread_id)
            response = thread_read(ws, thread_id)
            turn = find_turn(response, turn_id)
            if isinstance(turn, dict) and turn.get("status") in TERMINAL_TURN_STATUSES:
                _record_observed_turn_status(task, runtime, turn["status"])
                deadline_result = time.monotonic() + min(
                    2.0, max(0.2, deadline - time.monotonic())
                )
                validation = validate_result(task, runtime.get("result_baseline"))
                while validation["state"] == "MISSING" and time.monotonic() < deadline_result:
                    time.sleep(0.1)
                    validation = validate_result(task, runtime.get("result_baseline"))
                line, _ = status_summary(task_id)
                return (
                    line,
                    0
                    if validation["state"] in {"VALID", "NEEDS_INPUT", "BLOCKED", "FAILED"}
                    else 2,
                    validation,
                )
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    line, snapshot = status_summary(task_id)
                    return line, 2, snapshot
                try:
                    message = json.loads(ws.recv(timeout=remaining))
                except TimeoutError:
                    line, snapshot = status_summary(task_id)
                    return line, 2, snapshot
                _append_event(task, message)
                if isinstance(message, dict):
                    _record_context_usage(task, runtime, message)
                if message.get("method") != "turn/completed":
                    continue
                params = message.get("params") or {}
                completed_turn = params.get("turn") or {}
                if params.get("threadId") != thread_id or completed_turn.get("id") != turn_id:
                    continue
                _record_observed_turn_status(task, runtime, completed_turn.get("status", "completed"))
                deadline_result = time.monotonic() + 2
                validation = validate_result(task, runtime.get("result_baseline"))
                while validation["state"] == "MISSING" and time.monotonic() < deadline_result:
                    time.sleep(0.1)
                    validation = validate_result(task, runtime.get("result_baseline"))
                line, _ = status_summary(task_id)
                return (
                    line,
                    0
                    if validation["state"] in {"VALID", "NEEDS_INPUT", "BLOCKED", "FAILED"}
                    else 2,
                    validation,
                )
    except (OSError, RoomError, TimeoutError):
        line, snapshot = status_summary(task_id)
        return line, 2, snapshot


def _event_inbox(root: Path = ROOT) -> EventInbox:
    return EventInbox(root)


def _incident_event(
    inbox: EventInbox,
    task: TaskContext,
    runtime: dict[str, Any],
    *,
    incident_key: str,
    summary: str,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    thread_id = runtime.get("thread_id")
    turn_id = runtime.get("turn_id")
    if not isinstance(thread_id, str) or not thread_id:
        thread_id = "NO_THREAD"
    if not isinstance(turn_id, str) or not turn_id:
        turn_id = "NO_TURN"
    generation = inbox.incident_generation(incident_key)
    event_details = dict(details or {})
    event_details["generation"] = generation
    event_details["incident_key"] = incident_key
    event = inbox.make_event(
        "RUNTIME_PROBLEM",
        task_id=task.task_id,
        attempt=task.attempt,
        worker_id=task.worker_id,
        thread_id=thread_id,
        turn_id=turn_id,
        summary=summary,
        identity_key=f"{incident_key}:g{generation}",
    )
    stored, _ = inbox.record_incident(
        incident_key,
        event,
        details=event_details,
    )
    return stored


def _pending_health_incident(event: dict[str, Any]) -> dict[str, Any] | None:
    if (event.get("delivery") or {}).get("state") in {"acknowledged", "retired"}:
        return None
    return event


def _health_event(
    inbox: EventInbox,
    task: TaskContext,
    runtime: dict[str, Any],
) -> dict[str, Any] | None:
    if guest_dispatch.is_guest_runtime(runtime):
        fingerprint = hashlib.sha256(
            str(runtime.get("pid_fingerprint") or runtime.get("pid") or "none").encode(
                "utf-8"
            )
        ).hexdigest()[:12]
        if guest_dispatch.process_is_owned(
            runtime.get("pid"), runtime.get("pid_fingerprint")
        ):
            inbox.resolve_incidents(f"guest-child:{task.task_id}:")
            return None
        validation = validate_result(task, runtime.get("result_baseline"))
        receipt = guest_dispatch.receipt_for_runtime(task, runtime)
        if (
            validation.get("state")
            in {"VALID", "NEEDS_INPUT", "BLOCKED", "FAILED"}
            or (
                isinstance(receipt, dict)
                and receipt.get("state") in {"COMPLETED", "STOPPED"}
            )
        ):
            return None
        return _pending_health_incident(
            _incident_event(
                inbox,
                task,
                runtime,
                incident_key=f"guest-child:{task.task_id}:{task.attempt}:{fingerprint}",
                summary=(
                    "Guest VM supervisor is unavailable before publishing a usable "
                    "result; reconcile its same-job receipt"
                ),
            )
        )
    if runtime.get("completion_status") or runtime.get("status") in (
        LIFECYCLE_PENDING_STATUSES
        | {
            "STOPPING",
            "ACCEPTED_CHECKPOINTED",
            WAIT_OWNER_RELEASED_STATUS,
            ADMISSION_REQUIRED_STATUS,
        }
    ):
        return {}
    if runtime.get("attempt") != task.attempt:
        inbox.reject_message(
            task_id=task.task_id,
            attempt=runtime.get("attempt"),
            thread_id=runtime.get("thread_id"),
            turn_id=runtime.get("turn_id"),
            reason="runtime_attempt_mismatch",
            method="health",
        )
        return _pending_health_incident(
            _incident_event(
                inbox,
                task,
                runtime,
                incident_key=f"attempt:{task.task_id}:{task.attempt}:{runtime.get('attempt')}",
                summary="Task and runtime attempts differ; reconcile the checkpoint before work",
            )
        )
    validation = validate_result(task, runtime.get("result_baseline"))
    if validation.get("state") == "NEEDS_INPUT":
        event = next(
            (
                item
                for item in inbox.pending(task_id=task.task_id)
                if item.get("type") == "NEEDS_INPUT"
                and item.get("attempt") == task.attempt
            ),
            None,
        )
        if event is None:
            event, _ = inbox.enqueue(
                _result_event(inbox, task, runtime, turn=None)
            )
        _attempt_release_proven_wait_owner(task, event)
    fingerprint = hashlib.sha256(
        str(runtime.get("pid_fingerprint") or runtime.get("pid") or "none").encode("utf-8")
    ).hexdigest()[:12]
    if not process_is_owned(runtime.get("pid"), runtime.get("pid_fingerprint")):
        return _pending_health_incident(
            _incident_event(
                inbox,
                task,
                runtime,
                incident_key=f"server:{task.task_id}:{task.attempt}:{fingerprint}",
                summary="Worker server unavailable; resume the exact thread before new work",
            )
        )
    inbox.resolve_incidents(f"server:{task.task_id}:")
    if not verify_tui_exact(runtime):
        if validation.get("state") == "VALID" and runtime.get("turn_id"):
            snapshot = _thread_status(task, runtime)
            turn = snapshot.get("turn")
            if (
                snapshot.get("state") == "completed"
                and isinstance(turn, dict)
                and turn.get("id") == runtime["turn_id"]
            ):
                event, _ = inbox.enqueue(_result_event(inbox, task, runtime, turn))
                inbox.resolve_incidents(f"tui:{task.task_id}:")
                return _pending_health_incident(event) or {}
        return _pending_health_incident(
            _incident_event(
                inbox,
                task,
                runtime,
                incident_key=f"tui:{task.task_id}:{task.attempt}:{fingerprint}",
                summary="Worker TUI unavailable; restore the visible TUI before new work",
            )
        )
    inbox.resolve_incidents(f"tui:{task.task_id}:")
    return None


def _lifecycle_pending_event(
    inbox: EventInbox,
    task: TaskContext,
    runtime: dict[str, Any],
) -> dict[str, Any] | None:
    status = runtime.get("status")
    if status not in LIFECYCLE_PENDING_STATUSES:
        return None
    event = _incident_event(
        inbox,
        task,
        runtime,
        incident_key=f"lifecycle:{task.task_id}:{task.attempt}",
        summary=(
            f"Worker execution is finalized; use close {task.task_id} for its Terminal window."
            if status == "CLOSE_PENDING"
            else f"Lifecycle finalization is pending ({status}); retry accept or stop."
        ),
        details={
            "operation": "lifecycle_finalize",
            "runtime_status": status,
            "reservation_id": runtime.get("reservation_id"),
            "release_blocked": runtime.get("release_blocked"),
            "terminal_close_attempts": len(runtime.get("terminal_close_attempts", [])),
        },
    )
    return _pending_health_incident(event)


def _lifecycle_pending_events(
    inbox: EventInbox,
    root: Path,
    requested: list[str] | None,
) -> list[dict[str, Any]]:
    selected = set(requested or [])
    events: list[dict[str, Any]] = []
    files = ((root / "tasks" / task_id / "runtime.json" for task_id in sorted(selected))
             if requested is not None else sorted((root / "tasks").glob("*/runtime.json")))
    for runtime_file in files:
        if not runtime_file.is_file():
            continue
        try:
            task = task_context(runtime_file.parent.name, root=root)
            runtime = load_runtime(task)
        except (OSError, RoomError):
            continue
        event = _lifecycle_pending_event(inbox, task, runtime)
        if event is not None:
            events.append(event)
    return events


def _guest_result_event(
    inbox: EventInbox,
    task: TaskContext,
    runtime: dict[str, Any],
) -> dict[str, Any]:
    validation = validate_result(task, runtime.get("result_baseline"))
    result = validation.get("result") if isinstance(validation.get("result"), dict) else {}
    signature = validation.get("signature") or {}
    evidence_paths = [
        str(_absolute(item["evidence_path"], task.root))
        for item in result.get("tests", [])
        if isinstance(item, dict) and _evidence_in_task(task, item.get("evidence_path"))
    ]
    if validation.get("state") == "VALID":
        event_type = "READY_FOR_REVIEW"
        summary = "Guest VM workload result is ready for BOSS review"
    elif validation.get("state") == "NEEDS_INPUT":
        event_type = "NEEDS_INPUT"
        summary = "Guest VM workload needs a BOSS answer"
    elif validation.get("state") in {"BLOCKED", "FAILED"}:
        event_type = str(validation["state"])
        summary = f"Guest VM workload reported {event_type}"
    else:
        event_type = "FAILED"
        summary = "Guest VM workload exited without a usable result"
    question = None
    if event_type == "NEEDS_INPUT":
        question = {
            "question_id": result.get("question_id"),
            "question": result.get("question"),
            "options": result.get("options", []),
            "recommendation": result.get("recommendation"),
            "checkpoint": result.get("checkpoint"),
        }
    event = inbox.make_event(
        event_type,
        task_id=task.task_id,
        attempt=task.attempt,
        worker_id=task.worker_id,
        thread_id="NO_THREAD",
        turn_id="NO_TURN",
        summary=summary,
        result_path=str(task.result_path) if task.result_path.exists() else None,
        result_sha256=signature.get("sha256"),
        evidence_paths=evidence_paths,
        question=question,
    )
    stored, _ = inbox.enqueue(event)
    return stored


def _result_event(
    inbox: EventInbox,
    task: TaskContext,
    runtime: dict[str, Any],
    turn: dict[str, Any] | None,
) -> dict[str, Any]:
    if guest_dispatch.is_guest_runtime(runtime):
        return _guest_result_event(inbox, task, runtime)
    validation = validate_result(task, runtime.get("result_baseline"))
    turn_status = turn.get("status") if isinstance(turn, dict) else None
    result = validation.get("result") if isinstance(validation.get("result"), dict) else {}
    result_status = result.get("status")
    evidence_paths: list[str] = []
    for test in result.get("tests", []):
        if not isinstance(test, dict):
            continue
        value = test.get("evidence_path")
        if _evidence_in_task(task, value):
            evidence_paths.append(str(_absolute(value, task.root)))

    event_type: str
    summary: str
    question = None
    if turn_status == "failed":
        event_type = "FAILED"
        summary = "Worker turn failed; inspect the checkpoint and result before continuing"
    elif validation.get("state") == "NEEDS_INPUT":
        event_type = "NEEDS_INPUT"
        summary = "Worker needs a BOSS answer before continuing"
        question = {
            "question_id": result.get("question_id"),
            "question": result.get("question"),
            "options": result.get("options", []),
            "recommendation": result.get("recommendation"),
            "checkpoint": result.get("checkpoint"),
        }
    elif validation.get("state") in {"BLOCKED", "FAILED"}:
        event_type = str(validation["state"])
        summary = f"Worker reported {event_type}; a BOSS decision is required"
    elif validation.get("state") == "VALID" and turn_status == "completed":
        event_type = "READY_FOR_REVIEW"
        summary = "Worker result is ready for BOSS review"
    elif turn_status in {"completed", "interrupted", "failed"}:
        event_type = "FAILED"
        summary = "Worker turn ended without a usable result"
    else:
        event_type = "RUNTIME_PROBLEM"
        summary = "Worker turn state does not match the checkpoint"

    signature = validation.get("signature") or {}
    return inbox.make_event(
        event_type,
        task_id=task.task_id,
        attempt=task.attempt,
        worker_id=task.worker_id,
        thread_id=str(runtime["thread_id"]),
        turn_id=str(runtime["turn_id"]),
        summary=summary,
        result_path=str(task.result_path) if task.result_path.exists() else None,
        result_sha256=signature.get("sha256") if isinstance(signature, dict) else None,
        evidence_paths=evidence_paths,
        question=question,
    )


def _wait_for_result_event(
    inbox: EventInbox,
    task: TaskContext,
    runtime: dict[str, Any],
    turn: dict[str, Any] | None,
    wait_seconds: float = 2.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + max(0.0, wait_seconds)
    event = _result_event(inbox, task, runtime, turn)
    while (
        event["type"] == "FAILED"
        and validation_state_for_task(task, runtime) == "MISSING"
        and time.monotonic() < deadline
    ):
        time.sleep(0.1)
        event = _result_event(inbox, task, runtime, turn)
    stored, _ = inbox.enqueue(event)
    if stored.get("type") == "NEEDS_INPUT":
        _attempt_release_proven_wait_owner(task, stored)
    return stored


def validation_state_for_task(task: TaskContext, runtime: dict[str, Any]) -> str:
    return str(validate_result(task, runtime.get("result_baseline")).get("state"))


def _context_policy_for_task(task: TaskContext) -> dict[str, Any] | None:
    if task.provider == LOGIN_PROVIDER:
        # Account-selected models have no reviewed room catalog limits yet.
        return None
    catalog_path = task.root / "config/model-catalog/deepseek.json"
    catalog = read_json(catalog_path)
    return lifecycle.resolve_context_policy(task.model, catalog)


def _token_usage_from_message(
    runtime: dict[str, Any],
    message: dict[str, Any],
) -> dict[str, Any] | None:
    params = message.get("params") or {}
    if not isinstance(params, dict):
        return None
    usage = params.get("tokenUsage")
    if not isinstance(usage, dict):
        return None
    used = usage.get("used_tokens", usage.get("total_tokens"))
    if used is None:
        input_tokens = usage.get("input_tokens", usage.get("inputTokens"))
        output_tokens = usage.get("output_tokens", usage.get("outputTokens"))
        if isinstance(input_tokens, int) and isinstance(output_tokens, int):
            used = input_tokens + output_tokens
    if isinstance(used, bool) or not isinstance(used, int) or used < 0:
        return None
    policy = runtime.get("context_policy")
    if not isinstance(policy, dict):
        return None
    try:
        return lifecycle.classify_context_usage(
            policy,
            {
                "kind": "native_exact",
                "source": message.get("method") or "native tokenUsage",
                "used_tokens": used,
                "measured_at": utc_now(),
            },
        )
    except lifecycle.LifecycleError:
        return None


def _record_context_usage(
    task: TaskContext,
    runtime: dict[str, Any],
    message: dict[str, Any],
) -> dict[str, Any] | None:
    usage = _token_usage_from_message(runtime, message)
    if usage is None:
        return None
    with _observed_runtime(task, runtime) as current:
        if current is None:
            return None
        _save_context_usage(task, current, usage)
        runtime.clear()
        runtime.update(current)
    return usage


def _save_context_usage(task: TaskContext, runtime: dict[str, Any], usage: dict[str, Any]) -> None:
    previous_context_state = (runtime.get("context_usage") or {}).get("state")
    runtime["context_usage"] = usage
    inbox = _event_inbox(task.root)
    if usage.get("state") in {"COMPACT", "HANDOFF"}:
        if previous_context_state not in {None, usage.get("state")}:
            inbox.resolve_incidents(f"context:{task.task_id}:")
        action = (
            "COMPACT_REQUESTED_NOT_VERIFIED"
            if usage.get("state") == "COMPACT"
            else "HANDOFF_CHECKPOINT_AND_CONTINUATION_REQUIRED"
        )
        validation = validate_result(task, runtime.get("result_baseline"))
        result = validation.get("result") if isinstance(validation.get("result"), dict) else {}
        evidence_paths = [
            str(_absolute(item["evidence_path"], task.root))
            for item in result.get("tests", [])
            if isinstance(item, dict) and isinstance(item.get("evidence_path"), str)
        ]
        checkpoint = {
            "schema_version": 1,
            "task_id": task.task_id,
            "attempt": task.attempt,
            "created_at": utc_now(),
            "session": {
                "thread_id": runtime.get("thread_id"),
                "turn_id": runtime.get("turn_id"),
            },
            "reservation_id": runtime.get("reservation_id"),
            "key_id": (runtime.get("credential_binding") or {}).get("key_id"),
            "credential_slot": (
                runtime.get("credential_binding") or {}
            ).get("credential_slot"),
            "next_action": task.data.get("next_action"),
            "evidence_paths": evidence_paths,
            "result_baseline": runtime.get("result_baseline"),
            "usage": usage,
            "action": action,
            "native_compaction_verified": False,
            "native_capability": {
                "compact": "UNVERIFIED_NO_LIVE_EVIDENCE",
                "resume": "EXACT_THREAD_RECONCILIATION_REQUIRED",
            },
        }
        path = task.task_dir / "context-checkpoint.json"
        atomic_write_json(path, checkpoint)
        checkpoint_sha256 = sha256_file(path)
        runtime["context_checkpoint"] = {
            "path": str(path),
            "sha256": checkpoint_sha256,
            "action": action,
            "native_compaction_verified": False,
        }
        threshold = (
            "80-percent handoff"
            if usage.get("state") == "HANDOFF"
            else "70-percent compact"
        )
        event = _incident_event(
            inbox,
            task,
            runtime,
            incident_key=f"context:{task.task_id}:{task.attempt}:{usage.get('state')}",
            summary=(
                f"Native context telemetry reached {threshold}; checkpoint persisted. "
                "BOSS must choose verified native continuation or a new session; "
                "the task was not interrupted or replayed."
            ),
            details={
                "operation": "context_checkpoint",
                "state": usage.get("state"),
                "action": action,
                "checkpoint_path": str(path),
                "checkpoint_sha256": checkpoint_sha256,
                "runtime_status": runtime.get("status"),
            },
        )
        runtime["context_recovery_event_id"] = event["event_id"]
    else:
        inbox.resolve_incidents(f"context:{task.task_id}:")
        runtime.pop("context_recovery_event_id", None)
    save_runtime(task, runtime)


def _reply_unsupported_request(ws: Any, message: dict[str, Any]) -> None:
    request_id = message.get("id")
    if request_id is None:
        return
    ws.send(
        json.dumps(
            {
                "id": request_id,
                "error": {
                    "code": -32601,
                    "message": "ACTIVE_WAIT does not support this native server request",
                },
            }
        )
    )


def _unsupported_request_event(
    inbox: EventInbox,
    task: TaskContext,
    runtime: dict[str, Any],
    message: dict[str, Any],
) -> dict[str, Any]:
    method = str(message.get("method") or "unknown")[:100]
    request_id = str(message.get("id") or "unknown")[:100]
    return _incident_event(
        inbox,
        task,
        runtime,
        incident_key=(
            f"native:{task.task_id}:{task.attempt}:"
            f"{runtime.get('turn_id')}:{method}:{request_id}"
        ),
        summary=f"Unsupported native request {method}; no blind follow-up was sent",
        details={"method": method, "request_id": request_id},
    )


def _handle_room_message(
    ws: Any,
    inbox: EventInbox,
    task: TaskContext,
    runtime: dict[str, Any],
    message: dict[str, Any],
) -> tuple[bool, dict[str, Any] | None]:
    if not isinstance(message, dict) or "method" not in message:
        return False, None
    if "id" in message:
        _reply_unsupported_request(ws, message)
        return True, _unsupported_request_event(inbox, task, runtime, message)
    if message.get("method") != "turn/completed":
        return False, None
    params = message.get("params") or {}
    if not isinstance(params, dict):
        return False, None
    completed = params.get("turn") or {}
    completed_id = completed.get("id") if isinstance(completed, dict) else None
    if (
        params.get("threadId") != runtime.get("thread_id")
        or completed_id != runtime.get("turn_id")
    ):
        inbox.reject_message(
            task_id=task.task_id,
            attempt=runtime.get("attempt"),
            thread_id=params.get("threadId"),
            turn_id=completed_id,
            reason="stale_or_mismatched_turn_completion",
            method=message.get("method"),
        )
        return False, None
    return True, None


def _active_task_ids(root: Path, requested: list[str] | None = None) -> list[str]:
    selected = set(requested or [])
    values: list[str] = []
    files = ((root / "tasks" / task_id / "runtime.json" for task_id in sorted(selected))
             if requested is not None else sorted((root / "tasks").glob("*/runtime.json")))
    for runtime_file in files:
        try:
            runtime = json.loads(runtime_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(runtime, dict):
            continue
        task_id = runtime.get("task_id")
        if requested is not None and task_id not in selected:
            continue
        if runtime.get("status") in {
            "ACCEPTED",
            "STOPPED",
            "QUEUED",
            "ADMISSION_RETRY",
            "ACCEPT_PENDING_STOP",
            "ACCEPT_PENDING_RELEASE",
            "ACCEPTED_CHECKPOINTED",
            "CLOSE_PENDING",
            "STOPPING",
            "STOP_PENDING",
            WAIT_OWNER_RELEASED_STATUS,
            ADMISSION_REQUIRED_STATUS,
        }:
            continue
        if isinstance(task_id, str) and TASK_ID_RE.match(task_id):
            values.append(task_id)
    return values


def _drain_preserved_messages(ws: Any) -> list[dict[str, Any]]:
    messages = getattr(ws, "_devroom_deferred_messages", None)
    if not isinstance(messages, list):
        return []
    setattr(ws, "_devroom_deferred_messages", [])
    return [
        message
        for message in messages
        if isinstance(message, dict)
    ]


def _process_interleaved_messages(
    inbox: EventInbox,
    task: TaskContext,
    runtime: dict[str, Any],
    messages: list[dict[str, Any]],
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    completed_turn = None
    incidents: list[dict[str, Any]] = []
    for message in messages:
        if "method" not in message:
            continue
        if "id" in message:
            incidents.append(
                _unsupported_request_event(inbox, task, runtime, message)
            )
            continue
        if message.get("method") != "turn/completed":
            continue
        params = message.get("params") or {}
        if not isinstance(params, dict):
            continue
        turn = params.get("turn") or {}
        completed_id = turn.get("id") if isinstance(turn, dict) else None
        if (
            params.get("threadId") == runtime.get("thread_id")
            and completed_id == runtime.get("turn_id")
        ):
            completed_turn = turn
        else:
            inbox.reject_message(
                task_id=task.task_id,
                attempt=runtime.get("attempt"),
                thread_id=params.get("threadId"),
                turn_id=completed_id,
                reason="stale_or_mismatched_interleaved_completion",
                method=message.get("method"),
            )
    return completed_turn, incidents


def _snapshot_task(
    ws: Any,
    inbox: EventInbox,
    task: TaskContext,
    runtime: dict[str, Any],
    on_message: Callable[[dict[str, Any]], None] | None = None,
    deferred: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    thread_value = runtime.get("thread_id")
    turn_value = runtime.get("turn_id")
    if not isinstance(thread_value, str) or not thread_value:
        event = _incident_event(
            inbox,
            task,
            runtime,
            incident_key=f"thread:{task.task_id}:{task.attempt}",
            summary="Checkpoint has no exact thread ID; resume before listening",
        )
        return [event] if _pending_health_incident(event) is not None else []
    if not isinstance(turn_value, str) or not turn_value:
        event = _incident_event(
            inbox,
            task,
            runtime,
            incident_key=f"turn:{task.task_id}:{task.attempt}",
            summary="Checkpoint has no exact turn ID; resume or dispatch before listening",
        )
        return [event] if _pending_health_incident(event) is not None else []
    thread_id = thread_value
    turn_id = turn_value
    thread_resume(
        ws,
        task,
        thread_id,
        on_message=on_message,
        deferred=deferred,
        timeout=5,
        exclude_turns=True,
    )
    response = thread_turns_list(
        ws,
        thread_id,
        limit=10,
        items_view="notLoaded",
        sort_direction="desc",
        on_message=on_message,
        deferred=deferred,
        timeout=5,
    )
    turn = find_turn_in_list(response, turn_id)
    if turn is None:
        inbox.reject_message(
            task_id=task.task_id,
            attempt=task.attempt,
            thread_id=thread_id,
            turn_id=turn_id,
            reason="mapped_turn_missing_from_snapshot",
            method="thread/turns/list",
        )
        event = _incident_event(
            inbox,
            task,
            runtime,
            incident_key=f"snapshot:{task.task_id}:{task.attempt}:{turn_id}",
            summary="Mapped turn is missing from the thread snapshot",
        )
        return [event] if _pending_health_incident(event) is not None else []
    if turn.get("status") in TERMINAL_TURN_STATUSES:
        event = _wait_for_result_event(inbox, task, runtime, turn)
        return [event] if _pending_health_incident(event) is not None else []
    return []


def _read_task_with_message_router(
    ws: Any,
    inbox: EventInbox,
    task: TaskContext,
    runtime: dict[str, Any],
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any] | None]:
    deferred: list[dict[str, Any]] = []

    def on_message(message: dict[str, Any]) -> None:
        if "method" in message and "id" in message:
            _reply_unsupported_request(ws, message)
        deferred.append(message)

    response = thread_turns_list(
        ws,
        str(runtime["thread_id"]),
        limit=10,
        items_view="notLoaded",
        sort_direction="desc",
        on_message=on_message,
        deferred=deferred,
        timeout=5,
    )
    completed_turn, incidents = _process_interleaved_messages(
        inbox,
        task,
        runtime,
        deferred,
    )
    return response, incidents, completed_turn


def _watch_guest_task_stream(
    task_id: str,
    root: Path,
    inbox: EventInbox,
    stop: threading.Event,
    wake: threading.Event,
) -> None:
    while not stop.is_set():
        try:
            task = task_context(task_id, root=root)
            runtime = load_runtime(task)
        except (OSError, RoomError):
            return
        if not guest_dispatch.is_guest_runtime(runtime):
            return
        validation = validate_result(task, runtime.get("result_baseline"))
        receipt = guest_dispatch.receipt_for_runtime(task, runtime)
        process_present = guest_dispatch.process_is_owned(
            runtime.get("pid"), runtime.get("pid_fingerprint")
        )
        receipt_finished = (
            isinstance(receipt, dict)
            and receipt.get("state")
            in {"COMPLETED", "STOPPED", "LAUNCH_FAILED", "WAIT_TIMEOUT"}
        )
        if validation.get("state") in {
            "VALID",
            "NEEDS_INPUT",
            "BLOCKED",
            "FAILED",
        } and (not process_present or receipt_finished):
            _guest_result_event(inbox, task, runtime)
            wake.set()
            return
        if receipt_finished:
            _guest_result_event(inbox, task, runtime)
            wake.set()
            return
        health = _health_event(inbox, task, runtime)
        if health is not None:
            wake.set()
            return
        stop.wait(0.25)
    return


def _watch_task_stream(
    task_id: str,
    root: Path,
    inbox: EventInbox,
    stop: threading.Event,
    wake: threading.Event,
) -> None:
    while not stop.is_set():
        try:
            task = task_context(task_id, root=root)
            runtime = load_runtime(task)
        except (OSError, RoomError):
            return
        if guest_dispatch.is_guest_runtime(runtime):
            _watch_guest_task_stream(task_id, root, inbox, stop, wake)
            return
        health_event = _health_event(inbox, task, runtime)
        if health_event is not None:
            if health_event:
                wake.set()
                return
            stop.wait(1)
            continue
        if not process_is_owned(runtime.get("pid"), runtime.get("pid_fingerprint")):
            stop.wait(1)
            continue
        if not verify_tui_exact(runtime):
            stop.wait(1)
            continue
        try:
            with _connect_session(
                task,
                runtime,
                timeout=5,
                open_timeout=3,
            ) as ws:
                deferred = _drain_preserved_messages(ws)

                def on_message(message: dict[str, Any]) -> None:
                    if "method" in message and "id" in message:
                        _reply_unsupported_request(ws, message)
                    deferred.append(message)

                events = _snapshot_task(
                    ws,
                    inbox,
                    task,
                    runtime,
                    on_message=on_message,
                    deferred=deferred,
                )
                completed_turn, interleaved_incidents = _process_interleaved_messages(
                    inbox,
                    task,
                    runtime,
                    deferred,
                )
                events.extend(
                    event
                    for event in interleaved_incidents
                    if _pending_health_incident(event) is not None
                )
                if completed_turn is not None:
                    result_event = _wait_for_result_event(
                        inbox,
                        task,
                        runtime,
                        completed_turn,
                    )
                    if _pending_health_incident(result_event) is not None:
                        events.append(result_event)
                events = list(
                    {
                        event["event_id"]: event
                        for event in events
                    }.values()
                )
                deferred.clear()
                if events:
                    wake.set()
                    return
                inbox.resolve_incidents(f"connection:{task_id}:")

                next_health = time.monotonic() + 5
                next_snapshot = time.monotonic() + 20
                while not stop.is_set():
                    try:
                        message = json.loads(ws.recv(timeout=0.5))
                    except TimeoutError:
                        message = None
                    if isinstance(message, dict):
                        try:
                            current_task = task_context(task_id, root=root)
                            current_runtime = load_runtime(current_task)
                        except (OSError, RoomError):
                            break
                        if (
                            current_task.attempt != task.attempt
                            or current_runtime.get("attempt") != runtime.get("attempt")
                            or current_runtime.get("thread_id") != runtime.get("thread_id")
                            or current_runtime.get("turn_id") != runtime.get("turn_id")
                        ):
                            if current_runtime.get("thread_id") != runtime.get("thread_id"):
                                break
                            task = current_task
                            runtime = current_runtime
                        _record_context_usage(task, runtime, message)
                        context_event_id = runtime.get("context_recovery_event_id")
                        if isinstance(context_event_id, str):
                            try:
                                context_event = inbox.get(context_event_id)
                            except EventError:
                                context_event = None
                            if (
                                context_event is not None
                                and _pending_health_incident(context_event) is not None
                            ):
                                wake.set()
                                return
                        changed, incident = _handle_room_message(
                            ws,
                            inbox,
                            task,
                            runtime,
                            message,
                        )
                        if (
                            incident is not None
                            and _pending_health_incident(incident) is not None
                        ):
                            wake.set()
                            return
                        if changed:
                            response, incidents, completed_turn = (
                                _read_task_with_message_router(
                                    ws,
                                    inbox,
                                    task,
                                    runtime,
                                )
                            )
                            if any(
                                _pending_health_incident(event) is not None
                                for event in incidents
                            ):
                                wake.set()
                                return
                            turn = find_turn_in_list(response, str(runtime["turn_id"]))
                            if completed_turn is not None:
                                turn = completed_turn
                            event = _wait_for_result_event(inbox, task, runtime, turn)
                            if _pending_health_incident(event) is not None:
                                wake.set()
                                return
                    if time.monotonic() >= next_health:
                        current_task = task_context(task_id, root=root)
                        current_runtime = load_runtime(current_task)
                        if (
                            current_task.attempt != task.attempt
                            or current_runtime.get("attempt") != runtime.get("attempt")
                            or current_runtime.get("thread_id") != runtime.get("thread_id")
                            or current_runtime.get("turn_id") != runtime.get("turn_id")
                        ):
                            break
                        health_event = _health_event(inbox, current_task, current_runtime)
                        if health_event is not None:
                            if health_event:
                                wake.set()
                                return
                            break
                        next_health = time.monotonic() + 5
                    if time.monotonic() >= next_snapshot:
                        response, incidents, completed_turn = (
                            _read_task_with_message_router(
                                ws,
                                inbox,
                                task,
                                runtime,
                            )
                        )
                        if any(
                            _pending_health_incident(event) is not None
                            for event in incidents
                        ):
                            wake.set()
                            return
                        turn = find_turn_in_list(response, str(runtime["turn_id"]))
                        if completed_turn is not None:
                            turn = completed_turn
                        if isinstance(turn, dict) and turn.get("status") in TERMINAL_TURN_STATUSES:
                            event = _wait_for_result_event(inbox, task, runtime, turn)
                            if _pending_health_incident(event) is not None:
                                wake.set()
                                return
                        next_snapshot = time.monotonic() + 20
        except (OSError, RoomError, TimeoutError, ConnectionClosed):
            incident = None
            try:
                current_task = task_context(task_id, root=root)
                current_runtime = load_runtime(current_task)
                incident = _incident_event(
                    inbox,
                    current_task,
                    current_runtime,
                    incident_key=(
                        f"connection:{task_id}:{current_task.attempt}:"
                        f"{current_runtime.get('pid')}"
                    ),
                    summary="Worker event connection was lost; resume before new work",
                )
            except (OSError, RoomError):
                pass
            if incident is not None and _pending_health_incident(incident) is not None:
                wake.set()
                return
            stop.wait(1)
        time.sleep(0.2)


def _watch_task_guard(
    task_id: str,
    root: Path,
    inbox: EventInbox,
    stop: threading.Event,
    wake: threading.Event,
) -> None:
    try:
        _watch_task_stream(task_id, root, inbox, stop, wake)
    except Exception as exc:
        incident = None
        try:
            task = task_context(task_id, root=root)
            runtime = load_runtime(task)
            incident = _incident_event(
                inbox,
                task,
                runtime,
                incident_key=(
                    f"watch-crash:{task_id}:{task.attempt}:{type(exc).__name__}"
                ),
                summary=(
                    "Active-wait stream stopped unexpectedly; reconcile the checkpoint "
                    f"({type(exc).__name__})"
                ),
            )
        except (OSError, RoomError):
            pass
        if incident is not None and _pending_health_incident(incident) is not None:
            wake.set()


def _event_stale_reason(
    inbox: EventInbox,
    event: dict[str, Any],
    root: Path,
) -> str | None:
    task_id = event.get("task_id")
    if not isinstance(task_id, str) or not TASK_ID_RE.match(task_id):
        return "invalid_event_task_id"
    try:
        task = task_context(task_id, root=root)
        runtime = load_runtime(task)
    except (OSError, RoomError):
        return "task_or_checkpoint_missing"
    if event["type"] == "ADMISSION_BLOCKED":
        if (event["attempt"] == task.attempt and runtime.get("scheduler_state") == "BLOCKED"
                and event.get("identity_key") == hashlib.sha256(runtime["queue_reason"].encode()).hexdigest()):
            return None
        return "admission_blocker_reconciled"
    if event.get("worker_id") != task.worker_id:
        return "worker_identity_mismatch"
    if guest_dispatch.is_guest_runtime(runtime):
        if event.get("attempt") != task.attempt or event.get("attempt") != runtime.get("attempt"):
            return "guest_attempt_mismatch"
        if event.get("type") == "RUNTIME_PROBLEM":
            return None
        if event.get("result_sha256"):
            if result_signature(task.result_path).get("sha256") != event.get(
                "result_sha256"
            ):
                return "guest_result_signature_superseded"
            validation = validate_result(task, runtime.get("result_baseline"))
            if event.get("type") == "NEEDS_INPUT":
                return (
                    None
                    if validation.get("state") == "NEEDS_INPUT"
                    and (event.get("question") or {}).get("question_id")
                    == (validation.get("result") or {}).get("question_id")
                    else "guest_needs_input_superseded"
                )
            return None
        return "guest_result_signature_missing"

    if event.get("type") == "RUNTIME_PROBLEM":
        identity_key = str(event.get("identity_key") or "")
        if identity_key.startswith(f"lifecycle:{task.task_id}:"):
            if (
                event.get("attempt") == task.attempt
                and runtime.get("status") in LIFECYCLE_PENDING_STATUSES
            ):
                return None
            return "lifecycle_incident_reconciled"
        if runtime.get("completion_status") or runtime.get("status") in (
            LIFECYCLE_PENDING_STATUSES
            | {
                "STOPPING",
                "ACCEPTED_CHECKPOINTED",
                WAIT_OWNER_RELEASED_STATUS,
                ADMISSION_REQUIRED_STATUS,
            }
        ):
            return "worker_execution_finalized"
        if identity_key.startswith(f"context:{task.task_id}:"):
            if (
                event.get("attempt") == task.attempt
                and runtime.get("context_recovery_event_id")
                == event.get("event_id")
            ):
                return None
            return "context_incident_reconciled"
        if identity_key.startswith(f"turn-send:{task.task_id}:"):
            if (
                event.get("attempt") == task.attempt
                and runtime.get("status") == "TURN_SEND_UNKNOWN"
            ):
                return None
            return "turn_send_incident_reconciled"
        if identity_key.startswith("attempt:"):
            current_prefix = (
                f"attempt:{task.task_id}:{task.attempt}:{runtime.get('attempt')}:g"
            )
            same_task_mapping = (
                event.get("attempt") == task.attempt
                and identity_key.startswith(current_prefix)
                and event.get("thread_id") == runtime.get("thread_id")
                and event.get("turn_id") == runtime.get("turn_id")
            )
            if same_task_mapping:
                return None
            return "attempt_incident_reconciled"

    exact_identity = (
        event.get("attempt") == task.attempt
        and event.get("attempt") == runtime.get("attempt")
        and event.get("thread_id") == runtime.get("thread_id")
        and event.get("turn_id") == runtime.get("turn_id")
    )
    if event.get("type") == "NEEDS_INPUT":
        if exact_identity:
            validation = validate_result(task, runtime.get("result_baseline"))
            signature = validation.get("signature") or {}
            if (
                validation.get("state") == "NEEDS_INPUT"
                and event.get("result_sha256") == signature.get("sha256")
                and (event.get("question") or {}).get("question_id")
                == (validation.get("result") or {}).get("question_id")
            ):
                return None
            return "needs_input_result_superseded"
        followup = task.data.get("followup") or {}
        source = followup.get("source") or {}
        decision = inbox.decision(str(event.get("event_id")))
        if (
            isinstance(event.get("attempt"), int)
            and task.attempt == event["attempt"] + 1
            and source.get("event_id") == event.get("event_id")
            and source.get("question_id")
            == (event.get("question") or {}).get("question_id")
            and source.get("base_attempt") == event.get("attempt")
            and event.get("thread_id") == runtime.get("thread_id")
            and inbox.answer_path(str(event.get("event_id"))).is_file()
            and decision.get("decision") == "ANSWERED"
        ):
            return None
        return "needs_input_attempt_or_turn_mismatch"

    if not exact_identity:
        return "attempt_thread_or_turn_mismatch"
    if event.get("type") == "RUNTIME_PROBLEM":
        identity_key = str(event.get("identity_key") or "")
        if identity_key.startswith("server:") and process_is_owned(
            runtime.get("pid"),
            runtime.get("pid_fingerprint"),
        ):
            return "server_incident_recovered"
        if identity_key.startswith("tui:") and verify_tui_exact(runtime):
            return "tui_incident_recovered"
        return None
    if event.get("result_sha256"):
        signature = result_signature(task.result_path)
        if signature.get("sha256") != event.get("result_sha256"):
            return "result_signature_superseded"
    return None


def _reconcile_pending_events(
    inbox: EventInbox,
    root: Path,
    task_ids: list[str] | None = None,
) -> list[dict[str, Any]]:
    selected = set(task_ids or [])
    valid: list[dict[str, Any]] = []
    for event in inbox.pending():
        task_id = event.get("task_id")
        if task_ids is not None and task_id not in selected:
            continue
        reason = _event_stale_reason(inbox, event, root)
        if reason is None:
            valid.append(event)
            continue
        if reason == "server_incident_recovered":
            inbox.resolve_incidents(f"server:{task_id}:")
            continue
        if reason == "tui_incident_recovered":
            inbox.resolve_incidents(f"tui:{task_id}:")
            continue
        if reason == "attempt_incident_reconciled":
            inbox.resolve_incidents(f"attempt:{task_id}:")
            continue
        inbox.retire(
            str(event["event_id"]),
            reason,
            details={
                "task_id": task_id,
                "attempt": event.get("attempt"),
                "thread_id": event.get("thread_id"),
                "turn_id": event.get("turn_id"),
            },
        )
    return valid


def _publish_worker_notice(registry, boss, event):
    status = event["type"]
    summary, next_action = {
        "READY_FOR_REVIEW": ("Worker đã gửi kết quả để BOSS review.", ""),
        "NEEDS_INPUT": ("Worker cần BOSS trả lời một câu hỏi để tiếp tục.",
                        "BOSS sẽ hỏi bạn nếu cần quyết định."),
        "BLOCKED": ("Worker gặp trở ngại khi thực hiện task.",
                    "BOSS kiểm tra kết quả và xác định cách tiếp tục."),
        "FAILED": ("Worker chưa hoàn thành task.", "BOSS kiểm tra nguyên nhân."),
        "RUNTIME_PROBLEM": ("Phiên Worker cần được kiểm tra.", "BOSS kiểm tra phiên."),
    }.get(event["type"], (None, None))
    category = "INCIDENT" if status == "RUNTIME_PROBLEM" else status
    if summary is None:
        return
    from devroom_boss import event_id
    from devroom_events import _read_json

    # One worker transition survives handoffs. Recognize pre-migration keys
    # without changing the underlying inbox, decision or delivery receipts.
    project = boss["project_id"]
    directory = registry.notices(project)
    key = event["event_id"]
    if (directory / f"{event_id(project, 'once', category, key)}.json").is_file():
        return
    for generation in range(boss["generation"], 0, -1):
        legacy = event_id(project, str(generation), category, key)
        if (directory / f"{legacy}.json").is_file():
            return
    if not TASK_ID_RE.fullmatch(event["task_id"]):
        return
    runtime = _read_json(registry.root / "tasks" / event["task_id"] / "runtime.json", {})
    if runtime and (runtime.get("completion_status") or runtime.get("attempt") != event["attempt"]):
        return
    identity = str(event.get("identity_key") or "")
    if status == "RUNTIME_PROBLEM" and identity.startswith("lifecycle:"):
        summary = "Đối soát vòng đời Worker."
        next_action = "BOSS kiểm tra biên nhận process, cleanup và trạng thái Terminal."
    elif status == "RUNTIME_PROBLEM" and identity.startswith(("server:", "connection:")):
        summary = "Kết nối App Server bị gián đoạn."
        next_action = "BOSS đối soát kết nối và turn của attempt trước khi tiếp tục."
    elif status == "FAILED" and event.get("summary") == "Worker turn ended without a usable result":
        summary = "Turn đã kết thúc và chưa có kết quả hợp lệ."
        next_action = "BOSS đối chiếu result.json và biên nhận của attempt."
    summary = f"{event['task_id']} #{event['attempt']} · {summary}"
    registry.notice(boss, category, summary, key=key, once=True,
                    task_id=event["task_id"], remaining=next_action,
                    worker_origin={"event_id": key, "attempt": event["attempt"],
                                   "timestamp": event.get("timestamp")})


def watch_room(
    *,
    timeout: float = 900,
    task_ids: list[str] | None = None,
    root: Path = ROOT,
    registry=None,
    boss: dict | None = None,
) -> tuple[dict[str, Any] | None, str]:
    if timeout <= 0:
        raise RoomError("watch timeout must be positive")
    root = root.resolve(strict=False)
    inbox = _event_inbox(root)
    owner_inbox = registry.inbox(boss["project_id"]) if boss else None

    def pending():
        if owner_inbox:
            with registry.lock(f"project-{boss['project_id']}", exclusive=False):
                current = registry.binding(boss["thread_id"])
                if not current or any(current[field] != boss[field] for field in ("generation", "project_id")):
                    raise EventError("Project ownership changed")
                from devroom_native_wake import filter_owner_events

                owner = filter_owner_events(root, current, owner_inbox.pending())
                if owner:
                    return registry.deliver(current, owner[0])
        events = _reconcile_pending_events(inbox, root, task_ids)
        if events:
            event = inbox.mark_delivered(str(events[0]["event_id"]))
            if boss:
                _publish_worker_notice(registry, boss, event)
            return event
        return None

    from devroom_scheduler import enabled, running, start

    background = enabled(root)
    if background:
        start(root)

    def drain():
        if background:
            if not running(root):
                start(root)
        elif not boss or registry.binding(boss["thread_id"])["status"] != "PAUSED":
            with contextlib.suppress(RoomError, AdmissionError):
                drain_admission(root=root, task_ids=task_ids)

    with ListenerLease(owner_inbox or inbox):
        if owner_inbox:
            from devroom_boss import write_wait_receipt
            receipt_options = {"background": True} if background else {}
            wait_receipt = write_wait_receipt(owner_inbox, dict(boss, files_ready=True), **receipt_options)
        else:
            wait_receipt = None
        deadline = time.monotonic() + timeout
        stop = threading.Event()
        wake = threading.Event()
        threads: dict[str, threading.Thread] = {}
        next_drain = time.monotonic() + 2
        try:
            drain()
            while True:
                event = pending()
                if event is not None:
                    return event, "EVENT"
                if time.monotonic() >= next_drain:
                    drain()
                    next_drain = time.monotonic() + 2
                if _lifecycle_pending_events(inbox, root, task_ids):
                    event = pending()
                    if event is not None:
                        return event, "EVENT"
                for task_id in ([] if background else _active_task_ids(root, task_ids)):
                    thread = threads.get(task_id)
                    if thread is not None and thread.is_alive():
                        continue
                    thread = threading.Thread(
                        target=_watch_task_guard,
                        args=(task_id, root, inbox, stop, wake),
                        name=f"devroom-watch-{task_id}",
                        daemon=True,
                    )
                    thread.start()
                    threads[task_id] = thread
                if time.monotonic() >= deadline:
                    return None, "WAIT_EXPIRED"
                wake.wait(timeout=min(0.5, max(0.0, deadline - time.monotonic())))
                wake.clear()
        finally:
            stop.set()
            for thread in threads.values():
                thread.join()
            if wait_receipt:
                wait_receipt.unlink(missing_ok=True)


def _event_question_matches(
    event: dict[str, Any],
    task: TaskContext,
    runtime: dict[str, Any],
    validation: dict[str, Any],
) -> bool:
    question = event.get("question") or {}
    result = validation.get("result") or {}
    signature = validation.get("signature") or {}
    return bool(
        event.get("type") == "NEEDS_INPUT"
        and event.get("task_id") == task.task_id
        and event.get("attempt") == task.attempt
        and event.get("thread_id") == runtime.get("thread_id")
        and event.get("turn_id") == runtime.get("turn_id")
        and validation.get("state") == "NEEDS_INPUT"
        and question.get("question_id") == result.get("question_id")
        and event.get("result_sha256") == signature.get("sha256")
    )


def _event_client_user_message_id(event: dict[str, Any], attempt: int) -> str:
    return f"devroom-event-{str(event['event_id'])[:24]}-a{attempt}"


def _turn_user_messages(turn: dict[str, Any]) -> list[dict[str, Any]]:
    items = turn.get("items") or []
    if not isinstance(items, list):
        return []
    return [
        item
        for item in items
        if isinstance(item, dict) and item.get("type") == "userMessage"
    ]


def _turn_followup_matches(
    turn: dict[str, Any],
    expected_prompt: str,
    expected_client_id: str,
) -> bool:
    expected_hash = hashlib.sha256(expected_prompt.encode("utf-8")).hexdigest()
    for message in _turn_user_messages(turn):
        if message.get("clientId") == expected_client_id:
            return True
        content = message.get("content") or []
        if not isinstance(content, list):
            continue
        text_parts = [
            item.get("text") or ""
            for item in content
            if isinstance(item, dict)
            and item.get("type") in {"text", "input_text"}
            and isinstance(item.get("text"), str)
        ]
        if text_parts and hashlib.sha256(
            "".join(text_parts).encode("utf-8")
        ).hexdigest() == expected_hash:
            return True
    return False


def _turn_user_message_prompt_sha256(turn: dict[str, Any]) -> str | None:
    hashes: list[str] = []
    for message in _turn_user_messages(turn):
        content = message.get("content") or []
        if not isinstance(content, list):
            continue
        text_parts = [
            item.get("text") or ""
            for item in content
            if isinstance(item, dict)
            and item.get("type") in {"text", "input_text"}
            and isinstance(item.get("text"), str)
        ]
        if text_parts:
            hashes.append(
                hashlib.sha256("".join(text_parts).encode("utf-8")).hexdigest()
            )
    return hashes[0] if len(hashes) == 1 else None


def _select_followup_turn(
    turns_response: dict[str, Any],
    base_turn_id: str,
    expected_prompt: str,
    expected_client_id: str,
) -> dict[str, Any] | None:
    turns = turns_response.get("data") or []
    if not isinstance(turns, list):
        raise RoomError("thread/turns/list returned invalid turn data")
    base_index = next(
        (
            index
            for index, turn in enumerate(turns)
            if isinstance(turn, dict) and turn.get("id") == base_turn_id
        ),
        None,
    )
    if base_index is None:
        raise RoomError("Base turn is outside the bounded recovery snapshot")
    newer = [
        turn
        for turn in turns[:base_index]
        if isinstance(turn, dict) and isinstance(turn.get("id"), str)
    ]
    matches = [
        turn
        for turn in newer
        if _turn_followup_matches(turn, expected_prompt, expected_client_id)
    ]
    if len(matches) > 1:
        raise RoomError("Recovery found multiple event-correlated follow-up turns")
    if not matches:
        if newer:
            raise RoomError(
                "Recovery found unrelated successor turns; refusing to choose one"
            )
        return None
    match = matches[0]
    if newer[0].get("id") != match.get("id"):
        raise RoomError(
            "Recovery follow-up is not the latest turn; refusing to roll back"
        )
    return match


def _record_followup_runtime(
    runtime: dict[str, Any],
    new_task: TaskContext,
    event: dict[str, Any],
    *,
    state: str,
) -> None:
    history = runtime.get("attempt_history")
    if not isinstance(history, list):
        history = []
    prompt = _workspace_prompt(new_task, followup=True)
    client_user_message_id = _event_client_user_message_id(event, new_task.attempt)
    runtime.update(
        {
            "attempt": new_task.attempt,
            "previous_attempt": int(event["attempt"]),
            "attempt_history": history,
            "status": state,
            "result_baseline": result_signature(new_task.result_path),
            "event_followup": {
                "event_id": event["event_id"],
                "question_id": (event.get("question") or {}).get("question_id"),
                "base_attempt": event["attempt"],
                "attempt": new_task.attempt,
                "thread_id": event["thread_id"],
                "base_turn_id": event["turn_id"],
                "client_user_message_id": client_user_message_id,
                "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
                "state": state,
            },
        }
    )
    runtime.pop("error", None)


def _finalize_preserved_base_result(task: TaskContext, event: dict[str, Any]) -> None:
    if not task.result_path.exists():
        return
    base_attempt = event.get("attempt")
    if not isinstance(base_attempt, int):
        raise RoomError("Cannot reconcile preserved base result without an attempt")
    archived_result = (
        task.task_dir / "attempts" / str(base_attempt) / "result.json"
    )
    if (
        not archived_result.is_file()
        or sha256_file(archived_result) != sha256_file(task.result_path)
    ):
        raise RoomError("Preserved base result does not match its attempt archive")
    task.result_path.unlink()


def _apply_needs_input_answer(
    event_id: str,
    *,
    root: Path = ROOT,
    lock_held: bool = False,
) -> dict[str, Any]:
    inbox = _event_inbox(root)
    event = inbox.get(event_id)
    if (event.get("delivery") or {}).get("state") == "acknowledged":
        task = task_context(str(event.get("task_id")), root=root)
        return load_runtime(task)
    if (event.get("delivery") or {}).get("state") == "retired":
        raise RoomError("Retired or cancelled event cannot be answered")
    answer_path = inbox.answer_path(event_id)
    if not answer_path.is_file():
        raise RoomError("No durable BOSS answer exists for this event")
    task = task_context(str(event.get("task_id")), root=root)
    lock_context = contextlib.nullcontext() if lock_held else attempt_lock(task.task_dir)
    with lock_context:
        task = task_context(str(event.get("task_id")), root=root)
        runtime = load_runtime(task)
        _assert_worker_can_run(task, runtime)
        event = inbox.get(event_id)
        event_attempt = event.get("attempt")
        event_followup = runtime.get("event_followup") or {}
        exact_answer_recovery = bool(
            isinstance(event_attempt, int)
            and task.attempt == event_attempt + 1
            and isinstance(event_followup, dict)
            and event_followup.get("event_id") == event_id
            and isinstance(event_followup.get("client_user_message_id"), str)
        )
        if not exact_answer_recovery:
            _assert_turn_send_reconciled(runtime)
        if (event.get("delivery") or {}).get("state") == "acknowledged":
            return runtime
        if (event.get("delivery") or {}).get("state") == "retired":
            raise RoomError("Retired or cancelled event cannot be answered")
        base_attempt = event.get("attempt")
        if not isinstance(base_attempt, int):
            raise RoomError("Event has no valid attempt")
        source = {
            "event_id": event_id,
            "question_id": (event.get("question") or {}).get("question_id"),
            "base_attempt": base_attempt,
        }
        recovering = task.attempt == base_attempt + 1
        if task.attempt != base_attempt and not recovering:
            inbox.reject_message(
                task_id=task.task_id,
                attempt=task.attempt,
                thread_id=runtime.get("thread_id"),
                turn_id=runtime.get("turn_id"),
                reason="answer_targets_stale_attempt",
                method="events/answer",
            )
            raise RoomError("Answer event does not target the current task attempt")
        if recovering:
            followup_data = task.data.get("followup") or {}
            followup_source = followup_data.get("source") or {}
            if (
                followup_source.get("event_id") != event_id
                or followup_source.get("question_id")
                != (event.get("question") or {}).get("question_id")
                or followup_source.get("base_attempt") != base_attempt
                or inbox.decision(event_id).get("decision") != "ANSWERED"
            ):
                raise RoomError("Newer attempt was not created from this question event")
        if runtime.get("thread_id") != event.get("thread_id"):
            raise RoomError("Answer event thread does not match the checkpoint")
        if (
            runtime.get("turn_id") != event.get("turn_id")
            and (not recovering or runtime.get("attempt") == base_attempt)
        ):
            raise RoomError("Answer event turn does not match the checkpoint")

        wait_owner_release = runtime.get("wait_owner_release")
        if (
            isinstance(wait_owner_release, dict)
            and wait_owner_release.get("state") == "RELEASED"
            and wait_owner_release.get("event_id") == event_id
        ):
            validation = validate_result(task, runtime.get("result_baseline"))
            if not _event_question_matches(event, task, runtime, validation):
                inbox.reject_message(
                    task_id=task.task_id,
                    attempt=task.attempt,
                    thread_id=runtime.get("thread_id"),
                    turn_id=runtime.get("turn_id"),
                    reason="released_question_event_mismatch",
                    method="events/answer",
                )
                raise RoomError(
                    "Released Owner question no longer matches its checkpoint"
                )
            if recovering:
                return runtime
            new_task = _suspend_previous_attempt(
                task,
                answer_path,
                source=source,
            )
            _record_followup_runtime(
                runtime,
                new_task,
                event,
                state=ADMISSION_REQUIRED_STATUS,
            )
            runtime["wait_owner_continuation"] = {
                "schema_version": 1,
                "state": "DISPATCH_REQUIRED",
                "event_id": event_id,
                "question_id": (event.get("question") or {}).get("question_id"),
                "base_attempt": base_attempt,
                "attempt": new_task.attempt,
                "thread_id": event.get("thread_id"),
                "base_turn_id": event.get("turn_id"),
                "released_reservation_id": wait_owner_release.get(
                    "reservation_id"
                ),
                "required_command_argv": [
                    "scripts/devroom.py",
                    "dispatch",
                    str(new_task.path),
                ],
            }
            save_runtime(new_task, runtime)
            return runtime

        _require_active_reservation(task, runtime)

        if runtime.get("credential_binding") is not None or runtime.get(
            "controller_mode"
        ) == "admission":
            runtime = _verify_runtime_credential(task, runtime)
        worker_home = _materialize_bound_worker_home(task, runtime)
        if not recovering:
            runtime = _ensure_session(task, worker_home, runtime)
            thread_state = _thread_status(task, runtime)
            if thread_state.get("state") not in TERMINAL_TURN_STATUSES:
                raise RoomError("Current turn has not ended; do not send a follow-up")
            validation = validate_result(task, runtime.get("result_baseline"))
            if not _event_question_matches(event, task, runtime, validation):
                inbox.reject_message(
                    task_id=task.task_id,
                    attempt=task.attempt,
                    thread_id=runtime.get("thread_id"),
                    turn_id=runtime.get("turn_id"),
                    reason="stale_or_mismatched_question_event",
                    method="events/answer",
                )
                raise RoomError("Question event is stale or no longer matches the result")
            new_task = _suspend_previous_attempt(
                task,
                answer_path,
                source=source,
            )
            _record_followup_runtime(runtime, new_task, event, state="PACKET_UPDATED")
            save_runtime(new_task, runtime)
        else:
            new_task = task
            if runtime.get("attempt") == base_attempt:
                _finalize_preserved_base_result(new_task, event)
                _record_followup_runtime(runtime, new_task, event, state="PACKET_UPDATED")
                save_runtime(new_task, runtime)
            elif runtime.get("attempt") != new_task.attempt:
                raise RoomError("Recovered follow-up runtime attempt is invalid")
            event_followup = runtime.get("event_followup") or {}
            expected_prompt = _workspace_prompt(new_task, followup=True)
            expected_client_id = _event_client_user_message_id(
                event,
                new_task.attempt,
            )
            if (
                event_followup.get("event_id") != event_id
                or event_followup.get("client_user_message_id")
                != expected_client_id
                or event_followup.get("prompt_sha256")
                != hashlib.sha256(expected_prompt.encode("utf-8")).hexdigest()
            ):
                raise RoomError(
                    "Recovery checkpoint lacks exact event follow-up identity"
                )

        worker_home = _materialize_bound_worker_home(new_task, runtime)
        runtime = _ensure_session(new_task, worker_home, runtime)
        expected_prompt = _workspace_prompt(new_task, followup=True)
        expected_client_id = _event_client_user_message_id(event, new_task.attempt)
        with _connect_session(new_task, runtime) as ws:
            deferred: list[dict[str, Any]] = []

            def on_message(message: dict[str, Any]) -> None:
                if "method" in message and "id" in message:
                    _reply_unsupported_request(ws, message)
                deferred.append(message)

            thread_resume(
                ws,
                new_task,
                str(runtime["thread_id"]),
                on_message=on_message,
                deferred=deferred,
                timeout=5,
                exclude_turns=True,
            )
            response = thread_turns_list(
                ws,
                str(runtime["thread_id"]),
                limit=20,
                items_view="full",
                sort_direction="desc",
                on_message=on_message,
                deferred=deferred,
                timeout=5,
            )
            followup_turn = _select_followup_turn(
                response,
                str(event["turn_id"]),
                expected_prompt,
                expected_client_id,
            )
            for message in deferred:
                if "method" in message and "id" in message:
                    _unsupported_request_event(inbox, new_task, runtime, message)
            if followup_turn is None:
                event_followup = runtime.setdefault("event_followup", {})
                event_followup["state"] = "TURN_SEND_PENDING"
                _persist_turn_send_pending(
                    new_task,
                    runtime,
                    purpose="event-answer",
                    prompt=expected_prompt,
                    client_user_message_id=expected_client_id,
                )
                try:
                    followup_turn = turn_start(
                        ws,
                        str(runtime["thread_id"]),
                        expected_prompt,
                        client_user_message_id=expected_client_id,
                        task=new_task,
                    )
                except Exception as exc:
                    event_followup["state"] = "TURN_SEND_UNKNOWN"
                    runtime["error"] = {
                        "type": type(exc).__name__,
                        "message": str(exc)[:500],
                    }
                    _persist_turn_send_unknown(
                        new_task,
                        runtime,
                        reason="native_turn_start_error",
                    )
                    raise
            _mark_turn_send_ack(runtime, followup_turn["id"])
            event_followup = runtime.setdefault("event_followup", {})
            event_followup.update(
                {
                    "state": "ACK",
                    "turn_id": runtime["turn_id"],
                }
            )
            save_runtime(new_task, runtime)
            inbox.acknowledge(
                event_id,
                "ANSWERED_AND_FOLLOWED_UP",
                details={
                    "base_attempt": base_attempt,
                    "attempt": new_task.attempt,
                    "thread_id": runtime["thread_id"],
                    "turn_id": runtime["turn_id"],
                },
            )
            return runtime


def answer_needs_input(
    event_id: str,
    answer_file: str | Path,
    *,
    root: Path = ROOT,
) -> dict[str, Any]:
    root = root.resolve(strict=False)
    inbox = _event_inbox(root)
    event = inbox.get(event_id)
    if (event.get("delivery") or {}).get("state") == "acknowledged":
        task = task_context(str(event.get("task_id")), root=root)
        return load_runtime(task)
    if (event.get("delivery") or {}).get("state") == "retired":
        raise RoomError("Retired or cancelled event cannot be answered")
    if event.get("type") != "NEEDS_INPUT":
        raise RoomError("The selected event is not NEEDS_INPUT")
    task = task_context(str(event.get("task_id")), root=root)
    with attempt_lock(task.task_dir):
        event = inbox.get(event_id)
        if (event.get("delivery") or {}).get("state") == "acknowledged":
            return load_runtime(task_context(str(event.get("task_id")), root=root))
        if (event.get("delivery") or {}).get("state") == "retired":
            raise RoomError("Retired or cancelled event cannot be answered")
        stale_reason = _event_stale_reason(inbox, event, root)
        if stale_reason is not None:
            inbox.retire(
                event_id,
                stale_reason,
                details={"operation": "answer_preflight"},
            )
            raise RoomError(f"Question event is stale or mismatched: {stale_reason}")
        answer_path = _absolute(answer_file, root)
        if not _path_within(answer_path, root) or not answer_path.is_file():
            raise RoomError("Answer file must be an existing file inside the room root")
        if answer_path.name == "key.txt" or answer_path.name == "auth.json":
            raise RoomError("Credential files cannot be used as an answer")
        if answer_path.stat().st_size > 1024 * 1024:
            raise RoomError("Answer file is too large")
        answer = answer_path.read_text(encoding="utf-8")
        inbox.save_answer(event_id, answer)
        inbox.record_decision(
            event_id,
            "ANSWERED",
            details={
                "answer_sha256": hashlib.sha256(answer.encode("utf-8")).hexdigest()
            },
        )
        return _apply_needs_input_answer(
            event_id,
            root=root,
            lock_held=True,
        )


def cancel_needs_input(
    event_id: str,
    reason: str,
    *,
    root: Path = ROOT,
) -> dict[str, Any]:
    root = root.resolve(strict=False)
    inbox = _event_inbox(root)
    event = inbox.get(event_id)
    if event.get("type") != "NEEDS_INPUT":
        raise RoomError("Only NEEDS_INPUT can be cancelled explicitly")
    state = (event.get("delivery") or {}).get("state")
    if state in {"acknowledged", "retired"}:
        return event
    task = task_context(str(event.get("task_id")), root=root)
    with attempt_lock(task.task_dir):
        task = task_context(str(event.get("task_id")), root=root)
        event = inbox.get(event_id)
        state = (event.get("delivery") or {}).get("state")
        if state in {"acknowledged", "retired"}:
            return event
        runtime = load_runtime(task)
        if event.get("worker_id") != task.worker_id or event.get(
            "thread_id"
        ) != runtime.get("thread_id"):
            inbox.retire(
                event_id,
                "cancellation_target_mismatch",
                details={"operation": "events/cancel"},
            )
            raise RoomError("Cancellation target does not match the current worker/thread")
        if (
            event.get("attempt") != task.attempt
            or runtime.get("attempt") != task.attempt
            or event.get("turn_id") != runtime.get("turn_id")
        ):
            inbox.retire(
                event_id,
                "cancellation_targets_stale_attempt",
                details={"operation": "events/cancel"},
            )
            raise RoomError("Cancellation target does not match the current attempt/turn")
        inbox.record_cancellation(event_id, reason)
        runtime["cancelled_event_id"] = event_id
        save_runtime(task, runtime)
        runtime = _stop_task_locked(task, runtime)
        cancelled = inbox.retire(
            event_id,
            "explicit_boss_cancellation",
            details={"reason": reason[:300], "runtime_status": runtime["status"]},
        )
    if runtime.get("completion_status") == "STOPPED":
        drain_admission(root=task.root, project_ids={task.project_id})
    return cancelled


def acknowledge_event(
    event_id: str,
    decision: str,
    *,
    root: Path = ROOT,
) -> dict[str, Any]:
    root = root.resolve(strict=False)
    inbox = _event_inbox(root)
    event = inbox.get(event_id)
    if (event.get("delivery") or {}).get("state") == "acknowledged":
        return event
    if (event.get("delivery") or {}).get("state") == "retired":
        return event
    if event.get("type") == "NEEDS_INPUT":
        raise RoomError(
            "NEEDS_INPUT ACK is owned by answer; use cancel for explicit cancellation"
        )
    stale_reason = _event_stale_reason(inbox, event, root)
    if stale_reason is not None:
        inbox.retire(
            event_id,
            stale_reason,
            details={"operation": "events/ack"},
        )
        raise RoomError(f"Event is no longer actionable: {stale_reason}")
    if event["type"] == "ADMISSION_BLOCKED":
        return inbox.acknowledge(event_id, decision)
    task = task_context(str(event.get("task_id")), root=root)
    runtime = load_runtime(task)
    if (
        event.get("attempt") != task.attempt
        or event.get("thread_id") != runtime.get("thread_id")
        or event.get("turn_id") != runtime.get("turn_id")
    ):
        inbox.reject_message(
            task_id=task.task_id,
            attempt=task.attempt,
            thread_id=runtime.get("thread_id"),
            turn_id=runtime.get("turn_id"),
            reason="ack_targets_stale_event",
            method="events/ack",
        )
        raise RoomError("Event does not match the current task/attempt/thread/turn")
    return inbox.acknowledge(event_id, decision)


def _format_event_line(event: dict[str, Any]) -> str:
    question = event.get("question") or {}
    question_suffix = (
        f" question={question.get('question_id')}"
        if isinstance(question, dict) and question.get("question_id")
        else ""
    )
    return (
        f"EVENT {event['event_id']} type={event['type']} "
        f"task={event['task_id']} attempt={event['attempt']}"
        f"{question_suffix} summary={event['summary']}"
    )


def _observe_process(
    pid: Any,
    fingerprint: Any,
) -> tuple[dict[str, Any] | None, bool]:
    if (
        not isinstance(pid, int)
        or pid <= 1
        or not isinstance(fingerprint, str)
        or not fingerprint
    ):
        return None, False
    try:
        completed = subprocess.run(
            ["/bin/ps", "-ww", "-p", str(pid), "-o", "state=,lstart=,command="],
            env=ps_environment(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None, False
    current = completed.stdout.strip()
    if completed.returncode == 0 and current:
        state, _, observed = current.partition(" ")
        if state.startswith("Z"):
            return None, True
        return {"pid": pid, "fingerprint": observed.strip()}, bool(observed.strip())
    if completed.returncode in {0, 1} and not current:
        return None, True
    return None, False


def _process_exit_receipt(
    runtime: dict[str, Any], processes: set[str] | None = None,
) -> dict[str, Any]:
    if guest_dispatch.is_guest_runtime(runtime):
        if processes is not None and "server" not in processes:
            return {"probe_complete": True, "stopped": True, "processes": []}
        pid = runtime.get("pid")
        fingerprint = runtime.get("pid_fingerprint")
        if pid is None and fingerprint is None:
            return {"probe_complete": True, "stopped": True, "processes": []}
        present = guest_dispatch.process_is_owned(pid, fingerprint)
        return {
            "probe_complete": True,
            "stopped": not present,
            "processes": [
                {
                    "process": "guest_supervisor",
                    "pid": pid,
                    "fingerprint": fingerprint,
                    "state": "PRESENT" if present else "EXITED",
                    "owned": present,
                    "exited": not present,
                    "probe_complete": True,
                }
            ],
        }
    results: list[dict[str, Any]] = []
    complete = True
    stopped = True
    for label, pid_key, fingerprint_key in (
        ("server", "pid", "pid_fingerprint"),
        ("tui", "tui_pid", "tui_pid_fingerprint"),
        ("tui_supervisor", "tui_supervisor_pid", "tui_supervisor_pid_fingerprint"),
    ):
        if processes is not None and label not in processes:
            continue
        pid = runtime.get(pid_key)
        fingerprint = runtime.get(fingerprint_key)
        if pid is None and fingerprint is None:
            if label != "server" and runtime.get("tui_terminal_receipt"):
                stopped = complete = False
            continue
        current, probe_complete = _observe_process(pid, fingerprint)
        complete = complete and probe_complete
        if probe_complete and isinstance(pid, int) and isinstance(fingerprint, str):
            state = lifecycle.process_ownership_state(
                {"pid": pid, "fingerprint": fingerprint},
                current,
                probe_complete=True,
            )
        else:
            state = {
                "recorded_pid": pid,
                "recorded_fingerprint": fingerprint,
                "state": "UNKNOWN",
                "owned": False,
                "exited": False,
            }
        stopped = stopped and state["state"] in {"EXITED", "PID_REUSED"}
        results.append({"process": label, **state, "probe_complete": probe_complete})
    transport = devroom_tmux.process_exit_receipt(runtime)
    if transport["processes"]:
        for item in transport["processes"]:
            transport_item = dict(item)
            if "state" not in transport_item:
                transport_item["state"] = (
                    "EXITED"
                    if transport_item.get("probe_complete") is True
                    and transport_item.get("owned") is False
                    and transport_item.get("exited") is True
                    else "PRESENT"
                    if transport_item.get("owned") is True
                    else "UNKNOWN"
                )
            results.append(transport_item)
        complete = complete and transport["probe_complete"]
        stopped = stopped and transport["stopped"]
    return {
        "probe_complete": complete,
        "stopped": bool(complete and stopped),
        "processes": results,
    }


def _wait_for_owned_exit(
    runtime: dict[str, Any], timeout: float = 5.0, *, processes: set[str] | None = None,
) -> dict[str, Any]:
    deadline = time.monotonic() + max(0.0, timeout)
    while True:
        receipt = _process_exit_receipt(runtime) if processes is None else _process_exit_receipt(runtime, processes)
        if receipt["stopped"] or time.monotonic() >= deadline:
            return receipt
        time.sleep(0.1)


def _terminal_observation(runtime: dict[str, Any]) -> dict[str, Any]:
    window_id = runtime.get("window_id")
    tty = runtime.get("tty")
    title = runtime.get("tui_title")
    if not (
        isinstance(window_id, int)
        and isinstance(tty, str)
        and isinstance(title, str)
    ):
        return {"state": "UNKNOWN"}
    script = f"""
on run argv
    set expectedWindowID to (item 1 of argv) as integer
    set expectedTTY to item 2 of argv
    if application "Terminal" is not running then return "ABSENT|||false"
    tell application "Terminal"
        if not (exists window id expectedWindowID) then return "ABSENT|||false"
        set targetWindow to window id expectedWindowID
        set targetTab to missing value
        repeat with candidateTab in tabs of targetWindow
            if (tty of candidateTab) is expectedTTY then
                if targetTab is not missing value then return "UNKNOWN|||false"
                set targetTab to candidateTab
            end if
        end repeat
        if targetTab is missing value then return "UNKNOWN|||false"
        return "PRESENT|" & (tty of targetTab) & "|" & (custom title of targetTab) & "|" & ((busy of targetTab) as text)
    end tell
end run
"""
    try:
        completed = subprocess.run(
            ["/usr/bin/osascript", "-", str(window_id), tty],
            input=script,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return {"state": "UNKNOWN"}
    if completed.returncode != 0:
        return {"state": "UNKNOWN"}
    return _parse_terminal_observation(
        completed.stdout,
        expected_window_id=window_id,
    )


def _parse_terminal_observation(
    stdout: str,
    *,
    expected_window_id: int | None = None,
) -> dict[str, Any]:
    text = stdout.rstrip("\r\n")
    first = text.find("|")
    second = text.find("|", first + 1)
    last = text.rfind("|")
    if first < 0:
        return {"state": "UNKNOWN"}
    state = text[:first]
    if state == "ABSENT":
        return {"state": "ABSENT"}
    if state != "PRESENT" or second < 0 or last <= second:
        return {"state": "UNKNOWN"}
    tty = text[first + 1:second]
    title = text[second + 1:last]
    busy_text = text[last + 1:].strip().lower()
    if busy_text not in {"true", "false"}:
        return {"state": "UNKNOWN"}
    return {
        "state": "PRESENT",
        "window_id": expected_window_id,
        "tty": tty,
        "title": title,
        "busy": busy_text == "true",
    }


def _terminal_observation_by_tty(runtime: dict[str, Any]) -> dict[str, Any]:
    tty = runtime.get("tty")
    if not isinstance(tty, str) or not tty:
        return {"state": "UNKNOWN"}
    script = f"""
on run argv
    set expectedTTY to item 1 of argv
    if application "Terminal" is not running then return "ABSENT|||false"
    tell application "Terminal"
        set matchCount to 0
        set matchedWindowID to 0
        set matchedTab to missing value
        repeat with candidateWindow in windows
            repeat with candidateTab in tabs of candidateWindow
                if (tty of candidateTab) is expectedTTY then
                    set matchCount to matchCount + 1
                    set matchedWindowID to (id of candidateWindow)
                    set matchedTab to candidateTab
                end if
            end repeat
        end repeat
        if matchCount is 0 then return "ABSENT|||false"
        if matchCount is greater than 1 then return "UNKNOWN|||false"
        return "PRESENT|" & (matchedWindowID as text) & "|" & (tty of matchedTab) & "|" & (custom title of matchedTab) & "|" & ((busy of matchedTab) as text)
    end tell
end run
"""
    try:
        completed = subprocess.run(
            ["/usr/bin/osascript", "-", tty],
            input=script,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return {"state": "UNKNOWN"}
    if completed.returncode != 0:
        return {"state": "UNKNOWN"}
    text = completed.stdout.rstrip("\r\n")
    first = text.find("|")
    second = text.find("|", first + 1)
    third = text.find("|", second + 1)
    last = text.rfind("|")
    if text == "ABSENT|||false":
        return {"state": "ABSENT"}
    if first < 0 or second < 0 or third < 0 or last <= third:
        return {"state": "UNKNOWN"}
    if text[:first] != "PRESENT":
        return {"state": "UNKNOWN"}
    window_text = text[first + 1:second]
    observed_tty = text[second + 1:third]
    title = text[third + 1:last]
    busy_text = text[last + 1:].strip().lower()
    if (
        not window_text.isdigit()
        or busy_text not in {"true", "false"}
        or observed_tty != tty
    ):
        return {"state": "UNKNOWN"}
    return {
        "state": "PRESENT",
        "window_id": int(window_text),
        "tty": observed_tty,
        "title": title,
        "busy": busy_text == "true",
    }


def _has_same_session_continuation(task: TaskContext) -> bool:
    if not task.continuation:
        return False
    mode = task.continuation.get("mode")
    enabled = task.continuation.get("enabled", True)
    if mode != "same_session" or enabled is not True:
        raise RoomError(
            "Task continuation must use mode='same_session' with enabled=true"
        )
    return True


def _terminal_from_runtime(runtime: dict[str, Any]) -> dict[str, Any]:
    return {
        "window_id": runtime.get("window_id"),
        "tty": runtime.get("tty"),
        "title": runtime.get("tui_title"),
        "tui": {
            "pid": runtime.get("tui_pid"),
            "fingerprint": runtime.get("tui_pid_fingerprint"),
        },
        "allowed_tty_processes": runtime.get("allowed_tty_processes") or [],
    }


def _write_acceptance_checkpoint(
    task: TaskContext,
    runtime: dict[str, Any],
    result: dict[str, Any],
    *,
    next_work: bool,
) -> tuple[dict[str, Any], dict[str, Any]]:
    evidence = [
        {
            "path": str(_absolute(item["evidence_path"], task.root)),
            "sha256": sha256_file(_absolute(item["evidence_path"], task.root)),
        }
        for item in result.get("tests", [])
    ]
    checkpoint = lifecycle.make_checkpoint(
        task_id=task.task_id,
        attempt=task.attempt,
        status="ACCEPTED",
        result_status=str(result["status"]),
        result_path=str(task.result_path),
        result_sha256=sha256_file(task.result_path),
        evidence=evidence,
        session={
            "thread_id": runtime.get("thread_id"),
            "turn_id": runtime.get("turn_id"),
        },
        terminal=_terminal_from_runtime(runtime),
        next_work=next_work,
        reservation_id=str(runtime.get("reservation_id") or ""),
        evidence_root=task.task_dir,
    )
    path = task.task_dir / "checkpoint.json"
    durability = lifecycle.write_checkpoint_atomic(
        path,
        checkpoint,
        root=task.root,
    )
    runtime["lifecycle_checkpoint"] = durability
    runtime["lifecycle_next_work"] = next_work
    return checkpoint, durability


def _load_or_write_acceptance_checkpoint(
    task: TaskContext,
    runtime: dict[str, Any],
    result: dict[str, Any],
    *,
    next_work: bool,
) -> tuple[dict[str, Any], dict[str, Any]]:
    path = task.task_dir / "checkpoint.json"
    if path.is_file():
        try:
            checkpoint = read_json(path)
            lifecycle.validate_checkpoint(checkpoint)
            durability = lifecycle.write_checkpoint_atomic(
                path,
                checkpoint,
                root=task.root,
            )
            if (
                checkpoint.get("task_id") == task.task_id
                and checkpoint.get("attempt") == task.attempt
                and checkpoint.get("next_work") is next_work
                and checkpoint.get("result_sha256") == sha256_file(task.result_path)
                and checkpoint.get("session", {}).get("thread_id")
                == runtime.get("thread_id")
                and checkpoint.get("session", {}).get("turn_id")
                == runtime.get("turn_id")
                and checkpoint.get("reservation", {}).get("reservation_id")
                == runtime.get("reservation_id")
            ):
                runtime["lifecycle_checkpoint"] = durability
                runtime["lifecycle_next_work"] = next_work
                return checkpoint, durability
        except (RoomError, lifecycle.LifecycleError):
            pass
    return _write_acceptance_checkpoint(
        task,
        runtime,
        result,
        next_work=next_work,
    )


def _task_cleanup_receipt(task: TaskContext) -> dict[str, Any]:
    if "cleanup" not in task.data:
        return {
            "schema_version": 1,
            "task_id": task.task_id,
            "proven": False,
            "applied": False,
            "reason": "task has no explicit cleanup declaration",
            "results": [],
        }
    if not task.cleanup:
        return {
            "schema_version": 1,
            "task_id": task.task_id,
            "plan_id": "explicit-empty-"
            + hashlib.sha256(task.task_id.encode("utf-8")).hexdigest()[:16],
            "proven": True,
            "applied": True,
            "declaration": "explicit-empty",
            "reason": "task explicitly declares no owned scratch artifacts",
            "results": [],
        }
    protected = [
        task.path,
        task.result_path,
        task.task_dir / "acceptance.json",
        task.task_dir / "checkpoint.json",
        task.task_dir / "terminal-stop.json",
        task.task_dir / "context-checkpoint.json",
        task.task_dir / "runtime.json",
        task.task_dir / "task.json",
        task.task_dir / "dispatch.lock",
        task.task_dir / "events.jsonl",
        task.task_dir / "attempts",
        task.task_dir / "followups",
        task.task_dir / "evidence",
    ]
    protected.extend(task.task_dir.glob("tui-terminal-*"))
    protected.extend(task.task_dir.glob("runtime.attempt-*.json"))
    if task.result_path.is_file():
        with contextlib.suppress(RoomError):
            result_tests = read_json(task.result_path).get("tests")
            if isinstance(result_tests, list):
                for item in result_tests:
                    if isinstance(item, dict) and _evidence_in_task(task, item.get("evidence_path")):
                        protected.append(_absolute(item["evidence_path"], task.root))
    artifacts: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    for index, raw in enumerate(task.cleanup):
        if not isinstance(raw, dict):
            rejected.append(
                {"index": index, "path": None, "reason": "cleanup item must be an object"}
            )
            continue
        path_value = raw.get("path")
        artifact_id = raw.get("artifact_id")
        recursive = raw.get("recursive", False)
        if not isinstance(path_value, str) or not path_value:
            rejected.append(
                {"index": index, "path": path_value, "reason": "cleanup path is missing"}
            )
            continue
        if not isinstance(artifact_id, str) or not artifact_id.strip():
            rejected.append(
                {"index": index, "path": path_value, "reason": "artifact_id is missing"}
            )
            continue
        if not isinstance(recursive, bool):
            rejected.append(
                {"index": index, "path": path_value, "reason": "recursive must be boolean"}
            )
            continue
        candidate = Path(path_value).expanduser()
        if not candidate.is_absolute():
            candidate = task.root / candidate
        lexical = Path(os.path.normpath(str(candidate)))
        if any(
            lexical == item or _path_within(lexical, item) or _path_within(item, lexical)
            for item in protected
        ):
            rejected.append(
                {
                    "index": index,
                    "path": path_value,
                    "reason": "cleanup cannot target controller evidence/state",
                }
            )
            continue
        artifacts.append(
            {
                "path": str(lexical),
                "owner_task_id": task.task_id,
                "artifact_id": artifact_id.strip(),
                "recursive": recursive,
            }
        )
    if rejected:
        return {
            "schema_version": 1,
            "task_id": task.task_id,
            "proven": False,
            "applied": False,
            "reason": "cleanup declaration contains unsafe targets",
            "results": rejected,
        }
    plan = lifecycle.plan_owned_cleanup(task.root, task.task_id, artifacts)
    return lifecycle.execute_cleanup_plan(plan, apply=True)


def _close_request_was_issued(result: dict[str, Any], checkpoint: dict[str, Any]) -> bool:
    raw = result.get("raw")
    prefix = f"SKIPPED|close-not-verified|{checkpoint['checkpoint_id']}"
    return (
        result.get("state") == "SKIPPED"
        and result.get("ready") is True
        and result.get("executed") is True
        and isinstance(raw, str)
        and (raw == prefix or raw.startswith(prefix + "|"))
    )


def _tty_has_departed(runtime: dict[str, Any]) -> bool:
    if _terminal_observation_by_tty(runtime).get("state") != "ABSENT":
        return False
    remaining, complete = _tty_process_records(runtime["tty"])
    return complete and not remaining


def _tty_process_command(record: Mapping[str, Any]) -> str | None:
    fingerprint = record.get("fingerprint")
    if not isinstance(fingerprint, str):
        return None
    fields = fingerprint.split(maxsplit=5)
    if len(fields) != 6 or not fields[5]:
        return None
    return fields[5]


def _process_record_with_parent(pid: Any) -> dict[str, Any] | None:
    if not isinstance(pid, int) or pid <= 1:
        return None
    try:
        completed = subprocess.run(
            [
                "/bin/ps",
                "-ww",
                "-p",
                str(pid),
                "-o",
                "state=,ppid=,tty=,lstart=,command=",
            ],
            env=ps_environment(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    fields = completed.stdout.strip().split(maxsplit=3)
    if (
        completed.returncode != 0
        or len(fields) != 4
        or fields[0].startswith("Z")
        or not fields[1].isdigit()
        or int(fields[1]) <= 1
        or not fields[3]
    ):
        return None
    raw_tty = fields[2]
    if raw_tty.startswith("/dev/"):
        tty = raw_tty
    elif re.fullmatch(r"ttys[0-9]+", raw_tty):
        tty = f"/dev/{raw_tty}"
    else:
        tty = None
    return {
        "pid": pid,
        "ppid": int(fields[1]),
        "tty": tty,
        "fingerprint": fields[3],
    }


def _process_command_matches(
    record: Mapping[str, Any],
    argv: list[str],
) -> bool:
    command = _tty_process_command(record)
    return command == " ".join(argv)


def _trusted_framework_interpreter() -> str | None:
    """Return the executing controller's actual interpreter path, if provable."""
    try:
        observed, complete = devroom_tmux._observe_process_libproc(os.getpid())
    except (AttributeError, OSError, TypeError, ValueError):
        return None
    if not complete or not isinstance(observed, str):
        return None
    fields = observed.split(maxsplit=1)
    if len(fields) != 2 or not os.path.isabs(fields[1]):
        return None
    return fields[1]


def _python_wrapper_command_matches(
    record: Mapping[str, Any],
    argv: list[str],
) -> bool:
    observed = _tty_process_command(record)
    if observed is None:
        return False
    expected = {" ".join(argv)}
    interpreter = _trusted_framework_interpreter()
    if (
        interpreter is not None
        and interpreter != sys.executable
        and argv
        and argv[0] == sys.executable
    ):
        framework_argv = list(argv)
        framework_argv[0] = interpreter
        expected.add(" ".join(framework_argv))
    return observed in expected


def _tmux_terminal_commands_match(
    runtime: Mapping[str, Any],
    outer_fingerprint: Any,
    attach_helper_fingerprint: Any,
    client_fingerprint: Any,
) -> bool:
    title = runtime.get("tui_title")
    terminal_path = runtime.get("tui_terminal_receipt")
    descriptor = runtime.get("tmux_transport")
    spec_path = descriptor.get("spec_path") if isinstance(descriptor, dict) else None
    if (
        not isinstance(title, str)
        or not isinstance(terminal_path, str)
        or not isinstance(spec_path, str)
    ):
        return False
    try:
        spec = devroom_tmux.read_json(Path(spec_path))
        devroom_tmux._validate_spec(spec)
    except devroom_tmux.TmuxError:
        return False
    outer_command = devroom_tmux.terminal_attach_command(
        Path(terminal_path),
        title,
        Path(spec_path),
    )
    attach_helper_command = outer_command[5:]
    expected_client_command = devroom_tmux.tmux_argv(
        Path(spec["tmux_binary"]["path"]),
        Path(spec["socket_path"]),
        "attach-session",
        "-t",
        f"={spec['session_name']}",
    )
    outer_record = {"fingerprint": outer_fingerprint}
    attach_helper_record = {"fingerprint": attach_helper_fingerprint}
    observed_client_command = _tty_process_command(
        {"fingerprint": client_fingerprint}
    )
    tmux_script = Path(devroom_tmux.__file__).resolve()
    return bool(
        observed_client_command is not None
        and _python_wrapper_command_matches(outer_record, outer_command)
        and _python_wrapper_command_matches(
            attach_helper_record,
            attach_helper_command,
        )
        and _process_command_matches(
            {"fingerprint": client_fingerprint},
            expected_client_command,
        )
        and tmux_script == Path(attach_helper_command[1]).resolve()
    )


def _capture_tmux_terminal_binding(
    runtime: dict[str, Any],
    *,
    clients: list[dict[str, Any]],
) -> dict[str, Any]:
    descriptor = runtime.get("tmux_transport")
    launch = runtime.get("tui_launch")
    terminal_path = runtime.get("tui_terminal_receipt")
    if (
        not isinstance(descriptor, dict)
        or not isinstance(launch, dict)
        or not isinstance(terminal_path, str)
        or not isinstance(launch.get("id"), str)
        or not launch["id"]
        or launch.get("task_id") != runtime.get("task_id")
        or launch.get("attempt") != runtime.get("attempt")
        or launch.get("receipt") != terminal_path
        or launch.get("window_id") != runtime.get("window_id")
        or launch.get("tty") != runtime.get("tty")
        or descriptor.get("terminal_receipt") != terminal_path
    ):
        return {}
    info = _tui_supervisor_receipt(runtime)
    if (
        info.get("state") != "RUNNING"
        or info.get("tty") != runtime.get("tty")
        or not isinstance(info.get("pid"), int)
        or not isinstance(info.get("tui_pid"), int)
        or info["pid"] <= 1
        or info["tui_pid"] <= 1
        or info["pid"] == info["tui_pid"]
    ):
        return {}
    outer = _process_record_with_parent(info["pid"])
    attach_helper = _process_record_with_parent(info["tui_pid"])
    if (
        outer is None
        or attach_helper is None
        or outer["tty"] != runtime.get("tty")
        or attach_helper["ppid"] != info["pid"]
    ):
        return {}
    matching_clients: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for item in clients:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("pid"), int)
            or item["pid"] in {info["pid"], info["tui_pid"]}
            or item.get("session") != descriptor.get("session_name")
            or not isinstance(item.get("tty"), str)
            or not devroom_tmux.TTY_RE.fullmatch(item["tty"])
        ):
            continue
        record = _process_record_with_parent(item["pid"])
        if (
            record is not None
            and record["ppid"] == info["tui_pid"]
            and record["tty"] == item["tty"]
            and attach_helper["tty"] == item["tty"]
        ):
            matching_clients.append((item, record))
    if len(matching_clients) != 1:
        return {}
    client_record, client = matching_clients[0]
    if (
        client_record["tty"] == runtime.get("tty")
        or not _tmux_terminal_commands_match(
            runtime,
            outer["fingerprint"],
            attach_helper["fingerprint"],
            client["fingerprint"],
        )
    ):
        return {}
    spec_path = descriptor.get("spec_path")
    if not isinstance(spec_path, str):
        return {}
    try:
        spec = devroom_tmux.read_json(Path(spec_path))
        devroom_tmux._validate_spec(spec)
    except devroom_tmux.TmuxError:
        return {}
    digest = devroom_tmux.sha256_from_spec_path(Path(spec_path))
    transport = devroom_tmux.load_transport(runtime)
    if (
        not digest
        or not transport
        or transport.get("spec_sha256") != digest
        or spec.get("task_id") != runtime.get("task_id")
        or spec.get("attempt") != runtime.get("attempt")
        or spec.get("transport_id") != descriptor.get("id")
        or spec.get("socket_path") != descriptor.get("socket_path")
        or spec.get("session_name") != descriptor.get("session_name")
    ):
        return {}
    return {
        "schema_version": 1,
        "task_id": runtime["task_id"],
        "attempt": runtime["attempt"],
        "launch_id": launch["id"],
        "receipt": terminal_path,
        "window_id": runtime["window_id"],
        "tty": runtime["tty"],
        "transport_id": descriptor.get("id"),
        "spec_path": spec_path,
        "spec_sha256": digest,
        "outer": {
            "pid": outer["pid"],
            "ppid": outer["ppid"],
            "tty": outer["tty"],
            "fingerprint": outer["fingerprint"],
        },
        "attach_helper": {
            "pid": attach_helper["pid"],
            "ppid": attach_helper["ppid"],
            "tty": attach_helper["tty"],
            "fingerprint": attach_helper["fingerprint"],
        },
        "client": {
            "pid": client["pid"],
            "ppid": client["ppid"],
            "tty": client_record["tty"],
            "fingerprint": client["fingerprint"],
        },
        "captured_at": utc_now(),
    }


def _tmux_pane_restore_receipt(runtime: dict[str, Any]) -> dict[str, Any]:
    descriptor = runtime.get("tmux_transport")
    if not isinstance(descriptor, dict):
        return {}
    try:
        transport = devroom_tmux.load_transport(runtime)
    except devroom_tmux.TmuxError:
        return {}
    pane = transport.get("pane_receipt")
    if not isinstance(pane, dict):
        return {}
    spec_path = descriptor.get("spec_path")
    if not isinstance(spec_path, str):
        return {}
    try:
        spec = devroom_tmux.read_json(Path(spec_path))
        devroom_tmux._validate_spec(spec)
    except devroom_tmux.TmuxError:
        return {}
    current_digest = devroom_tmux.sha256_from_spec_path(Path(spec_path))
    stopped = transport.get("state") == "STOPPED"
    # stop() can preserve a RUNNING summary captured before the pane wrote its
    # final receipt. Reconcile that case only via the full absence checks.
    stale_stop_summary = stopped and transport.get("pane_state") == "RUNNING"
    if (
        not current_digest
        or spec.get("task_id") != descriptor.get("task_id")
        or spec.get("attempt") != descriptor.get("attempt")
        or spec.get("transport_id") != descriptor.get("id")
        or spec.get("socket_path") != descriptor.get("socket_path")
        or spec.get("session_name") != descriptor.get("session_name")
        or transport.get("spec_sha256") != current_digest
        or pane.get("spec_sha256") != current_digest
        or transport.get("state") not in {"DETACHED", "STOPPED"}
        or (
            transport.get("pane_state") != "RESTORED"
            and not stale_stop_summary
        )
        or pane.get("state") != "RESTORED"
        or transport.get("pane_id") != pane.get("pane_id")
        or transport.get("pane_tty") != pane.get("pane_tty")
        or runtime.get("tui_pid") != pane.get("tui_pid")
        or runtime.get("tui_pid_fingerprint") != pane.get("tui_pid_fingerprint")
        or runtime.get("tui_supervisor_pid") != pane.get("pane_supervisor_pid")
        or runtime.get("tui_supervisor_pid_fingerprint")
        != pane.get("pane_supervisor_pid_fingerprint")
    ):
        return {}
    cleanup = transport.get("cleanup")
    if stopped and not (
        isinstance(cleanup, dict)
        and cleanup.get("state") == "CLEANED"
        and cleanup.get("socket_absent") is True
    ):
        return {}
    if stale_stop_summary:
        if (
            descriptor.get("task_id") != runtime.get("task_id")
            or descriptor.get("attempt") != runtime.get("attempt")
            or pane.get("socket_path") != spec.get("socket_path")
            or pane.get("spec_path") != spec_path
            or pane.get("session_name") != spec.get("session_name")
            or cleanup.get("socket_path") != spec.get("socket_path")
            or not isinstance(pane.get("pane_tty"), str)
            or not devroom_tmux.TTY_RE.fullmatch(pane["pane_tty"])
        ):
            return {}
        try:
            Path(spec["socket_path"]).lstat()
        except FileNotFoundError:
            pass
        except OSError:
            return {}
        else:
            return {}
    return {
        "state": "RESTORED",
        "transport_stopped": stopped,
        **({"requires_terminal_absence": True} if stale_stop_summary else {}),
        "transport_id": transport.get("transport_id"),
        "spec_sha256": current_digest,
        "pane_id": pane.get("pane_id"),
        "pane_tty": pane.get("pane_tty"),
        "tui_pid": pane.get("tui_pid"),
        "tui_pid_fingerprint": pane.get("tui_pid_fingerprint"),
        "pane_supervisor_pid": pane.get("pane_supervisor_pid"),
        "pane_supervisor_pid_fingerprint": pane.get(
            "pane_supervisor_pid_fingerprint"
        ),
    }


def _tmux_retained_transport_attempt(
    runtime: dict[str, Any],
    launch: dict[str, Any],
    binding: dict[str, Any],
    descriptor: dict[str, Any],
) -> int | None:
    current_attempt = runtime.get("attempt")
    transport_attempt = descriptor.get("attempt")
    if (
        not isinstance(current_attempt, int)
        or isinstance(current_attempt, bool)
        or current_attempt < 1
        or not isinstance(transport_attempt, int)
        or isinstance(transport_attempt, bool)
        or transport_attempt < 1
        or transport_attempt > current_attempt
        or launch.get("attempt") != transport_attempt
        or binding.get("attempt") != transport_attempt
    ):
        return None
    thread_id = runtime.get("thread_id")
    if (
        not isinstance(thread_id, str)
        or not thread_id
        or launch.get("thread_id") != thread_id
    ):
        return None
    if transport_attempt == current_attempt:
        return transport_attempt
    if (
        runtime.get("previous_attempt") != current_attempt - 1
        or not isinstance(runtime.get("attempt_history"), list)
    ):
        return None

    history_by_attempt: dict[int, dict[str, Any]] = {}
    for entry in runtime["attempt_history"]:
        if not isinstance(entry, dict):
            return None
        attempt = entry.get("attempt")
        if (
            not isinstance(attempt, int)
            or isinstance(attempt, bool)
            or attempt < 1
            or attempt >= current_attempt
            or attempt in history_by_attempt
            or entry.get("thread_id") != thread_id
        ):
            return None
        history_by_attempt[attempt] = entry

    launch_identity = tuple(
        launch.get(key)
        for key in (
            "id",
            "task_id",
            "attempt",
            "thread_id",
            "receipt",
            "window_id",
            "tty",
        )
    )
    descriptor_identity = tuple(
        descriptor.get(key)
        for key in (
            "schema_version",
            "transport",
            "task_id",
            "attempt",
            "id",
            "socket_path",
            "socket_dir",
            "spec_path",
            "transport_receipt",
            "pane_receipt",
            "terminal_receipt",
            "session_name",
        )
    )
    spec_path_value = descriptor.get("spec_path")
    if not isinstance(spec_path_value, str):
        return None
    try:
        spec = devroom_tmux.read_json(Path(spec_path_value))
        devroom_tmux._validate_spec(spec)
    except devroom_tmux.TmuxError:
        return None
    if (
        spec.get("task_id") != runtime.get("task_id")
        or spec.get("attempt") != transport_attempt
        or spec.get("transport_id") != descriptor.get("id")
        or spec.get("socket_path") != descriptor.get("socket_path")
        or spec.get("socket_dir") != descriptor.get("socket_dir")
        or spec.get("session_name") != descriptor.get("session_name")
        or spec.get("spec_path") != descriptor.get("spec_path")
        or spec.get("terminal_receipt") != descriptor.get("terminal_receipt")
        or spec.get("transport_receipt") != descriptor.get("transport_receipt")
        or spec.get("pane_receipt") != descriptor.get("pane_receipt")
    ):
        return None

    for expected_attempt in range(transport_attempt, current_attempt):
        entry = history_by_attempt.get(expected_attempt)
        if entry is None:
            return None
        archived_task_value = entry.get("archived_task")
        if not isinstance(archived_task_value, str):
            return None
        archived_task = Path(archived_task_value)
        if (
            not archived_task.is_absolute()
            or archived_task.name != "task.json"
            or archived_task.parent.name != str(expected_attempt)
            or archived_task.parent.parent.name != "attempts"
            or archived_task.parent.parent.parent.name != runtime.get("task_id")
        ):
            return None
        try:
            archived_task_data = read_json(archived_task)
            archived_runtime = read_json(archived_task.with_name("runtime.json"))
        except RoomError:
            return None
        if (
            archived_task_data.get("task_id") != runtime.get("task_id")
            or archived_task_data.get("attempt") != expected_attempt
            or archived_runtime.get("task_id") != runtime.get("task_id")
            or archived_runtime.get("attempt") != expected_attempt
            or archived_runtime.get("thread_id") != thread_id
        ):
            return None
        archived_launch = archived_runtime.get("tui_launch")
        archived_binding = archived_runtime.get("tui_terminal_binding")
        archived_descriptor = archived_runtime.get("tmux_transport")
        if (
            not isinstance(archived_launch, dict)
            or not isinstance(archived_binding, dict)
            or not isinstance(archived_descriptor, dict)
            or tuple(
                archived_launch.get(key)
                for key in (
                    "id",
                    "task_id",
                    "attempt",
                    "thread_id",
                    "receipt",
                    "window_id",
                    "tty",
                )
            )
            != launch_identity
            or archived_binding != binding
            or tuple(
                archived_descriptor.get(key)
                for key in (
                    "schema_version",
                    "transport",
                    "task_id",
                    "attempt",
                    "id",
                    "socket_path",
                    "socket_dir",
                    "spec_path",
                    "transport_receipt",
                    "pane_receipt",
                    "terminal_receipt",
                    "session_name",
                )
            )
            != descriptor_identity
        ):
            return None
    return transport_attempt


def _tmux_terminal_restore_receipt(runtime: dict[str, Any]) -> dict[str, Any]:
    descriptor = runtime.get("tmux_transport")
    terminal_path = runtime.get("tui_terminal_receipt")
    launch = runtime.get("tui_launch")
    binding = runtime.get("tui_terminal_binding")
    if (
        not isinstance(descriptor, dict)
        or not isinstance(terminal_path, str)
        or not isinstance(launch, dict)
        or not isinstance(binding, dict)
        or not isinstance(launch.get("id"), str)
        or not launch["id"]
        or launch.get("receipt") != terminal_path
        or launch.get("task_id") != runtime.get("task_id")
        or launch.get("window_id") != runtime.get("window_id")
        or launch.get("tty") != runtime.get("tty")
        or descriptor.get("terminal_receipt") != terminal_path
        or binding.get("schema_version") != 1
        or binding.get("task_id") != runtime.get("task_id")
        or binding.get("launch_id") != launch.get("id")
        or binding.get("receipt") != terminal_path
        or binding.get("window_id") != runtime.get("window_id")
        or binding.get("tty") != runtime.get("tty")
        or binding.get("transport_id") != descriptor.get("id")
        or binding.get("spec_path") != descriptor.get("spec_path")
        or _tmux_retained_transport_attempt(
            runtime,
            launch,
            binding,
            descriptor,
        )
        is None
    ):
        return {}
    info = _tui_supervisor_receipt(runtime)
    outer = binding.get("outer")
    attach_helper = binding.get("attach_helper")
    client = binding.get("client")
    if (
        info.get("state") != "RESTORED"
        or info.get("tty") != runtime.get("tty")
        or not isinstance(info.get("pid"), int)
        or not isinstance(info.get("tui_pid"), int)
        or info["pid"] <= 1
        or info["tui_pid"] <= 1
        or info["pid"] == info["tui_pid"]
        or not isinstance(outer, dict)
        or not isinstance(attach_helper, dict)
        or not isinstance(client, dict)
        or outer.get("pid") != info["pid"]
        or outer.get("ppid") is None
        or outer.get("tty") != runtime.get("tty")
        or attach_helper.get("pid") != info["tui_pid"]
        or attach_helper.get("ppid") != outer.get("pid")
        or not isinstance(attach_helper.get("tty"), str)
        or not devroom_tmux.TTY_RE.fullmatch(attach_helper["tty"])
        or client.get("pid") == attach_helper.get("pid")
        or client.get("ppid") != attach_helper.get("pid")
        or not isinstance(client.get("tty"), str)
        or not devroom_tmux.TTY_RE.fullmatch(client["tty"])
        or client["tty"] != attach_helper["tty"]
        or client["tty"] == runtime.get("tty")
        or not _tmux_terminal_commands_match(
            runtime,
            outer.get("fingerprint"),
            attach_helper.get("fingerprint"),
            client.get("fingerprint"),
        )
    ):
        return {}
    spec_path = descriptor.get("spec_path")
    if (
        not isinstance(spec_path, str)
        or binding.get("spec_sha256")
        != devroom_tmux.sha256_from_spec_path(Path(spec_path))
    ):
        return {}
    return {
        "state": "RESTORED",
        "pid": info["pid"],
        "attach_helper_pid": info["tui_pid"],
        "client_pid": client["pid"],
        "tty": info["tty"],
        "pid_fingerprint": outer["fingerprint"],
        "attach_helper_pid_fingerprint": attach_helper["fingerprint"],
        "client_pid_fingerprint": client["fingerprint"],
        "client_tty": client["tty"],
        "launch_id": binding["launch_id"],
    }


def _tty_restore_receipt(runtime: dict[str, Any]) -> dict[str, Any]:
    if not runtime.get("tui_terminal_receipt"):
        return {"state": "LEGACY" if runtime.get("window_id") else "NOT_APPLICABLE"}
    if isinstance(runtime.get("tmux_transport"), dict):
        pane = _tmux_pane_restore_receipt(runtime)
        terminal = _tmux_terminal_restore_receipt(runtime)
        if (
            pane.get("state") == "RESTORED"
            and terminal.get("state") == "RESTORED"
            and not pane.get("requires_terminal_absence")
        ):
            return {
                "state": "RESTORED",
                "transport": "tmux",
                "pane": pane,
                "terminal": {
                    "pid": terminal["pid"],
                    "attach_helper_pid": terminal["attach_helper_pid"],
                    "client_pid": terminal["client_pid"],
                    "tty": terminal["tty"],
                    "client_tty": terminal["client_tty"],
                    "pid_fingerprint": terminal["pid_fingerprint"],
                    "attach_helper_pid_fingerprint": terminal[
                        "attach_helper_pid_fingerprint"
                    ],
                    "client_pid_fingerprint": terminal["client_pid_fingerprint"],
                },
            }
        if (
            pane.get("transport_stopped") is True
            and runtime.get("window_id")
            and _process_exit_receipt(runtime)["stopped"]
            and _terminal_observation(runtime).get("state") == "ABSENT"
            and _tty_has_departed(runtime)
        ):
            pane_processes, probe_complete = _tty_process_records(pane["pane_tty"])
            if probe_complete and not pane_processes:
                return {"state": "TTY_ABSENT", "transport": "tmux", "pane": pane}
        return {"state": "UNPROVEN"}
    info = _tui_supervisor_receipt(runtime)
    if (
        info.get("state") == "RESTORED"
        and info.get("pid") == runtime.get("tui_supervisor_pid")
        and info.get("tui_pid") == runtime.get("tui_pid")
    ):
        return info
    if runtime.get("window_id") and _terminal_observation(runtime).get("state") == "ABSENT":
        if _tty_has_departed(runtime):
            return {"state": "TTY_ABSENT"}
    return {"state": "UNPROVEN"}


def _record_terminal_close_receipt(
    task: TaskContext,
    runtime: dict[str, Any],
    argv: list[str],
    attempt: dict[str, Any],
    *,
    stage: str,
    completed: subprocess.CompletedProcess[str] | None = None,
    error: BaseException | None = None,
) -> dict[str, Any]:
    request = {
        "window_id": int(argv[2]),
        "tty": argv[3],
        "title": argv[4],
        "close_token": argv[5],
        "target": attempt["target"],
        "controller_attempt": attempt["attempt"],
    }
    if completed is None and error is None:
        result = {"state": "REQUESTED"}
    elif completed is not None:
        stdout = completed.stdout or ""
        stderr = completed.stderr or ""
        result = {
            "state": "RETURNED",
            "exit_code": completed.returncode,
            "stdout_sha256": hashlib.sha256(stdout.encode("utf-8")).hexdigest(),
            "stderr_sha256": hashlib.sha256(stderr.encode("utf-8")).hexdigest(),
        }
    else:
        result = {
            "state": "ERROR",
            "error_type": type(error).__name__,
            "error": str(error)[:500],
        }
    token = (
        f"terminal-close:{argv[5]}:{attempt['attempt']}:"
        f"{attempt['target']}:{stage}"
    )
    ledger = lifecycle.write_immutable_receipt(
        task.root,
        task.task_id,
        task.attempt,
        "terminal-close",
        token,
        {
            "runtime_status": runtime.get("status"),
            "request": request,
            "result": result,
        },
    )
    attempt.setdefault("receipt_ledger", []).append(
        {"stage": stage, **ledger}
    )
    return ledger


def _run_terminal_close(task: TaskContext, runtime: dict[str, Any], argv: list[str], **kwargs: Any):
    # Record each possible close before invoking AppleScript. A timed-out or
    # interrupted controller cannot spend the same retry again after restart.
    attempts = runtime.setdefault("terminal_close_attempts", [])
    if len(attempts) > len(TERMINAL_CLOSE_BACKOFF):
        raise RoomError("Terminal close retry limit reached")
    if attempts:
        previous = attempts[-1]
        delay = TERMINAL_CLOSE_BACKOFF[len(attempts) - 1] - (
            time.time() - previous.get("finished_epoch", previous["epoch"])
        )
        if delay > 0:
            time.sleep(min(delay, TERMINAL_CLOSE_BACKOFF[len(attempts) - 1]))
    attempt = {
        "attempt": len(attempts) + 1, "epoch": time.time(), "at": utc_now(),
        "window_id": int(argv[2]), "tty": argv[3], "token": argv[5],
        "target": "empty_window" if argv[6] == "empty-after-close" else "worker_tab",
    }
    attempts.append(attempt)
    _record_terminal_close_receipt(
        task,
        runtime,
        argv,
        attempt,
        stage="requested",
    )
    save_runtime(task, runtime)
    try:
        completed = subprocess.run(argv, **kwargs)
    except (OSError, subprocess.SubprocessError) as exc:
        attempt["finished_epoch"] = time.time()
        attempt["error"] = {
            "type": type(exc).__name__,
            "message": str(exc)[:500],
        }
        _record_terminal_close_receipt(
            task,
            runtime,
            argv,
            attempt,
            stage="result",
            error=exc,
        )
        save_runtime(task, runtime)
        raise
    else:
        attempt["exit_code"] = completed.returncode
        attempt["receipt_sha256"] = hashlib.sha256(
            (completed.stdout or "").encode("utf-8")
        ).hexdigest()
        attempt["finished_epoch"] = time.time()
        _record_terminal_close_receipt(
            task,
            runtime,
            argv,
            attempt,
            stage="result",
            completed=completed,
        )
        save_runtime(task, runtime)
        return completed


def _continue_issued_close(
    task: TaskContext, runtime: dict[str, Any], checkpoint: dict[str, Any],
    durability: dict[str, Any], issued: dict[str, Any],
) -> dict[str, Any]:
    if not lifecycle.checkpoint_is_durable(checkpoint, durability) or not _process_exit_receipt(runtime)["stopped"]:
        return issued
    window_id = issued["window_id"]
    window = {**runtime, "window_id": window_id}
    if _terminal_observation(window).get("state") == "ABSENT":
        return {**issued, "state": "CLOSED", "reason": "Exact window and TTY are absent"}

    # A zero-tab window has no TTY. The prior validated close provides the
    # window ID and original window name, and AppleScript rechecks both.
    fields = issued["raw"].split("|", 3)
    if (
        len(fields) != 4 or not fields[3]
        or len(runtime.get("terminal_close_attempts", [])) > len(TERMINAL_CLOSE_BACKOFF)
    ):
        return runtime.get("terminal_close") or issued
    argv = lifecycle.exact_tab_close_argv(
        task.root / "scripts/devroom_close_terminal.applescript", checkpoint,
        expected_window_id=window_id, expected_title=issued["title"],
    )
    completed = _run_terminal_close(
        task, runtime, [*argv, "empty-after-close", fields[3]], stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=8, check=False,
    )
    expected = f"CLOSED|window={window_id}|tty={runtime['tty']}|token={checkpoint['checkpoint_id']}"
    if completed.returncode == 0 and completed.stdout.strip() == expected:
        return {**issued, "state": "CLOSED", "reason": "Exact empty Worker window closed"}
    if _terminal_observation(window).get("state") == "ABSENT" and _tty_has_departed(runtime):
        return {**issued, "state": "CLOSED", "reason": "Exact window and TTY are absent"}
    return {
        **issued, "last_empty_window_result": completed.stdout.strip().split("|", 2)[:2],
        "reason": "Exact window disappearance is pending",
    }


def _attempt_exact_terminal_close(
    task: TaskContext,
    runtime: dict[str, Any],
    checkpoint: dict[str, Any] | None,
    durability: dict[str, Any] | None,
) -> dict[str, Any]:
    previous = runtime.get("terminal_close")
    if isinstance(previous, dict) and previous.get("state") in {
        "CLOSED",
        "ALREADY_CLOSED",
    }:
        return previous
    if checkpoint is None or durability is None:
        return {"state": "SKIPPED", "reason": "no durable lifecycle checkpoint"}
    durability_path = Path(durability["path"])
    issued = runtime.get("terminal_close_issued") or previous or {}
    if _close_request_was_issued(issued, checkpoint) and _tty_has_departed(runtime):
        result = _continue_issued_close(task, runtime, checkpoint, durability, issued)
        runtime["terminal_close"] = result
        return result

    observation = _terminal_observation(runtime)
    process = _process_exit_receipt(runtime)
    corrected_window_id = None
    window_id_correction = None
    original_terminal = checkpoint.get("terminal") or {}
    if observation.get("state") != "PRESENT" and process["stopped"]:
        observed_by_tty = _terminal_observation_by_tty(runtime)
        if (
            observed_by_tty.get("state") == "PRESENT"
            and isinstance(observed_by_tty.get("window_id"), int)
            and observed_by_tty.get("window_id") != runtime.get("window_id")
            and observed_by_tty.get("tty") == runtime.get("tty")
            and observed_by_tty.get("busy") is False
            and lifecycle._verified_task_title_association(
                observed_by_tty.get("title"),
                task.task_id,
            )
        ):
            corrected_window_id = int(observed_by_tty["window_id"])
            window_id_correction = {
                "schema_version": 1,
                "reason": "unique_tty_window_scan",
                "original_window_id": runtime.get("window_id"),
                "corrected_window_id": corrected_window_id,
                "original_tty": original_terminal.get("tty"),
                "observed_tty": observed_by_tty.get("tty"),
                "candidate_count": 1,
                "owned_processes_stopped": True,
                "task_tag_boundary": True,
                "recorded_at": utc_now(),
            }
            observation = observed_by_tty
            runtime["terminal_window_correction"] = window_id_correction
            save_runtime(task, runtime)
    tty_processes: list[dict[str, Any]] = []
    tty_probe_complete = observation.get("state") == "PRESENT"
    if tty_probe_complete and isinstance(runtime.get("tty"), str):
        tty_processes, tty_probe_complete = _tty_process_records(
            str(runtime["tty"])
        )
    if (
        observation.get("state") == "ABSENT"
        and process["stopped"]
        and lifecycle.checkpoint_is_durable(checkpoint, durability)
        and _tty_has_departed(runtime)
    ):
        return {"state": "ALREADY_CLOSED", "reason": "Worker TTY and window are absent"}
    if len(runtime.get("terminal_close_attempts", [])) > len(TERMINAL_CLOSE_BACKOFF):
        return previous or {"state": "SKIPPED", "reason": "Terminal close retry limit reached"}
    if runtime.get("tui_terminal_receipt") and _tty_restore_receipt(runtime)["state"] != "RESTORED":
        return {"state": "SKIPPED", "reason": "TTY restore receipt is missing"}
    result = lifecycle.run_exact_tab_close(
        task.root / "scripts/devroom_close_terminal.applescript",
        checkpoint,
        durability=durability,
        current_tui=None if process["stopped"] else {
            "pid": runtime.get("tui_pid"),
            "fingerprint": runtime.get("tui_pid_fingerprint"),
        },
        process_probe_complete=process["probe_complete"],
        tty_processes=tty_processes,
        tty_probe_complete=tty_probe_complete,
        terminal_observation=observation,
        owned_processes_stopped=process["stopped"],
        corrected_window_id=corrected_window_id,
        window_id_correction=window_id_correction,
        expected_title=(
            observation.get("title")
            if isinstance(observation.get("title"), str)
            else None
        ),
        apply=True,
        before_close=(
            None if runtime.get("tui_terminal_receipt")
            else lambda decision: devroom_tui.reset_legacy_tty(decision["tty"])
        ),
        runner=lambda argv, **options: _run_terminal_close(task, runtime, [*argv, "tracked-window"], **options),
    )
    if _close_request_was_issued(result, checkpoint):
        runtime["terminal_close_issued"] = result
    runtime["terminal_close"] = result
    return result


def _finish_terminal_close(
    task: TaskContext, runtime: dict[str, Any], checkpoint: dict[str, Any], durability: dict[str, Any],
) -> None:
    while True:
        before = len(runtime.get("terminal_close_attempts", []))
        try:
            result = _attempt_exact_terminal_close(task, runtime, checkpoint, durability)
        except (OSError, RoomError, lifecycle.LifecycleError, subprocess.SubprocessError) as exc:
            result = {"state": "FAILED", "reason": str(exc)[:300]}
        runtime["terminal_close"] = result
        save_runtime(task, runtime)
        if result.get("state") in TERMINAL_CLOSED_STATES:
            return
        after = len(runtime.get("terminal_close_attempts", []))
        if after == before or after > len(TERMINAL_CLOSE_BACKOFF):
            return
        if not _close_request_was_issued(result, checkpoint):
            return



def _apply_task_cleanup(task: TaskContext, runtime: dict[str, Any]) -> None:
    cleanup = runtime.get("cleanup_receipt") or {}
    if (
        cleanup.get("task_id") != task.task_id
        or cleanup.get("proven") is not True
        or cleanup.get("applied") is not True
    ):
        runtime["cleanup_receipt"] = _task_cleanup_receipt(task)


def _record_request_end(runtime: dict[str, Any], process: dict[str, Any]) -> None:
    runtime["process_exit_receipt"] = process
    runtime["request_end_receipt"] = {
        "state": "SERVER_EXIT_CONFIRMED" if runtime.get("pid") else "NO_SERVER_RECORDED",
        "thread_id": runtime.get("thread_id"),
        "turn_id": runtime.get("turn_id"),
        "client_user_message_id": (runtime.get("pending_turn_send") or {}).get("client_user_message_id"),
        "at": utc_now(),
    }


def _docker_resource_residue(runtime: dict[str, Any]) -> list[str]:
    isolation = (runtime.get("lab_selection", {}).get("selected") or {}).get("docker_isolation")
    if isolation is None:
        return []
    namespace = isolation["namespace"]
    fixed = isolation["fixed_resources"]
    checks = [
        (
            "container",
            "ps",
            (
                f"name=^/{namespace}([_.-].*)?$",
                f"label=com.docker.compose.project={isolation['compose_project']}",
                *(f"name=^/{name}$" for name in map(re.escape, fixed.get("containers", []))),
                *(f"label=com.docker.compose.project={name}"
                  for name in fixed.get("compose_projects", [])),
            ),
        ),
        (
            "network",
            "network",
            (
                f"name=^{namespace}([_.-].*)?$",
                f"label=com.docker.compose.project={isolation['compose_project']}",
                *(f"name=^{re.escape(name)}$" for name in fixed.get("networks", [])),
                *(f"label=com.docker.compose.project={name}"
                  for name in fixed.get("compose_projects", [])),
            ),
        ),
        (
            "volume",
            "volume",
            (
                f"name=^{namespace}([_.-].*)?$",
                f"label=com.docker.compose.project={isolation['compose_project']}",
                *(f"name=^{re.escape(name)}$" for name in fixed.get("volumes", [])),
                *(f"label=com.docker.compose.project={name}"
                  for name in fixed.get("compose_projects", [])),
            ),
        ),
    ]
    residue: list[str] = []
    try:
        for kind, noun, queries in checks:
            for query in dict.fromkeys(queries):
                argv = (
                    ["docker", "ps", "-aq", "--filter", query]
                    if noun == "ps"
                    else ["docker", noun, "ls", "-q", "--filter", query]
                )
                check = subprocess.run(
                    argv, capture_output=True, text=True,
                    timeout=4, stdin=subprocess.DEVNULL,
                )
                if check.returncode != 0:
                    return [f"{kind}:probe_failed"]
                if check.stdout.strip():
                    residue.append(f"{kind}:{query}")
    except (OSError, subprocess.TimeoutExpired):
        return [f"{kind}:probe_failed"]
    return residue


def _docker_quiescence(runtime: dict[str, Any]) -> bool:
    return not _docker_resource_residue(runtime)


def _wait_owner_mandatory_exposures(
    task: TaskContext,
    runtime: dict[str, Any],
) -> list[str]:
    exposures: list[str] = []
    if guest_dispatch.is_guest_runtime(runtime):
        exposures.append("guest_worker")
    vm_job = task.data.get("vm_job")
    if isinstance(vm_job, dict) and vm_job.get("protocol") == "devroom-vm-job-v1":
        exposures.append("vm_job")
    if _uses_native_ios_lifecycle(task):
        exposures.append("native_ios")
    for field in ("shared_resources", "resource_claims"):
        for resource in task.data.get(field) or ():
            if isinstance(resource, str) and resource:
                exposures.append(f"shared_resource:{resource}")
    for key in (
        "active_service",
        "service",
        "services",
        "active_transaction",
        "transaction",
        "active_job",
        "job",
        "job_receipt",
    ):
        if runtime.get(key):
            exposures.append(f"runtime:{key}")
    return list(dict.fromkeys(exposures))


def _write_wait_owner_checkpoint(
    task: TaskContext,
    runtime: dict[str, Any],
    result: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    evidence = []
    for item in result.get("tests", []):
        if not isinstance(item, dict):
            continue
        value = item.get("evidence_path")
        path = _absolute(value, task.root) if isinstance(value, str) else None
        if path is not None and _evidence_in_task(task, value):
            evidence.append({"path": str(path), "sha256": sha256_file(path)})
    checkpoint = lifecycle.make_checkpoint(
        task_id=task.task_id,
        attempt=task.attempt,
        status="WAIT_OWNER",
        result_status="NEEDS_INPUT",
        result_path=str(task.result_path),
        result_sha256=sha256_file(task.result_path),
        evidence=evidence,
        session={
            "thread_id": runtime.get("thread_id"),
            "turn_id": runtime.get("turn_id"),
        },
        terminal=_terminal_from_runtime(runtime),
        next_work=True,
        reservation_id=str(runtime.get("reservation_id") or ""),
        evidence_root=task.task_dir,
    )
    path = task.task_dir / "wait-owner-checkpoint.json"
    durability = lifecycle.write_checkpoint_atomic(
        path,
        checkpoint,
        root=task.root,
    )
    runtime["wait_owner_checkpoint"] = durability
    return checkpoint, durability


def _release_proven_wait_owner_reservation(
    task: TaskContext,
    runtime: dict[str, Any],
    event: dict[str, Any],
    *,
    apply: bool = True,
) -> dict[str, Any]:
    """Return an idle Host lease without signaling a live Worker.

    This is intentionally a narrow recovery path. The durable NEEDS_INPUT event
    and checkpoint remain pending while only an already-exited Host Worker's
    admission reservation is released.
    """

    with attempt_lock(task.task_dir):
        task = task_context(task.task_id, root=task.root)
        runtime = load_runtime(task)
        existing_release = runtime.get("wait_owner_release")
        if (
            isinstance(existing_release, dict)
            and existing_release.get("state") == "RELEASED"
            and existing_release.get("event_id") == event.get("event_id")
        ):
            return existing_release
        if guest_dispatch.is_guest_runtime(runtime):
            return {"state": "RETAINED", "reason": "host_only_path"}
        validation = validate_result(task, runtime.get("result_baseline"))
        if not _event_question_matches(event, task, runtime, validation):
            return {
                "state": "RETAINED",
                "reason": "needs_input_event_identity_mismatch",
            }
        result = validation["result"]
        reservation_id = runtime.get("reservation_id")
        if not isinstance(reservation_id, str):
            return {"state": "RETAINED", "reason": "reservation_identity_missing"}
        reservation = _reservation_record(task, reservation_id)
        if isinstance(reservation, dict) and reservation.get("state") == "released":
            runtime["status"] = WAIT_OWNER_RELEASED_STATUS
            runtime["admission_release"] = reservation
            release = {
                "schema_version": 1,
                "state": "RELEASED",
                "event_id": event.get("event_id"),
                "reservation_id": reservation_id,
                "released_at": reservation.get("released_at"),
                "reason": "durable reservation release already recorded",
            }
            runtime["wait_owner_release"] = release
            save_runtime(task, runtime)
            return release

        process = _process_exit_receipt(runtime)
        runtime["wait_owner_process_exit"] = process
        if not process["stopped"]:
            release = {
                "schema_version": 1,
                "state": "QUARANTINED",
                "event_id": event.get("event_id"),
                "reservation_id": reservation_id,
                "reason": "recorded_process_still_live_or_unknown",
                "process_exit": process,
            }
            runtime["wait_owner_release"] = release
            save_runtime(task, runtime)
            return release

        mandatory_exposures = _wait_owner_mandatory_exposures(task, runtime)
        if mandatory_exposures:
            release = {
                "schema_version": 1,
                "state": "QUARANTINED",
                "event_id": event.get("event_id"),
                "reservation_id": reservation_id,
                "reason": "mandatory_exposure_still_active",
                "mandatory_exposures": mandatory_exposures,
            }
            runtime["wait_owner_release"] = release
            save_runtime(task, runtime)
            return release

        _apply_task_cleanup(task, runtime)
        residue = _docker_resource_residue(runtime)
        mandatory_exposures.extend(f"docker:{item}" for item in residue)
        checkpoint, durability = _write_wait_owner_checkpoint(task, runtime, result)
        decision = lifecycle.wait_owner_release_decision(
            task_id=task.task_id,
            attempt=task.attempt,
            owner_event=event,
            checkpoint=checkpoint,
            reservation=reservation,
            process_exit=process,
            recorded_identities=(
                reservation.get("owned_processes", [])
                if isinstance(reservation, dict)
                else []
            ),
            cleanup_receipt=runtime.get("cleanup_receipt"),
            mandatory_exposures=mandatory_exposures,
        )
        runtime["wait_owner_release_decision"] = decision
        if not decision["allowed"]:
            release = {
                "schema_version": 1,
                "state": "QUARANTINED",
                "event_id": event.get("event_id"),
                "reservation_id": reservation_id,
                "reason": decision["reason"],
                "blockers": decision["blockers"],
                "checkpoint": durability,
            }
            runtime["wait_owner_release"] = release
            save_runtime(task, runtime)
            return release
        if not apply:
            return {
                "schema_version": 1,
                "state": "READY",
                "event_id": event.get("event_id"),
                "reservation_id": reservation_id,
                "decision": decision,
                "checkpoint": durability,
            }

        _record_request_end(runtime, process)
        runtime.pop("release_blocked", None)
        save_runtime(task, runtime)
        try:
            released = AdmissionStore(task.root).release(
                reservation_id,
                owner=str(runtime.get("reservation_owner") or _admission_owner()),
                owned_processes_stopped=True,
            )
        except AdmissionError as exc:
            release = {
                "schema_version": 1,
                "state": "QUARANTINED",
                "event_id": event.get("event_id"),
                "reservation_id": reservation_id,
                "reason": "reservation_release_not_proven",
                "error": str(exc)[:500],
                "checkpoint": durability,
            }
            runtime["wait_owner_release"] = release
            runtime["release_blocked"] = "reservation_release_not_proven"
            save_runtime(task, runtime)
            return release
        runtime["status"] = WAIT_OWNER_RELEASED_STATUS
        runtime["admission_release"] = released
        release = {
            "schema_version": 1,
            "state": "RELEASED",
            "event_id": event.get("event_id"),
            "question_id": (event.get("question") or {}).get("question_id"),
            "reservation_id": reservation_id,
            "released_at": released.get("released_at"),
            "checkpoint": durability,
            "decision": decision,
            "owner_event_retained": True,
        }
        runtime["wait_owner_release"] = release
        save_runtime(task, runtime)
        return release


def _attempt_release_proven_wait_owner(
    task: TaskContext,
    event: dict[str, Any],
) -> None:
    try:
        _release_proven_wait_owner_reservation(task, load_runtime(task), event)
    except (OSError, RoomError, EventError, AdmissionError, lifecycle.LifecycleError) as exc:
        try:
            with attempt_lock(task.task_dir):
                task = task_context(task.task_id, root=task.root)
                runtime = load_runtime(task)
                runtime["wait_owner_release_error"] = {
                    "type": type(exc).__name__,
                    "message": str(exc)[:500],
                }
                save_runtime(task, runtime)
        except (OSError, RoomError):
            pass


def _release_v3_reservation(
    task: TaskContext,
    runtime: dict[str, Any],
) -> dict[str, Any] | None:
    reservation_id = runtime.get("reservation_id")
    if not isinstance(reservation_id, str):
        return None
    reservation = _active_reservation_for_task(task, reservation_id)
    if reservation is None:
        record = _reservation_record(task, reservation_id)
        if isinstance(record, dict) and record.get("state") == "released":
            runtime["admission_release"] = record
            return record
        runtime["status"] = "STOP_PENDING"
        runtime["release_blocked"] = "reservation_missing_or_not_active"
        save_runtime(task, runtime)
        return None
    process = _process_exit_receipt(runtime)
    if not process["stopped"]:
        runtime["status"] = "STOP_PENDING"
        runtime["process_exit_receipt"] = process
        save_runtime(task, runtime)
        return None
    _record_request_end(runtime, process)
    cleanup = runtime.get("cleanup_receipt")
    if not (
        isinstance(cleanup, dict)
        and cleanup.get("task_id") == task.task_id
        and cleanup.get("proven") is True
        and cleanup.get("applied") is True
        and (
            cleanup.get("results")
            or cleanup.get("declaration") == "explicit-empty"
        )
    ):
        runtime["status"] = "STOP_PENDING"
        runtime["release_blocked"] = "cleanup_not_proven"
        save_runtime(task, runtime)
        return None
    residue = _docker_resource_residue(runtime)
    if residue:
        runtime["status"] = "STOP_PENDING"
        runtime["release_blocked"] = (
            "docker_task_containers_not_verified_removed"
            if any(item.startswith("container:") for item in residue)
            else "docker_task_resources_not_verified_removed"
        )
        runtime["docker_resource_residue"] = residue[:24]
        save_runtime(task, runtime)
        return None
    runtime.pop("docker_resource_residue", None)
    vm_job = task.data.get("vm_job")
    if isinstance(vm_job, dict) and vm_job.get("protocol") == "devroom-vm-job-v1":
        from devroom_vm_job import release_allowed

        if not release_allowed(
            task, reservation_id, reservation_attempt=reservation.get("attempt")
        ):
            runtime["status"] = "STOP_PENDING"
            runtime["release_blocked"] = "vm_job_cleanup_or_power_not_verified"
            save_runtime(task, runtime)
            return None
    if _uses_native_ios_lifecycle(task):
        from devroom_native_execution import native_job_release_allowed

        if not native_job_release_allowed(task, reservation_id, reservation.get("attempt")):
            runtime["status"] = "STOP_PENDING"
            runtime["release_blocked"] = "native_ios_shutdown_not_proven"
            save_runtime(task, runtime)
            return None
    runtime.pop("release_blocked", None)
    save_runtime(task, runtime)
    try:
        released = AdmissionStore(task.root).release(
            reservation_id,
            owner=str(runtime.get("reservation_owner") or _admission_owner()),
            owned_processes_stopped=True,
        )
    except AdmissionError as exc:
        runtime["status"] = "STOP_PENDING"
        runtime["admission_release_error"] = str(exc)[:500]
        save_runtime(task, runtime)
        return None
    runtime["admission_release"] = released
    runtime["process_exit_receipt"] = process
    return released


def _set_terminal_lifecycle_status(task: TaskContext, runtime: dict[str, Any]) -> None:
    if (
        runtime.get("window_id")
        and (runtime.get("terminal_close") or {}).get("state") not in TERMINAL_CLOSED_STATES
    ):
        runtime["status"] = "CLOSE_PENDING"
    else:
        runtime["status"] = runtime["completion_status"]
        _event_inbox(task.root).resolve_incidents(f"lifecycle:{task.task_id}:")
    save_runtime(task, runtime)


def _finalize_terminal(
    task: TaskContext, runtime: dict[str, Any], checkpoint: dict[str, Any], durability: dict[str, Any],
    *, outcome: str,
) -> None:
    runtime["completion_status"] = outcome
    runtime["terminal_close_checkpoint"] = durability
    _set_terminal_lifecycle_status(task, runtime)
    if runtime["status"] == "CLOSE_PENDING":
        _finish_terminal_close(task, runtime, checkpoint, durability)
        _set_terminal_lifecycle_status(task, runtime)


def _retry_terminal_close_locked(task: TaskContext, runtime: dict[str, Any]) -> dict[str, Any]:
    if runtime.get("attempt") != task.attempt:
        raise RoomError("Cannot close Terminal for a mismatched attempt")
    if not runtime.get("completion_status"):
        raise RoomError("Worker execution has not been finalized; use accept or stop")
    if runtime.get("status") != "CLOSE_PENDING":
        return runtime
    if not _process_exit_receipt(runtime)["stopped"]:
        raise RoomError("Worker process exit is no longer proven")
    durability = runtime["terminal_close_checkpoint"]
    checkpoint = read_json(Path(durability["path"]))
    lifecycle.validate_checkpoint(checkpoint)
    if checkpoint.get("task_id") != task.task_id or checkpoint.get("attempt") != task.attempt:
        raise RoomError("Terminal close checkpoint does not match the task attempt")
    _finish_terminal_close(task, runtime, checkpoint, durability)
    _set_terminal_lifecycle_status(task, runtime)
    return runtime


def close_task(task_id: str) -> dict[str, Any]:
    task = task_context(task_id)
    with attempt_lock(task.task_dir):
        task = task_context(task_id)
        return _retry_terminal_close_locked(task, load_runtime(task))


def _finalize_guest_acceptance(task, runtime, decision, supervisor):
    if _has_same_session_continuation(task):
        raise RoomError("Guest VM jobs require a new task for additional work")
    checkpoint = task.task_dir / "guest-checkpoint.json"
    receipt_path = task.task_dir / "vm-job" / f"attempt-{task.attempt}" / "receipt.json"
    atomic_write_json(checkpoint, {
        "schema_version": 1,
        "task_id": task.task_id,
        "project_id": task.project_id,
        "attempt": task.attempt,
        "reservation_id": runtime["reservation_id"],
        "job_key": supervisor["job_key"],
        "accepted_at": decision["accepted_at"],
        "result_sha256": decision["result_sha256"],
        "vm_receipt_sha256": sha256_file(receipt_path),
    })
    runtime["accepted_at"] = decision["accepted_at"]
    runtime["guest_checkpoint"] = {"path": str(checkpoint), "sha256": sha256_file(checkpoint)}
    runtime["status"] = "ACCEPTED_CHECKPOINTED"
    save_runtime(task, runtime)
    _apply_task_cleanup(task, runtime)
    if _release_v3_reservation(task, runtime) is None:
        runtime["status"] = "ACCEPT_PENDING_RELEASE"
        save_runtime(task, runtime)
        return
    admission = AdmissionStore(task.root)
    try:
        if not any(row["task_id"] == task.task_id and row["accepted"]
                   for row in admission.read_queue()["tasks"]):
            admission.mark_accepted(task.task_id)
    except AdmissionError as exc:
        runtime["admission_accept_error"] = str(exc)[:500]
        runtime["status"] = "ACCEPT_PENDING_RELEASE"
        save_runtime(task, runtime)
        return
    runtime["admission_dependency_accepted"] = True
    runtime["completion_status"] = "ACCEPTED"
    _set_terminal_lifecycle_status(task, runtime)


def accept_task(task_id: str) -> dict[str, Any]:
    task = task_context(task_id)
    decision: dict[str, Any]
    should_drain = False
    with attempt_lock(task.task_dir):
        task = task_context(task_id)
        runtime = load_runtime(task)
        if runtime.get("attempt") != task.attempt:
            raise RoomError("Cannot accept a mismatched task attempt")
        guest_runtime = guest_dispatch.is_guest_runtime(runtime)
        has_acceptance = (task.task_dir / "acceptance.json").is_file()
        if not has_acceptance and not guest_runtime:
            thread_state = _thread_status(task, runtime)
            if thread_state.get("state") != "completed":
                raise RoomError("Cannot accept before the mapped turn completes")
        validation = validate_result(task, runtime.get("result_baseline"))
        if validation["state"] != "VALID":
            raise RoomError(f"Cannot accept result in state {validation['state']}")
        result = validation["result"]
        if result.get("status") != "READY_FOR_REVIEW":
            raise RoomError("Only READY_FOR_REVIEW can be accepted")
        if guest_runtime:
            supervisor = guest_dispatch.receipt_for_runtime(task, runtime)
            process_present = guest_dispatch.process_is_owned(
                runtime.get("pid"), runtime.get("pid_fingerprint")
            )
            if process_present or not (
                isinstance(supervisor, dict)
                and supervisor.get("state") == "COMPLETED"
                and supervisor.get("exit_code") == 0
            ):
                raise RoomError(
                    "Cannot accept before the owned Guest supervisor completes"
                )
        existing_decision = _matching_acceptance_receipt(task, validation)
        if existing_decision is not None and runtime.get("completion_status") == "ACCEPTED":
            return {**existing_decision, "runtime_status": runtime["status"]}
        if runtime.get("cancelled_event_id") or runtime.get("completion_status"):
            raise RoomError("Worker has already been finalized")
        if existing_decision is None:
            if has_acceptance and not guest_runtime:
                thread_state = _thread_status(task, runtime)
                if thread_state.get("state") != "completed":
                    raise RoomError("Cannot accept before the mapped turn completes")
            decision = {
                "schema_version": 1,
                "decision": "ACCEPTED",
                "task_id": task.task_id,
                "attempt": task.attempt,
                "result_sha256": validation["signature"]["sha256"],
                "accepted_at": utc_now(),
                "checks": [
                    {
                        "check_id": check["id"],
                        "command_argv": check["command_argv"],
                        "evidence_sha256": sha256_file(
                            _absolute(
                                next(
                                    test["evidence_path"]
                                    for test in result["tests"]
                                    if test.get("check_id") == check["id"]
                                ),
                                task.root,
                            )
                        ),
                    }
                    for check in task.acceptance
                ],
            }
            atomic_write_json(task.task_dir / "acceptance.json", decision)
        else:
            decision = existing_decision
        _event_inbox(task.root).acknowledge_matching(
            task_id=task.task_id,
            attempt=task.attempt,
            types={"READY_FOR_REVIEW"},
            decision="ACCEPTED_BY_BOSS",
            details={"result_sha256": decision["result_sha256"]},
        )
        if guest_runtime:
            _finalize_guest_acceptance(task, runtime, decision, supervisor)
            return {**decision, "runtime_status": runtime["status"]}
        if (
            runtime.get("reservation_id")
            or runtime.get("controller_mode") == "admission"
        ):
            if not runtime.get("reservation_id"):
                raise RoomError(
                    "V3 accepted run has no durable admission reservation"
                )
            same_session = _has_same_session_continuation(task)
            checkpoint, durability = _load_or_write_acceptance_checkpoint(
                task,
                runtime,
                result,
                next_work=same_session,
            )
            runtime["accepted_at"] = decision["accepted_at"]
            if same_session:
                runtime["status"] = CONTINUATION_ACTIVE_STATUS
                runtime["continuation"] = {
                    "mode": "same_session",
                    "checkpoint_id": checkpoint["checkpoint_id"],
                    "reservation_id": runtime["reservation_id"],
                }
                save_runtime(task, runtime)
                _event_inbox(task.root).resolve_incidents(
                    f"lifecycle:{task.task_id}:"
                )
                decision["runtime_status"] = runtime["status"]
                return decision
            runtime["status"] = "ACCEPTED_CHECKPOINTED"
            save_runtime(task, runtime)
            process = _process_exit_receipt(runtime)
            if not process["stopped"]:
                _stop_runtime_processes(runtime)
                process = _wait_for_owned_exit(runtime, timeout=8)
            runtime["process_exit_receipt"] = process
            if not process["stopped"]:
                runtime["status"] = "ACCEPT_PENDING_STOP"
                save_runtime(task, runtime)
                decision["runtime_status"] = runtime["status"]
                return decision
            runtime["tty_restore"] = _tty_restore_receipt(runtime)
            if runtime["tty_restore"]["state"] == "UNPROVEN":
                runtime["status"] = "ACCEPT_PENDING_RELEASE"
                runtime["release_blocked"] = "tty_restore_not_proven"
                save_runtime(task, runtime)
                return {**decision, "runtime_status": runtime["status"]}
            runtime.pop("release_blocked", None)
            _apply_task_cleanup(task, runtime)
            save_runtime(task, runtime)
            released = _release_v3_reservation(task, runtime)
            accepted_dependency = False
            if released is not None:
                try:
                    current = next(
                        (
                            item
                            for item in AdmissionStore(task.root).read_queue()["tasks"]
                            if item["task_id"] == task.task_id
                        ),
                        None,
                    )
                    if isinstance(current, dict) and current.get("accepted"):
                        accepted_dependency = True
                    else:
                        AdmissionStore(task.root).mark_accepted(task.task_id)
                        accepted_dependency = True
                except AdmissionError as exc:
                    runtime["admission_accept_error"] = str(exc)[:500]
            runtime["admission_dependency_accepted"] = accepted_dependency
            if accepted_dependency:
                _finalize_terminal(task, runtime, checkpoint, durability, outcome="ACCEPTED")
                should_drain = True
            else:
                runtime["status"] = "ACCEPT_PENDING_RELEASE"
                save_runtime(task, runtime)
            decision["runtime_status"] = runtime["status"]
        else:
            runtime["status"] = "ACCEPTED"
            runtime["accepted_at"] = decision["accepted_at"]
            save_runtime(task, runtime)
    if should_drain:
        drain_admission(root=task.root, project_ids={task.project_id})
    return decision


def resume_task(task_id: str) -> dict[str, Any]:
    task = task_context(task_id)
    with attempt_lock(task.task_dir):
        task = task_context(task_id)
        runtime = load_runtime(task)
        if runtime.get("attempt") != task.attempt:
            raise RoomError("Cannot resume a mismatched task attempt")
        if guest_dispatch.is_guest_runtime(runtime):
            raise RoomError("Guest VM jobs do not have a Host Codex session to resume")
        is_v3_runtime = (
            runtime.get("controller_mode") == "admission"
            or runtime.get("credential_binding") is not None
        )
        _assert_worker_can_run(task, runtime)
        if is_v3_runtime and runtime.get("status") in {
            "ACCEPT_PENDING_STOP",
            "ACCEPT_PENDING_RELEASE",
            "STOPPING",
            "STOP_PENDING",
            "STOPPED",
            "ACCEPTED",
        }:
            raise RoomError(
                "Runtime is in a terminal/pending lifecycle state; retry accept or stop"
            )
        _require_active_reservation(task, runtime)
        pending_turn_send = runtime.get("status") == "TURN_SEND_PENDING"
        if not pending_turn_send:
            _assert_turn_send_reconciled(runtime)
        if runtime.get("credential_binding") is not None or runtime.get(
            "controller_mode"
        ) == "admission":
            runtime = _verify_runtime_credential(task, runtime)
            save_runtime(task, runtime)
        worker_home = _materialize_bound_worker_home(task, runtime)
        runtime = _resume_server_and_thread(task, worker_home, runtime)
        if pending_turn_send:
            runtime = _reconcile_pending_turn_send(task, runtime)
            _assert_turn_send_reconciled(runtime)
        validation = validate_result(task, runtime.get("result_baseline"))
        if runtime.get("status") != CONTINUATION_ACTIVE_STATUS:
            if _matching_acceptance_receipt(task, validation) is not None:
                runtime["status"] = "ACCEPTED"
            else:
                runtime["status"] = "RESUMED"
        save_runtime(task, runtime)
        _event_inbox(task.root).acknowledge_matching(
            task_id=task.task_id,
            attempt=task.attempt,
            types={"RUNTIME_PROBLEM"},
            decision="RESUMED_BY_BOSS",
        )
        return runtime


def _stop_terminal_checkpoint(
    task: TaskContext, runtime: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    # Explicit STOP gets its own close authorization. Keep acceptance, result,
    # evidence and any continuation checkpoint intact.
    path = task.task_dir / "terminal-stop.json"
    checkpoint = None
    if path.is_file():
        checkpoint = read_json(path)
        lifecycle.validate_checkpoint(checkpoint)
        terminal = checkpoint["terminal"]
        if (
            checkpoint["task_id"] != task.task_id
            or checkpoint["attempt"] != task.attempt
            or terminal["tui"] != _terminal_from_runtime(runtime)["tui"]
            or terminal["tty"] != runtime.get("tty")
            or terminal["window_id"] != runtime.get("window_id")
        ):
            checkpoint = None
    if checkpoint is None:
        checkpoint = lifecycle.make_checkpoint(
            task_id=task.task_id, attempt=task.attempt, status="STOPPED",
            result_status="PRESERVED", result_path=str(task.result_path),
            result_sha256=sha256_file(task.result_path) if task.result_path.is_file() else None,
            evidence=[], session={"thread_id": runtime.get("thread_id"), "turn_id": runtime.get("turn_id")},
            terminal=_terminal_from_runtime(runtime), next_work=False,
            reservation_id=runtime.get("reservation_id"),
        )
    durability = lifecycle.write_checkpoint_atomic(path, checkpoint, root=task.root)
    return checkpoint, durability


def _stop_task_locked(
    task: TaskContext, runtime: dict[str, Any], *, outcome: str = "STOPPED",
) -> dict[str, Any]:
    if runtime.get("attempt") != task.attempt:
        raise RoomError("Cannot stop a mismatched task attempt")
    if runtime.get("completion_status"):
        return _retry_terminal_close_locked(task, runtime)
    if runtime.get("status") == "STOPPED" and _process_exit_receipt(runtime)["stopped"]:
        return runtime
    outcome = runtime.setdefault("stop_outcome", outcome)
    runtime["status"] = "STOPPING"
    runtime.pop("stopped_at", None)
    runtime.pop("release_blocked", None)
    _refresh_tui_processes(runtime)
    save_runtime(task, runtime)
    process = _process_exit_receipt(runtime)
    sent = []
    if not process["stopped"]:
        sent = _stop_runtime_processes(runtime)
        _refresh_tui_processes(runtime)
        process = _wait_for_owned_exit(runtime, timeout=8)
    runtime["stop_receipt"] = {"signaled": sent, "process_exit": process}
    runtime["process_exit_receipt"] = process
    if not process["stopped"]:
        runtime["status"] = "STOP_PENDING"
        runtime["release_blocked"] = "process_exit_not_proven"
        save_runtime(task, runtime)
        return runtime

    if not runtime.get("reservation_id"):
        _record_request_end(runtime, process)
    runtime["tty_restore"] = _tty_restore_receipt(runtime)
    if runtime["tty_restore"]["state"] == "UNPROVEN":
        runtime["status"] = "STOP_PENDING"
        runtime["release_blocked"] = "tty_restore_not_proven"
        save_runtime(task, runtime)
        return runtime
    checkpoint = durability = None
    if runtime.get("window_id"):
        try:
            checkpoint, durability = _stop_terminal_checkpoint(task, runtime)
        except (OSError, RoomError, lifecycle.LifecycleError) as exc:
            runtime["status"] = "STOP_PENDING"
            runtime["release_blocked"] = "close_checkpoint_not_durable"
            runtime["terminal_close"] = {"state": "SKIPPED", "reason": str(exc)[:300]}
            save_runtime(task, runtime)
            return runtime
    _apply_task_cleanup(task, runtime)
    save_runtime(task, runtime)
    if runtime["cleanup_receipt"].get("proven") is not True:
        runtime["release_blocked"] = "cleanup_not_proven"
    elif runtime.get("reservation_id") and _release_v3_reservation(task, runtime) is None:
        runtime.setdefault("release_blocked", "reservation_release_not_proven")
    if runtime.get("release_blocked"):
        runtime["status"] = "STOP_PENDING"
        save_runtime(task, runtime)
        return runtime

    runtime["stopped_at"] = utc_now()
    if checkpoint is not None and durability is not None:
        _finalize_terminal(task, runtime, checkpoint, durability, outcome=outcome)
    else:
        runtime["completion_status"] = outcome
        _set_terminal_lifecycle_status(task, runtime)
    return runtime


def stop_task(task_id: str) -> dict[str, Any]:
    task = task_context(task_id)
    with attempt_lock(task.task_dir):
        task = task_context(task_id)
        runtime = load_runtime(task)
        already_finalized = bool(runtime.get("completion_status"))
        finish_acceptance = runtime.get("status") in {
            "ACCEPTED_CHECKPOINTED", "ACCEPT_PENDING_STOP", "ACCEPT_PENDING_RELEASE",
        } and (task.task_dir / "acceptance.json").is_file()
        if not finish_acceptance:
            runtime = _stop_task_locked(task, runtime)
    if finish_acceptance:
        accept_task(task_id)
        return load_runtime(task)
    if not already_finalized and runtime.get("completion_status") == "STOPPED":
        drain_admission(root=task.root, project_ids={task.project_id})
    return runtime


def _optional_stop_task_id(root: Path = ROOT) -> str:
    active: list[str] = []
    for runtime_file in (root / "tasks").glob("*/runtime.json"):
        try:
            value = json.loads(runtime_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(value, dict) or value.get("status") in TERMINAL_TASK_STATUSES:
            continue
        pids = _owned_processes(value)
        if pids and isinstance(value.get("task_id"), str):
            active.append(value["task_id"])
    if len(active) != 1:
        raise RoomError("stop without task-id requires exactly one active task")
    return active[0]


def recover_legacy_workers(
    *,
    root: Path = ROOT,
    task_ids: list[str] | None = None,
    apply: bool = False,
) -> dict[str, Any]:
    root = root.resolve(strict=False)
    requested = set(task_ids or [])
    results: list[dict[str, Any]] = []
    for runtime_file in sorted((root / "tasks").glob("*/runtime.json")):
        try:
            task = load_task(runtime_file.parent / "task.json", root=root)
            runtime = load_runtime(task)
        except RoomError:
            continue
        if requested and task.task_id not in requested:
            continue
        if runtime.get("reservation_id") or runtime.get("controller_mode") == "admission":
            results.append(
                {
                    "task_id": task.task_id,
                    "state": "SKIP",
                    "reason": "not a legacy runtime",
                }
            )
            continue
        validation = validate_result(task, None)
        receipt = _matching_acceptance_receipt(task, validation)
        owned = _runtime_process_records(runtime)
        if receipt is None or not owned:
            results.append(
                {
                    "task_id": task.task_id,
                    "state": "SKIP",
                    "reason": "acceptance or exact process ownership is not proven",
                }
            )
            continue
        if not apply:
            results.append(
                {
                    "task_id": task.task_id,
                    "state": "WOULD_STOP",
                    "owned_pids": [item["pid"] for item in owned],
                }
            )
            continue
        stopped = stop_task(task.task_id)
        results.append(
            {
                "task_id": task.task_id,
                "state": stopped.get("status"),
                "owned_pids": [item["pid"] for item in owned],
            }
        )
    return {
        "schema_version": 1,
        "apply": apply,
        "results": results,
    }


def doctor(root: Path = ROOT) -> dict[str, Any]:
    room_config = read_json(root / "config/room.json")
    workers = room_config.get("workers") or {}
    try:
        version = subprocess.run(
            [codex_binary(), "--version"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
            check=False,
        )
        codex_version = version.stdout.strip() if version.returncode == 0 else "UNAVAILABLE"
    except (OSError, subprocess.SubprocessError, RoomError):
        codex_version = "UNAVAILABLE"
    import importlib.util

    return {
        "root": str(root),
        "codex": codex_version,
        "python": sys.executable,
        "worker_runtime": workers.get("runtime"),
        "model_provider": workers.get("provider"),
        "wire_api": workers.get("wire_api"),
        "base_url": workers.get("base_url"),
        "worker_home_pattern": workers.get("codex_home_pattern"),
        "credential_helper": workers.get("credential_helper"),
        "credential_slot_configured_by_task": True,
        "websockets": importlib.util.find_spec("websockets") is not None,
        "tomli_w": importlib.util.find_spec("tomli_w") is not None,
        "osascript": Path("/usr/bin/osascript").exists(),
        "terminal_app": Path("/System/Applications/Utilities/Terminal.app").exists(),
        "visible_tui_required": workers.get("visible_tui_required"),
    }


def _cmd_scheduler(args: argparse.Namespace) -> int:
    from devroom_scheduler_control import set_local_mode, status

    action = args.scheduler_action
    if action == "status":
        result = status(ROOT)
    elif action == "on":
        result = set_local_mode(ROOT, "MULTI_BOSS")
    else:
        result = set_local_mode(ROOT, "SOLO", args.project)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Local visible Codex worker controller")
    subparsers = parser.add_subparsers(dest="command", required=True, title="commands", metavar="COMMAND")

    scheduler_parser = subparsers.add_parser("scheduler", help="view or change Scheduler mode")
    scheduler_actions = scheduler_parser.add_subparsers(dest="scheduler_action", required=True)
    scheduler_off = scheduler_actions.add_parser("off", help="select SOLO mode")
    scheduler_off.add_argument("--project", required=True)
    scheduler_actions.add_parser("on", help="resume fair sharing across BOSS projects")
    scheduler_actions.add_parser("status", help="show mode and active workloads")
    scheduler_parser.set_defaults(handler=_cmd_scheduler)

    doctor_parser = subparsers.add_parser("doctor", help="check local prerequisites and room configuration")
    doctor_parser.set_defaults(handler=lambda _args: _cmd_doctor())

    dispatch_parser = subparsers.add_parser("dispatch", help="register a task packet and request a worker")
    dispatch_parser.add_argument("task_file")
    dispatch_parser.add_argument(
        "--legacy-event-wait",
        action="store_true",
        help="explicitly permit a policy-allowlisted legacy EVENT_WAIT packet",
    )
    dispatch_parser.set_defaults(
        handler=lambda args: _cmd_dispatch(
            args.task_file,
            args.legacy_event_wait,
        )
    )

    dispatch_batch_parser = subparsers.add_parser(
        "dispatch-batch",
        help="register task packets atomically, then dispatch disjoint work concurrently",
    )
    dispatch_batch_parser.add_argument("task_files", nargs="+")
    dispatch_batch_parser.set_defaults(
        handler=lambda args: _cmd_dispatch_batch(args.task_files)
    )

    drain_parser = subparsers.add_parser(
        "drain",
        help="schedule queue-ready tasks without waiting on model output",
    )
    drain_parser.add_argument(
        "--task-id",
        action="append",
        dest="task_ids",
        help="drain only this admitted task ID; repeat for multiple IDs",
    )
    drain_parser.set_defaults(handler=lambda args: _cmd_drain(args.task_ids))

    queue_parser = subparsers.add_parser(
        "queue",
        help="show admission state, block reasons, reservations, and key cursors",
    )
    queue_parser.add_argument("--json", action="store_true")
    queue_parser.set_defaults(handler=lambda args: _cmd_queue(args.json))

    policy_parser = subparsers.add_parser(
        "policy",
        aliases=["v3-policy"],
        help="show effective worker admission settings without credential values",
    )
    policy_parser.add_argument("--json", action="store_true")
    policy_parser.set_defaults(handler=lambda args: _cmd_v3_policy(args.json))

    status_parser = subparsers.add_parser("status", help="show progress for one task")
    status_parser.add_argument("task_id", nargs="?")
    status_parser.set_defaults(handler=lambda args: _cmd_status(args.task_id))

    wait_parser = subparsers.add_parser("wait", help="wait for an update on a task")
    wait_parser.add_argument("task_id")
    wait_parser.add_argument("--timeout", type=float, default=30)
    wait_parser.set_defaults(handler=lambda args: _cmd_wait(args.task_id, args.timeout))

    watch_parser = subparsers.add_parser(
        "watch",
        help="ACTIVE_WAIT across all active tasks until one event needs BOSS action",
    )
    watch_parser.add_argument(
        "--timeout",
        type=float,
        default=900,
        help="idle timeout in seconds; default 900, separate from health checks",
    )
    watch_parser.add_argument(
        "--task-id",
        action="append",
        dest="task_ids",
        help="watch only this task; repeat for multiple tasks (default: all active)",
    )
    watch_parser.set_defaults(
        handler=lambda args: _cmd_watch(args.timeout, args.task_ids)
    )

    inbox_parser = subparsers.add_parser(
        "inbox",
        help="List pending or delivered-but-unacknowledged BOSS events",
    )
    inbox_parser.add_argument("--task-id", help="filter by exact task ID")
    inbox_parser.add_argument(
        "--json",
        action="store_true",
        help="print sanitized durable event JSON",
    )
    inbox_parser.set_defaults(
        handler=lambda args: _cmd_inbox(args.task_id, args.json)
    )

    answer_parser = subparsers.add_parser(
        "answer",
        help="Persist a BOSS answer and follow up the exact NEEDS_INPUT thread",
    )
    answer_parser.add_argument("event_id", help="NEEDS_INPUT event ID from watch/inbox")
    answer_parser.add_argument(
        "answer_file",
        help="existing BOSS answer file inside the room root",
    )
    answer_parser.set_defaults(
        handler=lambda args: _cmd_answer(args.event_id, args.answer_file)
    )

    ack_parser = subparsers.add_parser(
        "ack",
        help="Record a durable BOSS decision and acknowledge one current event",
    )
    ack_parser.add_argument("event_id", help="event ID after BOSS action")
    ack_parser.add_argument(
        "--decision",
        required=True,
        help="short durable decision label, for example REVIEWED or RESUME_PENDING",
    )
    ack_parser.set_defaults(
        handler=lambda args: _cmd_ack(args.event_id, args.decision)
    )

    cancel_parser = subparsers.add_parser(
        "cancel",
        help="Cancel a NEEDS_INPUT event and finalize its exact Worker attempt",
    )
    cancel_parser.add_argument("event_id", help="event ID to cancel explicitly")
    cancel_parser.add_argument(
        "--reason",
        required=True,
        help="short cancellation reason recorded in the durable decision",
    )
    cancel_parser.set_defaults(
        handler=lambda args: _cmd_cancel(args.event_id, args.reason)
    )

    followup_parser = subparsers.add_parser("followup", help="send new instructions to an existing worker")
    followup_parser.add_argument("task_id")
    followup_parser.add_argument("instruction_file")
    followup_parser.set_defaults(
        handler=lambda args: _cmd_followup(args.task_id, args.instruction_file)
    )

    accept_parser = subparsers.add_parser("accept", help="record acceptance of a completed task")
    accept_parser.add_argument("task_id")
    accept_parser.set_defaults(handler=lambda args: _cmd_accept(args.task_id))

    resume_parser = subparsers.add_parser("resume", help="resume an eligible worker attempt")
    resume_parser.add_argument("task_id")
    resume_parser.set_defaults(handler=lambda args: _cmd_resume(args.task_id))

    stop_parser = subparsers.add_parser("stop", help="request a stop for the selected task")
    stop_parser.add_argument("task_id", nargs="?")
    stop_parser.set_defaults(handler=lambda args: _cmd_stop(args.task_id))
    close_parser = subparsers.add_parser("close", help="Retry only a finalized worker's Terminal window")
    close_parser.add_argument("task_id")
    close_parser.set_defaults(handler=lambda args: _cmd_close(args.task_id))

    recover_parser = subparsers.add_parser(
        "recover-legacy",
        help="dry-run or clean accepted legacy workers with proven task ownership",
    )
    recover_parser.add_argument("--task-id", action="append", dest="task_ids")
    recover_parser.add_argument("--apply", action="store_true")
    recover_parser.set_defaults(
        handler=lambda args: _cmd_recover_legacy(args.task_ids, args.apply)
    )

    native_serve_parser = subparsers.add_parser(
        "native-serve",
        help="serve one fixed native job from the current admitted BOSS thread",
    )
    native_serve_parser.add_argument("task_id")
    native_serve_parser.add_argument("job_id")
    native_serve_parser.set_defaults(
        handler=lambda args: _cmd_native_serve(args.task_id, args.job_id)
    )

    native_request_parser = subparsers.add_parser(
        "native-request",
        help="submit the exact controller grant and wait for the native receipt",
    )
    native_request_parser.add_argument("task_id")
    native_request_parser.add_argument("job_id")
    native_request_parser.set_defaults(
        handler=lambda args: _cmd_native_request(args.task_id, args.job_id)
    )
    from devroom_boss_cli import add_parser

    add_parser(subparsers)
    return parser


def _cmd_doctor() -> int:
    print(json.dumps(doctor(), indent=2))
    return 0


def _cmd_dispatch(task_file: str, legacy_event_wait: bool) -> int:
    runtime = dispatch(task_file, legacy_event_wait=legacy_event_wait)
    if runtime.get("status") == "QUEUED":
        print(
            f"QUEUED {runtime['task_id']} attempt={runtime['attempt']} "
            f"reason={runtime.get('queue_reason')}"
        )
        return 0
    print(
        f"DISPATCHED {runtime['task_id']} attempt={runtime['attempt']} "
        f"thread={runtime['thread_id']} turn={runtime['turn_id']} status={runtime['status']}"
    )
    return 0


def _cmd_dispatch_batch(task_files: list[str]) -> int:
    result = dispatch_batch(task_files)
    for runtime in result["results"]:
        if runtime.get("status") == "QUEUED":
            print(
                f"QUEUED {runtime['task_id']} attempt={runtime['attempt']} "
                f"reason={runtime.get('queue_reason')}"
            )
        else:
            print(
                f"DISPATCHED {runtime['task_id']} attempt={runtime['attempt']} "
                f"thread={runtime.get('thread_id')} turn={runtime.get('turn_id')} "
                f"status={runtime.get('status')}"
            )
    for failure in result.get("failures", []):
        print(f"DISPATCH_FAILED {failure}")
    return 0 if not result.get("failures") else 2


def _cmd_drain(task_ids: list[str] | None) -> int:
    result = drain_admission(root=ROOT, task_ids=task_ids)
    for runtime in result["results"]:
        print(
            f"DRAIN {runtime['task_id']} attempt={runtime['attempt']} "
            f"status={runtime.get('status')}"
        )
    if not result["results"]:
        print("SCHEDULER ACTIVE" if result["mode"] == "background" else "DRAIN EMPTY")
    return 0


def _cmd_queue(as_json: bool) -> int:
    keys = _admission_keys(ROOT)
    queue = AdmissionStore(ROOT).read_queue(
        keys=keys,
        resources=AdmissionStore(ROOT).resource_provider(),
    )
    if as_json:
        print(json.dumps(queue, indent=2))
        return 0
    for task in queue["tasks"]:
        reasons = "; ".join(task.get("block_reasons") or []) or "-"
        print(
            f"QUEUE {task['task_id']} status={task['status']} "
            f"dependencies={','.join(task.get('dependencies') or []) or '-'} "
            f"reason={reasons}"
        )
    return 0


def _cmd_v3_policy(as_json: bool) -> int:
    policy = load_v3_enablement(ROOT)
    if as_json:
        print(json.dumps(policy, indent=2))
    else:
        print(
            f"Worker policy schema={policy['schema_version']} mode={policy['mode']} "
            f"legacy_enabled={policy['legacy_event_wait']['enabled']}"
        )
    return 0


def _cmd_status(task_id: str | None) -> int:
    if not task_id:
        raise RoomError("status requires a task ID")
    line, _ = status_summary(task_id)
    print(line)
    return 0


def _cmd_wait(task_id: str, timeout: float) -> int:
    line, code, _ = wait_for_task(task_id, timeout)
    print(line)
    return code


def _cmd_watch(timeout: float, task_ids: list[str] | None, *, registry=None, boss=None) -> int:
    from devroom_boss import OWNER_EVENTS

    options = {"registry": registry, "boss": boss} if boss else {}
    event, state = watch_room(timeout=timeout, task_ids=task_ids, root=ROOT, **options)
    if event is None:
        print(f"{state} timeout={timeout:g}")
        return 2
    if event["type"] in OWNER_EVENTS:
        print(json.dumps(event, ensure_ascii=False))
    else:
        print(_format_event_line(event))
    return 0


def _cmd_inbox(task_id: str | None, as_json: bool) -> int:
    inbox = _event_inbox()
    events = _reconcile_pending_events(
        inbox,
        ROOT,
        [task_id] if task_id else None,
    )
    if as_json:
        print(json.dumps(events, indent=2, sort_keys=False))
    else:
        for event in events:
            print(_format_event_line(event))
        if not events:
            print("INBOX EMPTY")
    return 0


def _cmd_answer(event_id: str, answer_file: str) -> int:
    runtime = answer_needs_input(event_id, answer_file)
    print(
        f"ANSWERED event={event_id} task={runtime['task_id']} "
        f"attempt={runtime['attempt']} thread={runtime['thread_id']} "
        f"turn={runtime['turn_id']} status={runtime['status']}"
    )
    return 0


def _cmd_ack(event_id: str, decision: str) -> int:
    event = acknowledge_event(event_id, decision)
    print(
        f"ACK {event_id} type={event['type']} task={event['task_id']} "
        f"attempt={event['attempt']} decision={decision}"
    )
    return 0


def _cmd_cancel(event_id: str, reason: str) -> int:
    event = cancel_needs_input(event_id, reason)
    details = (event.get("rejection") or {}).get("details") or {}
    status = details.get("runtime_status")
    suffix = f" runtime={status}" if status else ""
    print(f"CANCELLED {event_id} type={event['type']} task={event['task_id']}{suffix}")
    return 2 if status in {"STOP_PENDING", "CLOSE_PENDING"} else 0


def _cmd_followup(task_id: str, instruction_file: str) -> int:
    runtime = followup(task_id, instruction_file)
    print(
        f"FOLLOWUP {runtime['task_id']} attempt={runtime['attempt']} "
        f"thread={runtime['thread_id']} turn={runtime['turn_id']} status={runtime['status']}"
    )
    return 0


def _cmd_accept(task_id: str) -> int:
    decision = accept_task(task_id)
    print(
        f"ACCEPTED {decision['task_id']} attempt={decision['attempt']} "
        f"result={decision['result_sha256'][:12]} "
        f"runtime={decision.get('runtime_status', 'ACCEPTED')}"
    )
    return 0


def _cmd_resume(task_id: str) -> int:
    runtime = resume_task(task_id)
    print(
        f"RESUMED {runtime['task_id']} attempt={runtime['attempt']} "
        f"thread={runtime['thread_id']} status={runtime['status']}"
    )
    return 0


def _cmd_stop(task_id: str | None) -> int:
    target = task_id or _optional_stop_task_id()
    runtime = stop_task(target)
    receipt = runtime.get("stop_receipt") or {}
    print(
        f"{runtime.get('status', 'UNKNOWN')} {runtime['task_id']} attempt={runtime['attempt']} "
        f"signaled={','.join(receipt.get('signaled', [])) or 'none'}"
    )
    return 0 if runtime.get("status") in {"STOPPED", "ACCEPTED", "FAILED"} else 2


def _cmd_close(task_id: str) -> int:
    runtime = close_task(task_id)
    attempts = len(runtime.get("terminal_close_attempts", []))
    print(f"{runtime['status']} {task_id} attempt={runtime['attempt']} close_attempts={attempts}")
    return 2 if runtime["status"] == "CLOSE_PENDING" else 0


def _cmd_recover_legacy(task_ids: list[str] | None, apply: bool) -> int:
    result = recover_legacy_workers(task_ids=task_ids, apply=apply)
    for item in result["results"]:
        pids = ",".join(str(pid) for pid in item.get("owned_pids", [])) or "-"
        print(
            f"LEGACY {item['task_id']} state={item['state']} "
            f"pids={pids} reason={item.get('reason', '-')}"
        )
    return 0


def _cmd_native_serve(task_id: str, job_id: str) -> int:
    from devroom_native_execution import serve_controller_job

    receipt = serve_controller_job(ROOT, task_id, job_id)
    print(json.dumps(receipt, indent=2, sort_keys=True))
    return 0 if receipt.get("status") == "PASS" else 2


def _cmd_native_request(task_id: str, job_id: str) -> int:
    from devroom_native_execution import request_controller_job

    receipt = request_controller_job(ROOT, task_id, job_id)
    print(json.dumps(receipt, indent=2, sort_keys=True))
    return 0 if receipt.get("status") == "PASS" else 2


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "native-request":
            # This operation exchanges only the matching public job grant and receipt.
            # Controller admission and private writes are confined to native-serve.
            return _cmd_native_request(args.task_id, args.job_id)
        from devroom_boss_cli import run

        return int(run(sys.modules[__name__], args))
    except (
        RoomError,
        EventError,
        AdmissionError,
        lifecycle.LifecycleError,
        NativeJobError,
        guest_dispatch.GuestDispatchError,
    ) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
