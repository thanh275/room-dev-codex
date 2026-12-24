"""Bounded Ubuntu Guest workload adapter for the admission-scoped VM runner.

The controller owns admission, VM power, and release. This module only runs
one fixed Codex CLI workload against one exact, already-launched reservation.
"""
from __future__ import annotations

import base64
from copy import deepcopy
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import time
from typing import Any


RECIPE = "ubuntu-guest-workload-v1"
RESULT_ARTIFACT = "guest-workload-result.json"
OUTPUT_ARTIFACT = "guest-workload-output.bin"
UBUNTU_UUID = "00000001-1234-4ABC-8000-000000000001"
UBUNTU_ENVIRONMENT = "utm-ubuntu"
LOGIN_TASK = "ACT-UBUNTU-GUEST-LOGIN"
ATTACHED_LOGIN_TASK = "ACT-UBUNTU-GUEST-LOGIN-R2"
LOGIN_HOME = "/home/roomuser/.local/share/phong-dev-worker/fallback-login"
LOGIN_ACCOUNT_ID = "openai-login-account"
UBUNTU_CLAIM = "lab:environment:utm-ubuntu"
UTM = "/Applications/UTM.app/Contents/MacOS/utmctl"
GUEST_ROOT = "/home/roomuser/.local/share/phong-dev-worker"
CODEX_PATH = (
    "/home/roomuser/.local/share/phong-dev-worker/"
    "codex-0.175.0-linux-arm64/bin/codex"
)
CODEX_HOME = "/home/roomuser/.local/share/phong-dev-worker/primary"
CODEX_VERSION = "0.175.0"
CODEX_VERSION_OUTPUT = "codex-cli 0.175.0"
CODEX_BINARY_SHA256 = (
    "923388e6efdfe5aad451cbbbbbdb6942e4cb56d760f440a7c412ace24e77a752"
)
VM_WORKLOAD_ORACLE = "pdx-ubuntu-c-smoke-v1"
ORACLE_MARKER = "PDX-UBUNTU-GUEST-BUILD-OK"
ORACLE_SANDBOX_PROFILE = ":workspace"
ORACLE_SANDBOX_MODE = "workspace-write"
MAX_PINNED_FILES = 16
MAX_TRANSFER_BYTES = 32 * 1024 * 1024
MAX_PROMPT_BYTES = 1024 * 1024
MAX_ARTIFACT_BYTES = 8 * 1024 * 1024
MAX_TIMEOUT_SECONDS = 24 * 60 * 60
KEY_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
COMPONENT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
SENSITIVE_OUTPUT_RE = re.compile(
    r"(?i)(?:^|[._-])(?:auth|credential|credentials|key|password|passwd|"
    r"private[._-]?key|secret|secrets|token)(?:$|[._-])"
)


class WorkloadError(RuntimeError):
    """A stable, sanitized workload transport failure."""


@dataclass(frozen=True)
class WorkloadRequest:
    project_id: str
    task_id: str
    attempt: int
    packet_sha256: str
    worker_type: str
    provider: str
    model: str
    prompt: str
    timeout_seconds: int
    pinned_inputs: tuple[dict[str, str], ...]
    declared_output: str | None
    oracle_id: str | None
    outputs: tuple[str, ...]
    acceptance: list[dict[str, Any]]

    def guest_document(self, reservation_id: str) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "scope": {
                "project_id": self.project_id,
                "task_id": self.task_id,
                "attempt": self.attempt,
                "reservation_id": reservation_id,
                "vm_uuid": UBUNTU_UUID,
                "packet_sha256": self.packet_sha256,
            },
            "worker_type": self.worker_type,
            "model": self.model,
            "timeout_seconds": self.timeout_seconds,
            "prompt": self.prompt,
            "inputs": [dict(item) for item in self.pinned_inputs],
            "declared_output": self.declared_output,
            "oracle_id": self.oracle_id,
        }


def _mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise WorkloadError(f"{label.upper()}_INVALID")
    return value


def _nonempty(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise WorkloadError(f"{label.upper()}_REQUIRED")
    return value


def _positive_int(value: Any, label: str) -> int:
    if type(value) is not int or value < 1:
        raise WorkloadError(f"{label.upper()}_INVALID")
    return value


def _alias(mapping: dict[str, Any], keys: tuple[str, ...]) -> Any:
    found = [mapping[key] for key in keys if mapping.get(key) is not None]
    if not found:
        return None
    if any(value != found[0] for value in found[1:]):
        raise WorkloadError("CONFLICTING_WORKLOAD_ALIASES")
    return found[0]


def _validate_acceptance(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value:
        raise WorkloadError("ACCEPTANCE_REQUIRED")
    normalized: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(value):
        entry = _mapping(item, f"acceptance_{index}")
        check_id = _nonempty(entry.get("id"), f"acceptance_{index}_id")
        if check_id in seen:
            raise WorkloadError("DUPLICATE_ACCEPTANCE_ID")
        seen.add(check_id)
        command = entry.get("command_argv")
        if (
            not isinstance(command, list)
            or not command
            or any(not isinstance(part, str) or not part or "\x00" in part for part in command)
        ):
            raise WorkloadError("ACCEPTANCE_COMMAND_INVALID")
        cwd = entry.get("cwd")
        if not isinstance(cwd, str) or not Path(cwd).is_absolute() or "\x00" in cwd:
            raise WorkloadError("ACCEPTANCE_CWD_INVALID")
        normalized.append(deepcopy(entry))
    return normalized


def _output_name(value: Any) -> str | None:
    if value is None:
        return None
    name = _nonempty(value, "declared_output")
    path = Path(name)
    if (
        len(name) > 512
        or path.is_absolute()
        or "\\" in name
        or "\x00" in name
        or any(part in {"", ".", ".."} for part in name.split("/"))
    ):
        raise WorkloadError("DECLARED_OUTPUT_UNSAFE")
    parts = name.split("/")
    if (
        any(part.casefold() in {".git", ".ssh", ".aws", ".codex"} for part in parts)
        or parts[-1].casefold() in {
            ".env",
            "auth.json",
            "config.toml",
            "credentials.json",
            "key.txt",
            "secrets.json",
            "token.txt",
        }
        or SENSITIVE_OUTPUT_RE.search(parts[-1])
    ):
        raise WorkloadError("DECLARED_OUTPUT_SENSITIVE")
    return name


def validate_packet(packet: dict[str, Any]) -> WorkloadRequest:
    packet = _mapping(packet, "packet")
    vm_job = _mapping(packet.get("vm_job"), "vm_job")
    marker = packet.get("guest_worker", {})
    guest = _mapping({} if marker is True else marker, "guest_worker")
    workload = _mapping(vm_job.get("workload", {}), "workload")
    worker = _mapping(packet.get("worker", {}), "worker")

    if vm_job.get("recipe") != RECIPE:
        raise WorkloadError("WORKLOAD_RECIPE_MISMATCH")
    project_id = _nonempty(packet.get("project_id"), "project_id")
    task_id = _nonempty(packet.get("task_id"), "task_id")
    attempt = _positive_int(packet.get("attempt"), "attempt")

    worker_type = guest.get("worker_type", worker.get("type", "PRIMARY_DEEPSEEK"))
    model = guest.get("model", worker.get("model"))
    provider = guest.get("provider", packet.get("provider", worker.get("provider")))
    login = (provider == "openai-login" and worker_type == "FALLBACK_LOGIN"
             and task_id in {LOGIN_TASK, ATTACHED_LOGIN_TASK} and model is None)
    if vm_job.get("attach_running") is not None and not (
        login and task_id == ATTACHED_LOGIN_TASK and vm_job["attach_running"] is True
    ):
        raise WorkloadError("GUEST_ATTACH_SCOPE_MISMATCH")
    if not login:
        if worker_type != "PRIMARY_DEEPSEEK":
            raise WorkloadError("WORKLOAD_PRIMARY_DEEPSEEK_REQUIRED")
        if provider != "deepseek":
            raise WorkloadError("WORKLOAD_PROVIDER_MISMATCH")
        if model != "deepseek-flash":
            raise WorkloadError("WORKLOAD_MODEL_MISMATCH")
    else:
        model = "account-default"

    prompt = _alias(
        {
            "guest": guest.get("prompt"),
            "workload": workload.get("prompt"),
            "packet": packet.get("prompt"),
        },
        ("guest", "workload", "packet"),
    )
    prompt = _nonempty(prompt, "prompt")
    if len(prompt.encode("utf-8")) > MAX_PROMPT_BYTES:
        raise WorkloadError("PROMPT_TOO_LARGE")

    timeout_seconds = _alias(
        {
            "guest": guest.get("timeout_seconds"),
            "workload": workload.get("timeout_seconds"),
            "vm_job": vm_job.get("timeout_seconds"),
        },
        ("guest", "workload", "vm_job"),
    )
    timeout_seconds = _positive_int(timeout_seconds, "timeout_seconds")
    if timeout_seconds > MAX_TIMEOUT_SECONDS:
        raise WorkloadError("TIMEOUT_TOO_LARGE")

    declared_output = _alias(
        {
            "guest": guest.get("declared_output"),
            "workload": workload.get("declared_output"),
            "vm_job": vm_job.get("declared_output"),
        },
        ("guest", "workload", "vm_job"),
    )
    declared_output = _output_name(declared_output)
    oracle_id = _alias(
        {
            "guest": guest.get("oracle_id", guest.get("oracle")),
            "workload": workload.get("oracle_id", workload.get("oracle")),
            "vm_job": vm_job.get("oracle_id", vm_job.get("oracle")),
            "packet": packet.get("oracle_id", packet.get("oracle")),
        },
        ("guest", "workload", "vm_job", "packet"),
    )
    if oracle_id is not None and oracle_id != VM_WORKLOAD_ORACLE:
        raise WorkloadError("WORKLOAD_ORACLE_MISMATCH")

    specifications = vm_job.get("pinned_inputs")
    if not isinstance(specifications, list) or not 1 <= len(specifications) <= MAX_PINNED_FILES:
        raise WorkloadError("PINNED_INPUTS_REQUIRED")
    pinned_inputs: list[dict[str, str]] = []
    names: set[str] = set()
    for item in specifications:
        entry = _mapping(item, "pinned_input")
        name = _nonempty(entry.get("name"), "input_name")
        raw = _nonempty(entry.get("path"), "input_path")
        digest = _nonempty(entry.get("sha256"), "input_sha256")
        if not COMPONENT_RE.fullmatch(name) or name in names:
            raise WorkloadError("PINNED_INPUT_NAME_INVALID")
        parts = raw.split("/")
        if (
            Path(raw).is_absolute()
            or "\\" in raw
            or any(not COMPONENT_RE.fullmatch(part) for part in parts)
        ):
            raise WorkloadError("PINNED_INPUT_PATH_UNSAFE")
        if not SHA256_RE.fullmatch(digest):
            raise WorkloadError("PINNED_INPUT_SHA256_INVALID")
        names.add(name)
        pinned_inputs.append({"name": name, "path": raw, "sha256": digest})

    requested = vm_job.get("outputs")
    expected = [RESULT_ARTIFACT]
    if declared_output is not None:
        expected.append(OUTPUT_ARTIFACT)
    if (
        not isinstance(requested, list)
        or len(requested) != len(set(requested))
        or set(requested) != set(expected)
    ):
        raise WorkloadError("WORKLOAD_OUTPUTS_MISMATCH")

    return WorkloadRequest(
        project_id=project_id,
        task_id=task_id,
        attempt=attempt,
        packet_sha256=hashlib.sha256(
            json.dumps(packet, sort_keys=True).encode("utf-8")
        ).hexdigest(),
        worker_type=worker_type,
        provider=provider,
        model=model,
        prompt=prompt,
        timeout_seconds=timeout_seconds,
        pinned_inputs=tuple(pinned_inputs),
        declared_output=declared_output,
        oracle_id=oracle_id,
        outputs=tuple(expected),
        acceptance=_validate_acceptance(packet.get("acceptance")),
    )


def _read_json_file(path: Path, *, limit: int) -> dict[str, Any]:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise WorkloadError("UNSAFE_ADMISSION_FILE")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            payload = stream.read(limit + 1)
    finally:
        os.close(descriptor)
    if len(payload) > limit:
        raise WorkloadError("ADMISSION_FILE_TOO_LARGE")
    try:
        value = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise WorkloadError("ADMISSION_FILE_INVALID") from error
    return _mapping(value, "admission")


def selected_key_id(
    room_root: Path,
    request: WorkloadRequest,
    reservation_id: str,
) -> str:
    """Select only the key bound to this exact launched admission record."""
    state = _read_json_file(
        Path(room_root) / "tasks" / "runtime" / "admission.json",
        limit=16 * 1024 * 1024,
    )
    task = _mapping(state.get("tasks", {}).get(request.task_id), "admission_task")
    reservation = _mapping(
        state.get("reservations", {}).get(reservation_id),
        "admission_reservation",
    )
    if (
        task.get("project_id") != request.project_id
        or task.get("packet_sha256") != request.packet_sha256
        or task.get("attempt") != request.attempt
        or task.get("lab_environment") != UBUNTU_ENVIRONMENT
        or task.get("provider") != request.provider
        or reservation.get("task_id") != request.task_id
        or reservation.get("project_id") != request.project_id
        or reservation.get("attempt") != request.attempt
        or reservation.get("state") != "launched"
        or reservation.get("provider") != request.provider
        or not isinstance(reservation.get("resource_claims"), dict)
        or reservation["resource_claims"].get(UBUNTU_CLAIM) != "EXCLUSIVE"
    ):
        raise WorkloadError("ADMISSION_BINDING_MISMATCH")
    key_id = reservation.get("key_id")
    if request.provider == "openai-login" and key_id != LOGIN_ACCOUNT_ID:
        raise WorkloadError("ADMISSION_LOGIN_SLOT_MISMATCH")
    if not isinstance(key_id, str) or not KEY_ID_RE.fullmatch(key_id):
        raise WorkloadError("ADMISSION_KEY_ID_INVALID")
    return key_id


def _completed_stdout(completed: subprocess.CompletedProcess[bytes], code: str) -> bytes:
    if completed is None or completed.returncode != 0 or not completed.stdout:
        raise WorkloadError(code)
    return completed.stdout


def _json_stdout(completed: subprocess.CompletedProcess[bytes], code: str) -> dict[str, Any]:
    try:
        value = json.loads(_completed_stdout(completed, code))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise WorkloadError(code) from error
    return _mapping(value, code)


def _boot_fence(context: dict[str, Any]) -> None:
    run = context["run_utm"]
    for attempt in range(12):
        try:
            completed = run(
                "exec",
                "--hide",
                context["uuid"],
                "--cmd",
                "/usr/sbin/runuser",
                "-u",
                "roomuser",
                "--",
                "/usr/bin/python3",
                "-I",
                "-c",
                GUEST_PROBE,
                CODEX_BINARY_SHA256,
                timeout=12,
            )
            probe = _json_stdout(completed, "GUEST_BOOT_FENCE_FAILED")
            if probe == {
                "guest_arch": "aarch64",
                "guest_uid": 1000,
                "binary_sha256": CODEX_BINARY_SHA256,
                "cli_version": CODEX_VERSION,
            }:
                return
        except (OSError, subprocess.TimeoutExpired, WorkloadError):
            pass
        if attempt < 11:
            time.sleep(2)
    raise WorkloadError("GUEST_BOOT_FENCE_FAILED")


def _create_guest_job(context: dict[str, Any], token: str) -> str:
    completed = context["run_utm"](
        "exec",
        "--hide",
        context["uuid"],
        "--cmd",
        "/usr/sbin/runuser",
        "-u",
        "roomuser",
        "--",
        "/usr/bin/python3",
        "-I",
        "-c",
        GUEST_MKDIR,
        GUEST_ROOT + "/jobs",
        token,
        timeout=15,
    )
    result = _json_stdout(completed, "GUEST_JOB_DIR_CREATE_FAILED")
    path = result.get("path")
    if path != f"{GUEST_ROOT}/jobs/{token}":
        raise WorkloadError("GUEST_JOB_DIR_CREATE_FAILED")
    return path


def _transfer_bytes(
    context: dict[str, Any],
    guest_path: str,
    payload: bytes,
    *,
    limit: int = MAX_TRANSFER_BYTES,
) -> dict[str, Any]:
    if len(payload) > limit:
        raise WorkloadError("TRANSFER_TOO_LARGE")
    digest = hashlib.sha256(payload).hexdigest()
    completed = context["run_utm"](
        "exec",
        "--hide",
        context["uuid"],
        "--input",
        "--cmd",
        "/usr/sbin/runuser",
        "-u",
        "roomuser",
        "--",
        "/usr/bin/python3",
        "-I",
        "-c",
        GUEST_RECEIVER,
        guest_path,
        digest,
        str(limit),
        timeout=60,
        data=payload,
    )
    result = _json_stdout(completed, "GUEST_FILE_TRANSFER_FAILED")
    if result != {"bytes": len(payload), "sha256": digest}:
        raise WorkloadError("GUEST_FILE_HASH_MISMATCH")
    return result


def _transfer_json(
    context: dict[str, Any],
    guest_path: str,
    value: dict[str, Any],
) -> None:
    payload = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
    _transfer_bytes(context, guest_path, payload, limit=2 * 1024 * 1024)


def _cleanup_guest(context: dict[str, Any], guest_job: str) -> bool:
    if not guest_job.startswith(GUEST_ROOT + "/jobs/"):
        return False
    try:
        completed = context["run_utm"](
            "exec",
            "--hide",
            context["uuid"],
            "--cmd",
            "/usr/sbin/runuser",
            "-u",
            "roomuser",
            "--",
            "/usr/bin/python3",
            "-I",
            "-c",
            GUEST_CLEANUP,
            guest_job,
            timeout=30,
        )
        return _json_stdout(completed, "GUEST_CLEANUP_FAILED") == {
            "path": guest_job,
            "removed": True,
        }
    except (OSError, subprocess.TimeoutExpired, WorkloadError):
        return False


def _credential_pipeline(
    helper_argv: list[str],
    guest_argv: list[str],
    *,
    timeout: float,
) -> dict[str, Any]:
    """Pipe helper stdout directly to Guest stdin without returning the secret."""
    helper: subprocess.Popen[bytes] | None = None
    guest: subprocess.Popen[bytes] | None = None
    try:
        helper = subprocess.Popen(
            helper_argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
        if helper.stdout is None:
            raise WorkloadError("CREDENTIAL_HELPER_UNAVAILABLE")
        guest = subprocess.Popen(
            guest_argv,
            stdin=helper.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            close_fds=True,
        )
        helper.stdout.close()
        try:
            stdout, stderr = guest.communicate(timeout=timeout)
            timed_out = False
        except subprocess.TimeoutExpired:
            guest.terminate()
            try:
                stdout, stderr = guest.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                guest.kill()
                stdout, stderr = guest.communicate(timeout=5)
            timed_out = True
        try:
            helper_code = helper.wait(timeout=5)
        except subprocess.TimeoutExpired:
            helper.terminate()
            helper_code = helper.wait(timeout=5)
        return {
            "helper_exit": helper_code,
            "guest_exit": guest.returncode,
            "timed_out": timed_out,
            "stdout": stdout,
            "stderr_present": bool(stderr),
        }
    finally:
        if helper is not None and helper.stdout is not None:
            try:
                helper.stdout.close()
            except OSError:
                pass


def _validate_guest_receipt(
    value: dict[str, Any],
    request: WorkloadRequest,
    reservation_id: str,
) -> dict[str, Any]:
    expected_keys = {
        "schema_version",
        "state",
        "scope",
        "cli_version",
        "exit_code",
        "timed_out",
        "turn_completed",
        "event_summary",
        "declared_output",
        "oracle",
    }
    if set(value) != expected_keys or value.get("schema_version") != 1:
        raise WorkloadError("GUEST_WORKLOAD_RECEIPT_INVALID")
    if value.get("scope") != request.guest_document(reservation_id)["scope"]:
        raise WorkloadError("GUEST_WORKLOAD_SCOPE_MISMATCH")
    if value.get("state") not in {"succeeded", "failed", "timed_out", "rejected"}:
        raise WorkloadError("GUEST_WORKLOAD_STATE_INVALID")
    if value.get("cli_version") not in {None, CODEX_VERSION}:
        raise WorkloadError("GUEST_CLI_VERSION_MISMATCH")
    if value.get("exit_code") is not None and type(value.get("exit_code")) is not int:
        raise WorkloadError("GUEST_EXIT_INVALID")
    if type(value.get("timed_out")) is not bool or type(value.get("turn_completed")) is not bool:
        raise WorkloadError("GUEST_TURN_RESULT_INVALID")
    summary = _mapping(value.get("event_summary"), "event_summary")
    if (
        set(summary) != {"count", "thread_ids", "turn_ids", "truncated"}
        or type(summary["count"]) is not int
        or not 0 <= summary["count"] <= 2000
        or type(summary["truncated"]) is not bool
        or not isinstance(summary["thread_ids"], list)
        or not isinstance(summary["turn_ids"], list)
        or len(summary["thread_ids"]) > 20
        or len(summary["turn_ids"]) > 20
        or any(
            not isinstance(item, str) or len(item) > 256 or "\x00" in item
            for item in summary["thread_ids"] + summary["turn_ids"]
        )
    ):
        raise WorkloadError("GUEST_EVENT_SUMMARY_INVALID")
    output = value.get("declared_output")
    if request.declared_output is None:
        if output is not None:
            raise WorkloadError("UNDECLARED_GUEST_OUTPUT")
    else:
        output = _mapping(output, "declared_output")
        if (
            set(output)
            != {"name", "bytes", "sha256", "data_base64"}
            or output.get("name") != request.declared_output
            or type(output.get("bytes")) is not int
            or not 0 <= output["bytes"] <= MAX_ARTIFACT_BYTES
            or not isinstance(output.get("sha256"), str)
            or not SHA256_RE.fullmatch(output["sha256"])
            or not isinstance(output.get("data_base64"), str)
        ):
            raise WorkloadError("GUEST_OUTPUT_INVALID")
    oracle = value.get("oracle")
    if request.oracle_id is None:
        if oracle is not None:
            raise WorkloadError("UNDECLARED_GUEST_ORACLE")
    else:
        oracle = _mapping(oracle, "oracle")
        if (
            set(oracle)
            != {
                "id",
                "status",
                "sandbox_mode",
                "apparmor_profile",
                "credentials_removed",
                "checks",
            }
            or oracle.get("id") != VM_WORKLOAD_ORACLE
            or oracle.get("status") not in {"PASS", "FAILED", "NOT_RUN"}
            or oracle.get("sandbox_mode") != ORACLE_SANDBOX_MODE
            or oracle.get("apparmor_profile") != ORACLE_SANDBOX_PROFILE
            or oracle.get("credentials_removed") is not True
            or not isinstance(oracle.get("checks"), list)
        ):
            raise WorkloadError("GUEST_ORACLE_RECEIPT_INVALID")
        compile_prefix = [
            "codex",
            "sandbox",
            "--cd",
            "<workspace>",
            "-P",
            ":workspace",
            "--",
        ]
        expected_commands = {
            "compile": compile_prefix + [
                "/usr/bin/cc",
                "-Wall",
                "-Werror",
                "main.c",
                "-o",
                "pdx-smoke",
            ],
            "run": compile_prefix + ["./pdx-smoke"],
        }
        checks = oracle["checks"]
        if len(checks) > 2:
            raise WorkloadError("GUEST_ORACLE_RECEIPT_INVALID")
        for index, raw_check in enumerate(checks):
            check = _mapping(raw_check, "oracle_check")
            expected_id = "compile" if index == 0 else "run"
            if (
                set(check)
                != {
                    "id",
                    "command_argv",
                    "exit_code",
                    "timed_out",
                    "stdout",
                    "stderr",
                }
                or check.get("id") != expected_id
                or check.get("command_argv") != expected_commands[expected_id]
                or type(check.get("exit_code")) is not int
                or type(check.get("timed_out")) is not bool
                or not isinstance(check.get("stdout"), str)
                or not isinstance(check.get("stderr"), str)
                or len(check["stdout"].encode("utf-8")) > 4096
                or len(check["stderr"].encode("utf-8")) > 4096
            ):
                raise WorkloadError("GUEST_ORACLE_RECEIPT_INVALID")
        passed_oracle = (
            len(checks) == 2
            and [item["id"] for item in checks] == ["compile", "run"]
            and all(item["exit_code"] == 0 and item["timed_out"] is False for item in checks)
            and checks[1]["stdout"] in {ORACLE_MARKER, ORACLE_MARKER + "\n"}
        )
        if oracle["status"] == "PASS" and not passed_oracle:
            raise WorkloadError("GUEST_ORACLE_FALSE_PASS")
        if oracle["status"] == "FAILED" and passed_oracle:
            raise WorkloadError("GUEST_ORACLE_FALSE_FAILURE")
    return deepcopy(value)


def _write_exclusive(path: Path, payload: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        try:
            path.unlink()
        except OSError:
            pass
        raise


def _result_document(
    request: WorkloadRequest,
    reservation_id: str,
    state: str,
    *,
    receipt: dict[str, Any] | None,
    error_code: str | None,
    cleanup: str,
    output: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "kind": "ubuntu_guest_workload_result",
        "state": state,
        "error_code": error_code,
        "scope": request.guest_document(reservation_id)["scope"],
        "worker": {
            "worker_type": request.worker_type,
            "provider": request.provider,
            "model": request.model,
        },
        "codex": {
            "cli_version": CODEX_VERSION,
            "cli_version_output": CODEX_VERSION_OUTPUT,
            "exit_code": None if receipt is None else receipt["exit_code"],
            "turn_completed": False if receipt is None else receipt["turn_completed"],
            "timed_out": False if receipt is None else receipt["timed_out"],
            "event_summary": None if receipt is None else receipt["event_summary"],
        },
        "inputs": [dict(item) for item in request.pinned_inputs],
        "declared_output": output,
        "acceptance": deepcopy(request.acceptance),
        "acceptance_evidence": (
            []
            if request.oracle_id is None or receipt is None or receipt["oracle"] is None
            else [
                {
                    "check_id": request.oracle_id,
                    "status": receipt["oracle"]["status"],
                    "receipt": deepcopy(receipt["oracle"]),
                }
            ]
        ),
        "oracle": None if receipt is None else deepcopy(receipt["oracle"]),
        "cleanup": cleanup,
    }


def execute(context: dict[str, Any]) -> dict[str, Any]:
    """Run one workload and return the existing VM adapter result shape."""
    try:
        request = validate_packet(context["packet"])
        reservation_id = context.get("reservation_id")
        if not isinstance(reservation_id, str) or "\x00" in reservation_id:
            raise WorkloadError("RESERVATION_ID_REQUIRED")
        if context.get("uuid") != UBUNTU_UUID or context.get("lab_environment") != UBUNTU_ENVIRONMENT:
            raise WorkloadError("UBUNTU_TARGET_MISMATCH")
        key_id = selected_key_id(Path(context["room_root"]), request, reservation_id)
        helper_path = Path(context["room_root"]) / "scripts" / "deepseek_credential.py"
        login = request.provider == "openai-login"
        if not login and (helper_path.is_symlink() or not helper_path.is_file()):
            raise WorkloadError("CREDENTIAL_HELPER_UNAVAILABLE")
        _boot_fence(context)
    except (KeyError, TypeError, ValueError, OSError, WorkloadError) as error:
        code = str(error) if isinstance(error, WorkloadError) else "WORKLOAD_PREFLIGHT_FAILED"
        return {
            "passed": False,
            "cleanup": "PASS",
            "state": "BLOCKED",
            "error_code": code,
            "artifacts": {},
        }

    attempt_dir = Path(context["attempt_dir"])
    token = secrets.token_hex(16)
    guest_job = f"{GUEST_ROOT}/jobs/{token}"
    process_may_be_running = False
    receipt: dict[str, Any] | None = None
    output_metadata: dict[str, Any] | None = None
    error_code: str | None = None
    state = "FAILED"
    cleanup_ok = False
    try:
        _write_exclusive(
            attempt_dir / "guest-job-intent.json",
            (json.dumps({"job_dir": guest_job, "reservation_id": reservation_id}) + "\n").encode(),
        )
        _create_guest_job(context, token)
        total = 0
        for specification in request.pinned_inputs:
            source = Path(context["inputs"][specification["name"]])
            descriptor = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                info = os.fstat(descriptor)
                if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_TRANSFER_BYTES - total:
                    raise WorkloadError("PINNED_INPUT_TRANSFER_LIMIT")
                payload = os.read(descriptor, MAX_TRANSFER_BYTES - total + 1)
            finally:
                os.close(descriptor)
            total += len(payload)
            if total > MAX_TRANSFER_BYTES:
                raise WorkloadError("PINNED_INPUT_TRANSFER_LIMIT")
            if hashlib.sha256(payload).hexdigest() != specification["sha256"]:
                raise WorkloadError("PINNED_INPUT_CHANGED")
            _transfer_bytes(
                context,
                f"{guest_job}/workspace/{specification['name']}",
                payload,
                limit=MAX_TRANSFER_BYTES,
            )
        guest_request = request.guest_document(reservation_id)
        profile = {
            "schema_version": 1,
            "codex_path": CODEX_PATH,
            "codex_home": LOGIN_HOME if login else CODEX_HOME,
            "version": CODEX_VERSION,
            "binary_sha256": CODEX_BINARY_SHA256,
        }
        _transfer_json(context, f"{guest_job}/request.json", guest_request)
        _transfer_json(context, f"{guest_job}/profile.json", profile)
        program_path = f"{guest_job}/workload.py"
        _transfer_bytes(context, program_path, GUEST_WORKLOAD.encode("utf-8"))

        helper_argv = [sys.executable, str(helper_path), "--key-id", key_id]
        guest_argv = [
            UTM,
            "exec",
            "--hide",
            context["uuid"],
            "--input",
            "--cmd",
            "/usr/sbin/runuser",
            "-u",
            "roomuser",
            "--",
            "/usr/bin/python3",
            "-I",
            program_path,
            "--job-dir",
            guest_job,
        ]
        process_may_be_running = True
        if login:
            if request.task_id == ATTACHED_LOGIN_TASK:
                user_manager = (
                    "/usr/bin/env", "HOME=/home/roomuser", "XDG_RUNTIME_DIR=/run/user/1000",
                    "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
                    "/usr/bin/systemd-run", "--user", "--wait", "--pipe", "--collect", "-q",
                )
                observed = context["run_utm"](
                    "exec", "--hide", context["uuid"], "--cmd", "/usr/sbin/runuser",
                    "-u", "roomuser", "--", *user_manager, "/usr/bin/python3", "-I",
                    program_path, "--job-dir", guest_job, timeout=request.timeout_seconds + 45,
                )
            else:
                observed = context["run_utm"](
                    *guest_argv[1:3], context["uuid"], *guest_argv[5:],
                    timeout=request.timeout_seconds + 45,
                )
            delivered = {
                "helper_exit": 0, "guest_exit": observed.returncode,
                "timed_out": False, "stdout": observed.stdout,
            }
        else:
            delivered = _credential_pipeline(
                helper_argv,
                guest_argv,
                timeout=request.timeout_seconds + 45,
            )
        if delivered["timed_out"] or delivered["guest_exit"] != 0:
            raise WorkloadError("GUEST_PROCESS_EXIT_UNVERIFIED")
        process_may_be_running = False
        if delivered["helper_exit"] != 0:
            raise WorkloadError("CREDENTIAL_HELPER_UNAVAILABLE")
        try:
            raw_receipt = json.loads(delivered["stdout"])
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise WorkloadError("GUEST_WORKLOAD_RECEIPT_INVALID") from error
        receipt = _validate_guest_receipt(
            _mapping(raw_receipt, "guest_receipt"),
            request,
            reservation_id,
        )
        if request.declared_output is not None:
            try:
                payload = base64.b64decode(
                    receipt["declared_output"]["data_base64"],
                    validate=True,
                )
            except (ValueError, TypeError) as error:
                raise WorkloadError("GUEST_OUTPUT_ENCODING_INVALID") from error
            if (
                len(payload) != receipt["declared_output"]["bytes"]
                or hashlib.sha256(payload).hexdigest() != receipt["declared_output"]["sha256"]
            ):
                raise WorkloadError("GUEST_OUTPUT_HASH_MISMATCH")
            output_path = attempt_dir / OUTPUT_ARTIFACT
            _write_exclusive(output_path, payload)
            output_metadata = {
                "name": request.declared_output,
                "bytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
            }
        model_succeeded = (
            receipt["state"] == "succeeded"
            and receipt["exit_code"] == 0
            and receipt["turn_completed"] is True
            and receipt["timed_out"] is False
        )
        if model_succeeded and (
            request.oracle_id is None or receipt["oracle"]["status"] == "PASS"
        ):
            state = "SUCCEEDED"
        elif model_succeeded:
            state = "ORACLE_FAILED"
            error_code = "VM_WORKLOAD_ORACLE_FAILED"
        elif receipt["state"] == "timed_out" and type(receipt["exit_code"]) is int:
            state = "CANCELLED_VALIDATED"
            error_code = "TIMEOUT_EXPIRED"
        else:
            state = "FAILED"
            error_code = "CODEX_TURN_NOT_VERIFIED"
    except (KeyError, TypeError, ValueError, OSError, subprocess.TimeoutExpired, WorkloadError) as error:
        error_code = str(error) if isinstance(error, WorkloadError) else "WORKLOAD_TRANSPORT_FAILED"
        state = "UNCERTAIN" if error_code == "GUEST_PROCESS_EXIT_UNVERIFIED" else "BLOCKED"
    finally:
        cleanup_ok = not process_may_be_running and _cleanup_guest(context, guest_job)

    cleanup = "PASS" if cleanup_ok else "PENDING"
    result = _result_document(
        request,
        reservation_id,
        state,
        receipt=receipt,
        error_code=error_code,
        cleanup=cleanup,
        output=output_metadata,
    )
    result_payload = (json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n").encode()
    result_path = attempt_dir / RESULT_ARTIFACT
    _write_exclusive(result_path, result_payload)
    artifacts = {
        RESULT_ARTIFACT: {
            "path": str(result_path),
            "bytes": len(result_payload),
            "sha256": hashlib.sha256(result_payload).hexdigest(),
        }
    }
    if output_metadata is not None:
        artifacts[OUTPUT_ARTIFACT] = {
            "path": str(attempt_dir / OUTPUT_ARTIFACT),
            "bytes": output_metadata["bytes"],
            "sha256": output_metadata["sha256"],
        }
    return {
        "passed": state == "SUCCEEDED" and cleanup == "PASS",
        "cleanup": cleanup,
        "state": state,
        "error_code": error_code,
        "artifacts": artifacts,
    }


GUEST_VERSION_HELPER = r'''
def normalized_codex_version(raw):
    value = raw.strip()
    if value != 'codex-cli 0.175.0':
        raise ValueError('version_mismatch')
    return '0.175.0'
'''


GUEST_PROBE = GUEST_VERSION_HELPER + r'''
import hashlib, json, os, subprocess
from pathlib import Path

binary = Path('/home/roomuser/.local/share/phong-dev-worker/codex-0.175.0-linux-arm64/bin/codex')
result = {
    'guest_arch': os.uname().machine,
    'guest_uid': os.getuid(),
    'binary_sha256': None,
    'cli_version': None,
}
try:
    with binary.open('rb') as stream:
        result['binary_sha256'] = hashlib.file_digest(stream, 'sha256').hexdigest()
    completed = subprocess.run(
        [str(binary), '--version'],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={
            'HOME': '/home/roomuser',
            'PATH': '/usr/bin:/bin:/usr/sbin:/sbin',
            'LANG': 'C.UTF-8',
            'LC_ALL': 'C.UTF-8',
            'LC_CTYPE': 'C.UTF-8',
            'CODEX_HOME': '/home/roomuser/.local/share/phong-dev-worker/primary',
        },
        timeout=8,
        check=False,
    )
    if completed.returncode == 0:
        raw = completed.stdout[:2048].decode(
            'utf-8', 'replace'
        ).strip()
        result['cli_version'] = normalized_codex_version(raw)
except (OSError, IndexError, ValueError):
    pass
print(json.dumps(result, sort_keys=True))
'''


GUEST_MKDIR = r'''
import json, os, re, sys
from pathlib import Path

base, token = sys.argv[1], sys.argv[2]
root = Path(base)
if (
    root != Path('/home/roomuser/.local/share/phong-dev-worker/jobs')
    or not re.fullmatch(r'[0-9a-f]{32}', token)
    or root.parent.resolve(strict=True) != root.parent
    or root.parent.stat().st_uid != os.getuid()
):
    raise SystemExit(2)
root.mkdir(mode=0o700, exist_ok=True)
if root.is_symlink() or root.stat().st_uid != os.getuid() or root.stat().st_mode & 0o077:
    raise SystemExit(3)
path = root / token
path.mkdir(mode=0o700)
(path / 'workspace').mkdir(mode=0o700)
print(json.dumps({'path': str(path)}, sort_keys=True))
'''


GUEST_RECEIVER = r'''
import hashlib, json, os, re, sys
from pathlib import Path

raw_path, expected, raw_limit = sys.argv[1:4]
path = Path(raw_path)
limit = int(raw_limit)
prefix = Path('/home/roomuser/.local/share/phong-dev-worker/jobs')
if (
    not path.is_absolute()
    or prefix not in path.parents
    or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', path.name)
    or not re.fullmatch(r'[0-9a-f]{64}', expected)
    or not 0 <= limit <= 32 * 1024 * 1024
):
    raise SystemExit(2)
path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
payload = sys.stdin.buffer.read(limit + 1)
if len(payload) > limit:
    raise SystemExit(3)
digest = hashlib.sha256(payload).hexdigest()
if digest != expected:
    raise SystemExit(4)
temporary = path.with_name('.' + path.name + '.incoming')
fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
try:
    with os.fdopen(fd, 'wb') as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
finally:
    try:
        temporary.unlink()
    except FileNotFoundError:
        pass
print(json.dumps({'bytes': len(payload), 'sha256': digest}, sort_keys=True))
'''


GUEST_CLEANUP = r'''
import json, re, shutil, sys
from pathlib import Path

path = Path(sys.argv[1])
root = Path('/home/roomuser/.local/share/phong-dev-worker/jobs')
if (
    not path.is_absolute()
    or path.parent != root
    or not re.fullmatch(r'[0-9a-f]{32}', path.name)
    or root.resolve(strict=False) != root
):
    raise SystemExit(2)
if path.is_symlink():
    raise SystemExit(3)
if path.exists():
    shutil.rmtree(path)
print(json.dumps({'path': str(path), 'removed': not path.exists()}, sort_keys=True))
'''


GUEST_SAFE_PATH = GUEST_VERSION_HELPER + r'''
import base64
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import threading
from pathlib import Path

MAX_RECORDS = 2000
MAX_LINE = 64 * 1024
MAX_OUTPUT = 8 * 1024 * 1024
EXPECTED_VERSION = '0.175.0'
EXPECTED_VERSION_OUTPUT = 'codex-cli 0.175.0'
EXPECTED_BINARY = '923388e6efdfe5aad451cbbbbbdb6942e4cb56d760f440a7c412ace24e77a752'
ORACLE_ID = 'pdx-ubuntu-c-smoke-v1'
ORACLE_MARKER = 'PDX-UBUNTU-GUEST-BUILD-OK'
SENSITIVE_OUTPUT_RE = re.compile(
    r'(?i)(?:^|[._-])(?:auth|credential|credentials|key|password|passwd|'
    r'private[._-]?key|secret|secrets|token)(?:$|[._-])'
)


def reject_symlink_components(path, stop):
    current = Path(path)
    stop = Path(stop).resolve(strict=True)
    while True:
        if current.is_symlink():
            raise ValueError('intermediate_symlink')
        if current == stop:
            return
        if stop not in current.parents:
            raise ValueError('path_outside_root')
        current = current.parent


def safe_workspace_path(workspace, relative, *, output=False):
    workspace_path = Path(workspace)
    if workspace_path.is_symlink():
        raise ValueError('workspace_symlink')
    workspace_resolved = workspace_path.resolve(strict=True)
    relative_path = Path(relative)
    if (
        relative_path.is_absolute()
        or '\\' in str(relative)
        or any(part in {'', '.', '..'} for part in str(relative).split('/'))
    ):
        raise ValueError('unsafe_relative_path')
    current = workspace_path
    for part in str(relative).split('/'):
        current = current / part
        if current.is_symlink():
            raise ValueError('intermediate_symlink')
    resolved = current.resolve(strict=True)
    if resolved == workspace_resolved or workspace_resolved not in resolved.parents:
        raise ValueError('workspace_escape')
    info = resolved.lstat()
    if not resolved.is_file() or info.st_uid != os.getuid():
        raise ValueError('unsafe_file')
    if output:
        if info.st_nlink != 1 or info.st_mode & 0o022:
            raise ValueError('unsafe_output_file')
        name = resolved.name.casefold()
        if (
            any(
                part.casefold() in {'.git', '.ssh', '.aws', '.codex'}
                for part in relative_path.parts
            )
            or name in {
                '.env',
                'auth.json',
                'config.toml',
                'credentials.json',
                'key.txt',
                'secrets.json',
                'token.txt',
            }
            or SENSITIVE_OUTPUT_RE.search(name)
        ):
            raise ValueError('sensitive_output_name')
    return resolved


def load_json(path, limit):
    path = Path(path)
    if path.is_symlink():
        raise ValueError('unsafe_file')
    resolved = path.resolve(strict=True)
    info = resolved.lstat()
    if not resolved.is_file() or info.st_size > limit:
        raise ValueError('unsafe_file')
    return json.loads(resolved.read_text(encoding='utf-8'))


'''


GUEST_WORKLOAD = GUEST_SAFE_PATH + r'''


class Events:
    def __init__(self):
        self.count = 0
        self.threads = []
        self.turns = []
        self.truncated = False
        self.turn_completed = False

    def consume(self, stream):
        while True:
            raw = stream.readline(MAX_LINE + 1)
            if not raw:
                break
            if len(raw) > MAX_LINE or not raw.endswith(b'\n'):
                self.truncated = True
                continue
            if self.count >= MAX_RECORDS:
                self.truncated = True
                continue
            try:
                value = json.loads(raw)
            except (UnicodeDecodeError, json.JSONDecodeError):
                self.truncated = True
                continue
            self.count += 1
            stack = [value]
            while stack and len(stack) <= 32:
                current = stack.pop()
                if isinstance(current, dict):
                    for key, item in current.items():
                        if key == 'type' and item == 'turn.completed':
                            self.turn_completed = True
                        elif (
                            key == 'thread_id'
                            and isinstance(item, str)
                            and item not in self.threads
                            and len(self.threads) < 20
                        ):
                            self.threads.append(item[:256])
                        elif (
                            key == 'turn_id'
                            and isinstance(item, str)
                            and item not in self.turns
                            and len(self.turns) < 20
                        ):
                            self.turns.append(item[:256])
                        elif isinstance(item, (dict, list)):
                            stack.append(item)
                elif isinstance(current, list):
                    stack.extend(
                        item for item in current if isinstance(item, (dict, list))
                    )


def terminate_group(process):
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except OSError:
        pass
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            pass
        process.wait(timeout=5)


def sanitize_output(payload, replacements):
    text = payload[:131072].decode('utf-8', 'replace')
    for raw, label in replacements:
        text = text.replace(raw, label)
    return text[:4096]


def run_bounded(command, *, env, cwd, timeout):
    try:
        completed = subprocess.run(
            command,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
        return completed.returncode, completed.stdout, completed.stderr, False
    except subprocess.TimeoutExpired as error:
        return 124, error.stdout or b'', error.stderr or b'', True


def oracle_not_run():
    return {
        'id': ORACLE_ID,
        'status': 'NOT_RUN',
        'sandbox_mode': 'workspace-write',
        'apparmor_profile': ':workspace',
        'credentials_removed': True,
        'checks': [],
    }


def run_oracle(job, workspace, binary, environment):
    oracle_environment = dict(environment)
    oracle_environment.pop('DEEPSEEK_API_KEY', None)
    prefix = [
        str(binary),
        'sandbox',
        '--cd',
        str(workspace),
        '-P',
        ':workspace',
        '--',
    ]
    receipt_prefix = [
        'codex',
        'sandbox',
        '--cd',
        '<workspace>',
        '-P',
        ':workspace',
        '--',
    ]
    replacements = [
        (str(workspace), '<workspace>'),
        (str(job), '<job>'),
    ]
    compile_command = prefix + [
        '/usr/bin/cc',
        '-Wall',
        '-Werror',
        'main.c',
        '-o',
        'pdx-smoke',
    ]
    compile_exit, compile_out, compile_err, compile_timeout = run_bounded(
        compile_command,
        env=oracle_environment,
        cwd=workspace,
        timeout=120,
    )
    checks = [
        {
            'id': 'compile',
            'command_argv': receipt_prefix + [
                '/usr/bin/cc',
                '-Wall',
                '-Werror',
                'main.c',
                '-o',
                'pdx-smoke',
            ],
            'exit_code': compile_exit,
            'timed_out': compile_timeout,
            'stdout': sanitize_output(compile_out, replacements),
            'stderr': sanitize_output(compile_err, replacements),
        }
    ]
    if compile_exit == 0 and not compile_timeout:
        run_command = prefix + ['./pdx-smoke']
        run_exit, run_out, run_err, run_timeout = run_bounded(
            run_command,
            env=oracle_environment,
            cwd=workspace,
            timeout=60,
        )
        checks.append(
            {
                'id': 'run',
                'command_argv': receipt_prefix + ['./pdx-smoke'],
                'exit_code': run_exit,
                'timed_out': run_timeout,
                'stdout': sanitize_output(run_out, replacements),
                'stderr': sanitize_output(run_err, replacements),
            }
        )
    passed = (
        len(checks) == 2
        and all(
            check['exit_code'] == 0 and check['timed_out'] is False
            for check in checks
        )
        and checks[1]['stdout'] in {
            ORACLE_MARKER,
            ORACLE_MARKER + '\n',
        }
    )
    return {
        'id': ORACLE_ID,
        'status': 'PASS' if passed else 'FAILED',
        'sandbox_mode': 'workspace-write',
        'apparmor_profile': ':workspace',
        'credentials_removed': True,
        'checks': checks,
    }


def main():
    base = Path('/home/roomuser/.local/share/phong-dev-worker')
    jobs_root = (base / 'jobs').resolve(strict=True)
    raw_job = Path(sys.argv[sys.argv.index('--job-dir') + 1])
    reject_symlink_components(raw_job, jobs_root)
    job = raw_job.resolve(strict=True)
    if job.parent != jobs_root or not re.fullmatch(r'[0-9a-f]{32}', job.name):
        raise ValueError('job_path')
    request = load_json(job / 'request.json', 2 * 1024 * 1024)
    profile = load_json(job / 'profile.json', 128 * 1024)
    workspace_path = job / 'workspace'
    if workspace_path.is_symlink():
        raise ValueError('workspace_symlink')
    workspace = workspace_path.resolve(strict=True)
    if workspace.parent != job or not workspace.is_dir():
        raise ValueError('workspace_path')
    binary = Path(profile['codex_path'])
    expected_binary = base / 'codex-0.175.0-linux-arm64/bin/codex'
    login = request.get('worker_type') == 'FALLBACK_LOGIN'
    home = base / ('fallback-login' if login else 'primary')
    if (
        os.getuid() != 1000
        or os.uname().machine != 'aarch64'
        or binary != expected_binary
        or binary.is_symlink()
        or binary.resolve(strict=True) != expected_binary.resolve(strict=True)
        or profile.get('codex_home') != str(home)
        or home.is_symlink()
        or profile.get('version') != EXPECTED_VERSION
        or profile.get('binary_sha256') != EXPECTED_BINARY
    ):
        raise ValueError('profile_mismatch')
    with binary.open('rb') as stream:
        if hashlib.file_digest(stream, 'sha256').hexdigest() != EXPECTED_BINARY:
            raise ValueError('binary_mismatch')
    for item in request['inputs']:
        path = safe_workspace_path(workspace, item['name'])
        if hashlib.file_digest(path.open('rb'), 'sha256').hexdigest() != item['sha256']:
            raise ValueError('input_digest')
    environment = {
        'HOME': '/home/roomuser',
        'CODEX_HOME': str(home),
        'PATH': '/usr/bin:/bin:/usr/sbin:/sbin',
        'LANG': 'C.UTF-8',
        'LC_ALL': 'C.UTF-8',
        'LC_CTYPE': 'C.UTF-8',
        'TZ': 'UTC',
    }
    if login:
        for name in (
            'XDG_RUNTIME_DIR', 'DBUS_SESSION_BUS_ADDRESS', 'DISPLAY',
            'WAYLAND_DISPLAY', 'GNOME_KEYRING_CONTROL', 'XDG_CURRENT_DESKTOP',
            'XDG_SESSION_TYPE', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME',
        ):
            if name in os.environ:
                environment[name] = os.environ[name]
        session = subprocess.run(
            [str(binary), 'login', 'status'], env=environment,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL, timeout=8, check=False,
        )
        if session.returncode != 0 or b'ChatGPT' not in session.stdout + session.stderr:
            raise ValueError('chatgpt_profile_not_authenticated')
    else:
        key = sys.stdin.buffer.readline(512).rstrip(b'\r\n')
        if not re.fullmatch(rb'[A-Za-z0-9_-]{16,250}', key):
            raise ValueError('credential_pipe')
        environment['DEEPSEEK_API_KEY'] = key.decode('ascii')
    checked = subprocess.run(
        [str(binary), '--version'],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=environment,
        timeout=8,
        check=False,
    )
    version_output = checked.stdout[:2048].decode('utf-8', 'replace').strip()
    if checked.returncode != 0:
        raise ValueError('version_mismatch')
    version = normalized_codex_version(version_output)
    if version != EXPECTED_VERSION:
        raise ValueError('version_mismatch')
    events = Events()
    command = [
        str(binary),
        '-a',
        'never',
        'exec',
        '--ephemeral',
        '--sandbox',
        'workspace-write',
        '--skip-git-repo-check',
        '--json',
    ]
    if not login:
        command.extend(['-m', 'deepseek-flash'])
    command.append('-')
    process = subprocess.Popen(
        command,
        cwd=workspace,
        env=environment,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    reader = threading.Thread(
        target=events.consume,
        args=(process.stdout,),
        daemon=True,
    )
    reader.start()
    timed_out = False
    try:
        process.stdin.write(request['prompt'].encode('utf-8'))
        process.stdin.close()
        exit_code = process.wait(timeout=request['timeout_seconds'])
    except subprocess.TimeoutExpired:
        timed_out = True
        terminate_group(process)
        exit_code = process.returncode
    reader.join(timeout=2)
    if process.stdout is not None:
        process.stdout.close()
    state = (
        'succeeded'
        if exit_code == 0 and events.turn_completed and not timed_out
        else ('timed_out' if timed_out else 'failed')
    )
    oracle = None
    if request.get('oracle_id') is not None:
        oracle = (
            run_oracle(job, workspace, binary, environment)
            if state == 'succeeded'
            else oracle_not_run()
        )
    declared = None
    if state == 'succeeded' and request.get('declared_output') is not None:
        path = safe_workspace_path(
            workspace,
            request['declared_output'],
            output=True,
        )
        if path.stat().st_size > MAX_OUTPUT:
            raise ValueError('declared_output_size')
        payload = path.read_bytes()
        declared = {
            'name': request['declared_output'],
            'bytes': len(payload),
            'sha256': hashlib.sha256(payload).hexdigest(),
            'data_base64': base64.b64encode(payload).decode('ascii'),
        }
    receipt = {
        'schema_version': 1,
        'state': state,
        'scope': request['scope'],
        'cli_version': version,
        'exit_code': exit_code,
        'timed_out': timed_out,
        'turn_completed': events.turn_completed,
        'event_summary': {
            'count': events.count,
            'thread_ids': events.threads,
            'turn_ids': events.turns,
            'truncated': events.truncated,
        },
        'declared_output': declared,
        'oracle': oracle,
    }
    print(json.dumps(receipt, sort_keys=True, separators=(',', ':')))


main()
'''
