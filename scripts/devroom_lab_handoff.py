"""Reusable, exact BOSS-to-BOSS LAB handoffs.

Ordinary offers and returns preserve the legacy `lab-inventory.json`
reservation.  A separate policy-v3 retirement route releases one exact hold
only after BOSS ownership, physical state, admission/handoff absence, and the
owner task lifecycle all agree.  That route never deletes environment assets.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess
from typing import Any, Callable, Mapping

from devroom_admission import (
    AdmissionError,
    AdmissionStore,
    lab_handoff_control_pending,
    lab_handoff_environment_digest,
)
from devroom_lab import inventory_lock, load_inventory
from devroom_resources import EXCLUSIVE, claims


SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@+\-]{0,159}")
VM_UUID = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
MAX_NOTE = 800
SUPPORTED_KINDS = {"vm", "container-runtime", "simulator", "emulator"}
QUEUED_RUNTIME = {"QUEUED", "ADMISSION_RETRY"}
TERMINAL_COMPLETION = {"ACCEPTED", "STOPPED"}
FOLLOWUP_ADMISSION_IDENTITY = (
    "task_id",
    "project_id",
    "cwd",
    "worktree",
    "dependencies",
    "write_paths",
    "output_dirs",
    "shared_resources",
    "resource_claims",
    "lab_environment",
    "lab",
    "lab_request",
    "resource_requirements",
    "provider",
)
UTMCTL = Path("/Applications/UTM.app/Contents/MacOS/utmctl")


class LabHandoffError(RuntimeError):
    """Expected handoff refusal with a safe, actionable message."""


def _json_digest(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _packet_digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode("utf-8")).hexdigest()


def _read_json(path: Path, default: dict[str, Any]) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return copy.deepcopy(default)
    except (OSError, json.JSONDecodeError) as exc:
        raise LabHandoffError(f"Unable to read {path.name}") from exc
    if not isinstance(value, dict):
        raise LabHandoffError(f"{path.name} must contain a JSON object")
    return value


def _bounded(value: str | None, field: str, limit: int = MAX_NOTE) -> str:
    if not isinstance(value, str) or not value.strip():
        raise LabHandoffError(f"{field} is required")
    normalized = " ".join(value.split())
    if len(normalized) > limit:
        raise LabHandoffError(f"{field} exceeds {limit} characters")
    return normalized


def _safe_id(value: Any, field: str) -> str:
    if not isinstance(value, str) or not SAFE_ID.fullmatch(value):
        raise LabHandoffError(f"{field} is invalid")
    return value


def _room_path(root: Path, value: Any, parent: Path, field: str) -> Path:
    if not isinstance(value, str) or not value:
        raise LabHandoffError(f"{field} is missing")
    path = Path(value).expanduser().resolve(strict=False)
    try:
        path.relative_to(parent.resolve())
    except ValueError:
        raise LabHandoffError(f"{field} must stay inside the room") from None
    return path


def _registry_projects(root: Path) -> dict[str, dict[str, Any]]:
    registry_path = root / "runtime/boss/registry.json"
    registry = _read_json(registry_path, {"schema_version": 1, "projects": {}})
    if registry.get("schema_version") != 1 or not isinstance(
        registry.get("projects"), dict
    ):
        raise LabHandoffError("BOSS registry is invalid")
    return copy.deepcopy(registry["projects"])


def _project_paused(root: Path, project: str) -> bool:
    try:
        from devroom_boss import BossRegistry

        boss_registry = BossRegistry(root)
        current = boss_registry.snapshot().get(project)
        if not isinstance(current, dict):
            raise LabHandoffError("Project is not registered")
        return boss_registry.admission_paused(current)
    except Exception as exc:
        if isinstance(exc, LabHandoffError):
            raise
        raise LabHandoffError("Unable to verify BOSS lifecycle state") from exc


def _assert_registry_record(
    record: Mapping[str, Any],
    projects: Mapping[str, Mapping[str, Any]],
    *,
    role: str,
) -> dict[str, Any]:
    project = str(record.get("project_id") or "")
    current = projects.get(project)
    if not isinstance(current, Mapping):
        raise LabHandoffError(f"{role} project is not registered")
    exact_fields = (
        "project_id",
        "boss_id",
        "thread_id",
        "session_id",
        "workspace",
        "generation",
        "checkpoint",
    )
    if any(current.get(field) != record.get(field) for field in exact_fields):
        raise LabHandoffError(f"{role} BOSS identity changed")
    if type(current.get("generation")) is not int or current["generation"] < 1:
        raise LabHandoffError(f"{role} BOSS generation is invalid")
    return copy.deepcopy(dict(current))


def _checkpoint(
    root: Path, record: Mapping[str, Any], *, role: str
) -> tuple[dict[str, Any], str]:
    checkpoint = _room_path(
        root,
        record.get("checkpoint"),
        root / "PROJECTS",
        f"{role} checkpoint",
    )
    if not checkpoint.is_file():
        raise LabHandoffError(f"{role} checkpoint is unavailable")
    value = _read_json(checkpoint, {})
    if value.get("project_id") != record.get("project_id"):
        raise LabHandoffError(f"{role} checkpoint project does not match")
    canonical = value.get("canonical_path")
    if not isinstance(canonical, str) or canonical != record.get("workspace"):
        raise LabHandoffError(f"{role} checkpoint workspace does not match")
    identity = {
        "project_id": value.get("project_id"),
        "canonical_path": canonical,
    }
    return value, _json_digest(identity)


def _task_packet(root: Path, task_id: str) -> tuple[dict[str, Any], str]:
    task_id = _safe_id(task_id, "task_id")
    path = root / "tasks" / task_id / "task.json"
    value = _read_json(path, {})
    if value.get("task_id") != task_id:
        raise LabHandoffError("Task packet identity does not match its directory")
    return value, _packet_digest(value)


def _registered_task(
    store: AdmissionStore, *, task_id: str, project: str
) -> dict[str, Any]:
    task = next(
        (
            item
            for item in store.read_queue()["tasks"]
            if item.get("task_id") == task_id
        ),
        None,
    )
    if not isinstance(task, dict):
        raise LabHandoffError("Task packet is not registered in admission")
    if task.get("project_id") != project:
        raise LabHandoffError("Task packet belongs to a different BOSS project")
    return task


def _assert_packet_registration(
    root: Path,
    store: AdmissionStore,
    *,
    task_id: str,
    project: str,
) -> tuple[dict[str, Any], dict[str, Any], str]:
    packet, packet_digest = _task_packet(root, task_id)
    registered = _registered_task(store, task_id=task_id, project=project)
    if registered.get("packet_sha256") != packet_digest:
        raise LabHandoffError("Registered task digest differs from the exact packet")
    if registered.get("attempt") != packet.get("attempt"):
        raise LabHandoffError("Registered task attempt differs from the exact packet")
    return packet, registered, packet_digest


def _attempt_archive_packet(
    root: Path,
    *,
    task_id: str,
    project: str,
    attempt: int,
) -> tuple[dict[str, Any], str]:
    path = (
        root
        / "tasks"
        / task_id
        / "attempts"
        / str(attempt)
        / "task.json"
    )
    packet = _read_json(path, {})
    if (
        packet.get("task_id") != task_id
        or packet.get("project_id") != project
        or packet.get("attempt") != attempt
    ):
        raise LabHandoffError("Original attempt archive identity does not match")
    return packet, _packet_digest(packet)


def _followup_instruction(
    root: Path,
    *,
    task_id: str,
    record: Mapping[str, Any],
    attempt: int,
) -> str:
    relative = record.get("instruction_path")
    expected = f"followups/attempt-{attempt}.md"
    digest = record.get("instruction_sha256")
    if relative != expected or not isinstance(digest, str) or not re.fullmatch(
        r"[0-9a-f]{64}", digest
    ):
        raise LabHandoffError("Follow-up continuation metadata is invalid")
    path = root / "tasks" / task_id / expected
    if not path.is_file():
        raise LabHandoffError("Follow-up continuation instruction is unavailable")
    try:
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as exc:
        raise LabHandoffError("Follow-up continuation instruction is unavailable") from exc
    if actual != digest:
        raise LabHandoffError("Follow-up continuation instruction hash changed")
    return expected


def _assert_native_followup(
    root: Path,
    *,
    task_id: str,
    project: str,
    original_packet: Mapping[str, Any],
    original_attempt: int,
    current_packet: Mapping[str, Any],
    current_attempt: int,
    original_packet_sha256: str,
    handoff: Mapping[str, Any],
) -> None:
    if current_attempt <= original_attempt:
        raise LabHandoffError("Follow-up attempt does not advance the original lease")
    if original_packet_sha256 != handoff.get("borrower_packet_sha256"):
        raise LabHandoffError("Original immutable borrower packet hash changed")
    for field in FOLLOWUP_ADMISSION_IDENTITY:
        if current_packet.get(field) != original_packet.get(field):
            raise LabHandoffError(
                f"Current task admission identity drifted at {field}"
            )

    original_history = original_packet.get("followup_history", [])
    if not isinstance(original_history, list):
        raise LabHandoffError("Original follow-up continuation history is invalid")
    expected_prefix_base = 1
    for item in original_history:
        if not isinstance(item, Mapping):
            raise LabHandoffError("Original follow-up continuation history is invalid")
        base_attempt = item.get("base_attempt")
        followup_attempt = item.get("attempt")
        if (
            type(base_attempt) is not int
            or type(followup_attempt) is not int
            or base_attempt != expected_prefix_base
            or followup_attempt != base_attempt + 1
        ):
            raise LabHandoffError(
                "Original follow-up continuation history is not contiguous"
            )
        _attempt_archive_packet(
            root,
            task_id=task_id,
            project=project,
            attempt=base_attempt,
        )
        _followup_instruction(
            root,
            task_id=task_id,
            record=item,
            attempt=followup_attempt,
        )
        expected_prefix_base = followup_attempt
    if expected_prefix_base != original_attempt:
        raise LabHandoffError(
            "Original follow-up history does not reach the borrowed attempt"
        )
    if original_history and original_packet.get("followup") != original_history[-1]:
        raise LabHandoffError("Original follow-up metadata differs from its history")

    history = current_packet.get("followup_history")
    if not isinstance(history, list) or len(history) <= len(original_history):
        raise LabHandoffError("Task has no post-borrow native follow-up history")
    if history[: len(original_history)] != original_history:
        raise LabHandoffError("Original follow-up history prefix changed")

    expected_base = original_attempt
    instruction_paths: list[str] = []
    for item in history[len(original_history) :]:
        if not isinstance(item, Mapping):
            raise LabHandoffError("Follow-up continuation history is invalid")
        base_attempt = item.get("base_attempt")
        followup_attempt = item.get("attempt")
        if (
            type(base_attempt) is not int
            or type(followup_attempt) is not int
            or base_attempt != expected_base
            or followup_attempt != base_attempt + 1
        ):
            raise LabHandoffError("Follow-up continuation history is not contiguous")
        _attempt_archive_packet(
            root,
            task_id=task_id,
            project=project,
            attempt=base_attempt,
        )
        instruction_paths.append(
            _followup_instruction(
                root,
                task_id=task_id,
                record=item,
                attempt=followup_attempt,
            )
        )
        expected_base = followup_attempt
    if expected_base != current_attempt:
        raise LabHandoffError("Follow-up continuation history does not reach current packet")
    if current_packet.get("followup") != history[-1]:
        raise LabHandoffError("Current follow-up metadata differs from its history")
    read_paths = current_packet.get("read_paths")
    if not isinstance(read_paths, list) or read_paths.count(instruction_paths[-1]) != 1:
        raise LabHandoffError("Current follow-up instruction is not in task read paths")


def _followup_return_receipt(
    root: Path,
    store: AdmissionStore,
    *,
    handoff: Mapping[str, Any],
    environment_id: str,
    borrower_project: str,
    borrower_task: str,
) -> dict[str, Any]:
    original_attempt = handoff.get("borrower_attempt")
    if type(original_attempt) is not int or original_attempt < 1:
        raise LabHandoffError("LAB handoff original attempt is invalid")
    current_packet, _ = _task_packet(root, borrower_task)
    current_attempt = current_packet.get("attempt")
    if type(current_attempt) is not int or current_attempt < 1:
        raise LabHandoffError("Current task attempt is invalid")
    if current_packet.get("project_id") != borrower_project:
        raise LabHandoffError("Current task belongs to a different BOSS project")

    original_packet, original_digest = _attempt_archive_packet(
        root,
        task_id=borrower_task,
        project=borrower_project,
        attempt=original_attempt,
    )
    _assert_native_followup(
        root,
        task_id=borrower_task,
        project=borrower_project,
        original_packet=original_packet,
        original_attempt=original_attempt,
        current_packet=current_packet,
        current_attempt=current_attempt,
        original_packet_sha256=original_digest,
        handoff=handoff,
    )

    runtime = _read_json(root / "tasks" / borrower_task / "runtime.json", {})
    receipt = _terminal_runtime_receipt(
        root,
        current_packet,
        borrower_task,
        current_attempt,
        runtime,
        vm_packet=original_packet,
        vm_attempt=original_attempt,
    )

    queue = store.read_queue()
    registered = next(
        (
            item
            for item in queue["tasks"]
            if item.get("task_id") == borrower_task
        ),
        None,
    )
    if (
        not isinstance(registered, dict)
        or registered.get("project_id") != borrower_project
        or registered.get("attempt") != original_attempt
        or registered.get("packet_sha256") != original_digest
    ):
        raise LabHandoffError("Original borrower admission registration changed")

    reservation_id = handoff.get("consumed_reservation_id")
    reservation = queue["reservations"].get(reservation_id)
    claim_id = _environment_claim(environment_id)
    if isinstance(reservation, dict) and reservation.get("state") in {
        "reserved",
        "launched",
    }:
        raise LabHandoffError("Original borrower admission lease is still active")
    if (
        not isinstance(reservation, dict)
        or reservation.get("state") != "released"
        or reservation.get("release_proof") != "owned_processes_stopped"
        or reservation.get("task_id") != borrower_task
        or reservation.get("project_id") != borrower_project
        or reservation.get("attempt") != original_attempt
        or reservation.get("lab_handoff_id") != handoff.get("handoff_id")
        or reservation.get("lab_handoff_environment") != environment_id
        or claims(reservation).get(claim_id) != EXCLUSIVE
    ):
        raise LabHandoffError("Original borrower admission lease binding changed")
    if runtime.get("reservation_id") != reservation_id:
        raise LabHandoffError("Follow-up runtime does not retain the original lease")
    if runtime.get("reservation_owner") != reservation.get("owner"):
        raise LabHandoffError("Follow-up runtime lease owner changed")
    release = runtime.get("admission_release")
    if not isinstance(release, Mapping) or _json_digest(release) != _json_digest(
        reservation
    ):
        raise LabHandoffError("Follow-up release differs from the original lease")

    archived_runtime = _read_json(
        root
        / "tasks"
        / borrower_task
        / "attempts"
        / str(original_attempt)
        / "runtime.json",
        {},
    )
    if (
        archived_runtime.get("task_id") != borrower_task
        or archived_runtime.get("attempt") != original_attempt
        or archived_runtime.get("reservation_id") != reservation_id
    ):
        raise LabHandoffError("Original attempt runtime does not retain the lease")
    return receipt


def _environment_claim(environment_id: str) -> str:
    return f"lab:environment:{environment_id}"


def _queued_runtime_receipt(runtime: Mapping[str, Any]) -> dict[str, Any]:
    forbidden = (
        "pid",
        "pid_fingerprint",
        "tui_pid",
        "tui_pid_fingerprint",
        "tui_supervisor_pid",
        "tui_supervisor_pid_fingerprint",
        "reservation_id",
        "thread_id",
        "turn_id",
        "window_id",
        "tty",
        "socket_path",
        "runtime_socket_path",
        "server_socket",
        "terminal_socket",
    )
    active = [
        key
        for key in forbidden
        if runtime.get(key) not in (None, "", [], {})
    ]
    if runtime.get("owned_processes"):
        active.append("owned_processes")
    if active:
        raise LabHandoffError(
            "QUEUED borrower runtime has launch authority: " + ", ".join(active)
        )
    return {
        "state": "QUEUED",
        "status": runtime.get("status"),
        "attempt": runtime.get("attempt"),
    }


def _vm_attestation_receipt(
    root: Path,
    packet: Mapping[str, Any],
    task_id: str,
    attempt: int,
    runtime: Mapping[str, Any],
) -> dict[str, Any] | None:
    vm_job = packet.get("vm_job")
    if not isinstance(vm_job, Mapping):
        return None
    recipe = vm_job.get("recipe")
    lab = packet.get("lab")
    uuid = lab.get("runner") if isinstance(lab, Mapping) else None
    if not isinstance(recipe, str) or not isinstance(uuid, str):
        raise LabHandoffError("VM task has no recipe or pinned runner")
    scope = {
        "task_id": task_id,
        "project_id": packet.get("project_id"),
        "attempt": attempt,
        "recipe": recipe,
        "uuid": uuid,
        "packet_sha256": _packet_digest(packet),
    }
    path = (
        root
        / "tasks"
        / "runtime"
        / "vm-jobs"
        / task_id
        / f"attempt-{attempt}"
        / "attestation.json"
    )
    receipt = _read_json(path, {})
    if receipt.get("scope") != scope:
        raise LabHandoffError("VM recipe attestation scope does not match")
    if recipe == "windows-guest-workload-v1" and receipt.get("cleanup_proven") is False:
        from devroom_vm_job import (
            Job, JobError, WINDOWS_LOGIN_PRECREATE_RECOVERY, _windows_login_precreate_proof, open_dir,
        )

        reservation_id = runtime.get("reservation_id")
        if not isinstance(reservation_id, str) or not reservation_id:
            raise LabHandoffError("Windows pre-create recovery has no exact reservation")
        try:
            with open_dir(path.parent) as private:
                proof = _windows_login_precreate_proof(Job(root, dict(packet)), private, reservation_id)
        except (OSError, ValueError, JobError) as error:
            raise LabHandoffError("Windows pre-create recovery source proof failed") from error
        recovery = _read_json(path.with_name(WINDOWS_LOGIN_PRECREATE_RECOVERY), {})
        fence = _read_json(path.with_name("terminal-fence.json"), {})
        if recovery != proof or fence != {
            "scope": scope,
            "reservation_id": reservation_id,
            "mode": "windows-login-precreate-recovery",
        }:
            raise LabHandoffError("Windows pre-create recovery is not sealed for this loan")
        return {
            "at": WINDOWS_LOGIN_PRECREATE_RECOVERY,
            "sha256": _json_digest(recovery),
            "phase": "FINISHED",
            "reservation_id": reservation_id,
        }
    if receipt.get("journal_version") != 2 or receipt.get("cleanup_proven") is not True:
        raise LabHandoffError("VM recipe attestation has no proven cleanup")
    reservation_id = runtime.get("reservation_id")
    phase = receipt.get("phase")
    if phase == "NO_POWER":
        if receipt.get("reservation_id") not in (None, reservation_id):
            raise LabHandoffError("VM no-power attestation reservation does not match")
    elif phase == "FINISHED":
        if (
            not isinstance(reservation_id, str)
            or receipt.get("reservation_id") != reservation_id
            or receipt.get("vm_stopped") is not True
            or receipt.get("guest_cleanup_proven") is not True
        ):
            raise LabHandoffError("VM finished attestation is incomplete")
    else:
        raise LabHandoffError("VM recipe attestation is not safely terminal")
    return {
        "at": path.name,
        "sha256": _json_digest(receipt),
        "phase": phase,
        "reservation_id": receipt.get("reservation_id"),
    }


def _terminal_runtime_receipt(
    root: Path,
    packet: Mapping[str, Any],
    task_id: str,
    attempt: int,
    runtime: Mapping[str, Any],
    *,
    vm_packet: Mapping[str, Any] | None = None,
    vm_attempt: int | None = None,
) -> dict[str, Any]:
    if runtime.get("attempt") != attempt:
        raise LabHandoffError("Terminal runtime attempt does not match")
    if runtime.get("status") not in {"CLOSE_PENDING", "ACCEPTED", "STOPPED"}:
        raise LabHandoffError(
            f"Runtime state is not safely terminal ({runtime.get('status') or 'UNKNOWN'})"
        )
    if runtime.get("completion_status") not in TERMINAL_COMPLETION:
        raise LabHandoffError("Runtime completion status is not ACCEPTED or STOPPED")
    process = runtime.get("process_exit_receipt")
    if not (
        isinstance(process, Mapping)
        and process.get("probe_complete") is True
        and process.get("stopped") is True
    ):
        raise LabHandoffError("Runtime process exit receipt is incomplete")
    request_end = runtime.get("request_end_receipt")
    if not (
        isinstance(request_end, Mapping)
        and request_end.get("state") in {"SERVER_EXIT_CONFIRMED", "NO_SERVER_RECORDED"}
    ):
        raise LabHandoffError("Runtime request-end receipt is incomplete")
    cleanup = runtime.get("cleanup_receipt")
    if not (
        isinstance(cleanup, Mapping)
        and cleanup.get("task_id") == task_id
        and cleanup.get("proven") is True
        and cleanup.get("applied") is True
    ):
        raise LabHandoffError("Runtime cleanup receipt is incomplete")
    reservation_id = runtime.get("reservation_id")
    release = runtime.get("admission_release")
    if reservation_id is not None or isinstance(release, Mapping):
        if not (
            isinstance(release, Mapping)
            and release.get("state") == "released"
            and (
                reservation_id is None
                or release.get("reservation_id") in (None, reservation_id)
            )
        ):
            raise LabHandoffError("Runtime admission release is not proven")
    attestation = _vm_attestation_receipt(
        root,
        packet if vm_packet is None else vm_packet,
        task_id,
        attempt if vm_attempt is None else vm_attempt,
        runtime,
    )
    return {
        "state": "TERMINAL",
        "status": runtime.get("status"),
        "completion_status": runtime.get("completion_status"),
        "process_exit_sha256": _json_digest(process),
        "request_end_sha256": _json_digest(request_end),
        "cleanup_sha256": _json_digest(cleanup),
        "admission_release_sha256": (
            _json_digest(release) if isinstance(release, Mapping) else None
        ),
        "vm_attestation": attestation,
    }


def _runtime_receipt(
    root: Path,
    packet: Mapping[str, Any],
    *,
    task_id: str,
    attempt: int,
    role: str,
) -> dict[str, Any]:
    path = root / "tasks" / task_id / "runtime.json"
    if not path.exists():
        return {"role": role, "state": "NO_RUNTIME", "attempt": attempt}
    runtime = _read_json(path, {})
    if runtime.get("attempt") != attempt:
        return {"role": role, "state": "NO_RUNTIME", "attempt": attempt}
    status = str(runtime.get("status") or "UNKNOWN")
    if status in QUEUED_RUNTIME:
        if role != "borrower":
            raise LabHandoffError("Lender runtime is still queued")
        return {"role": role, **_queued_runtime_receipt(runtime)}
    return {
        "role": role,
        **_terminal_runtime_receipt(root, packet, task_id, attempt, runtime),
    }


def _default_utmctl_status(uuid: str) -> str:
    executable = UTMCTL
    if not executable.is_file():
        raise LabHandoffError("Official UTM utmctl executable is unavailable")
    try:
        result = subprocess.run(
            [str(executable), "status", uuid],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise LabHandoffError("Unable to read the exact VM status") from exc
    if result.returncode != 0:
        raise LabHandoffError("utmctl could not prove the exact VM is stopped")
    return result.stdout


def _vm_is_stopped(
    environment: Mapping[str, Any],
    status_reader: Callable[[str], str],
) -> None:
    uuid = environment.get("uuid")
    if not isinstance(uuid, str) or not VM_UUID.fullmatch(uuid):
        raise LabHandoffError("VM environment has no exact UUID")
    output = status_reader(uuid)
    normalized = " ".join(str(output).casefold().split())
    if normalized not in {"stopped", "status: stopped"}:
        raise LabHandoffError("The exact VM UUID is not proven stopped")


def _inventory_fixture(
    root: Path,
    *,
    environment_id: str,
    reservation_id: str,
    status_reader: Callable[[str], str],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], str, str]:
    inventory_path = root / "lab-inventory.json"
    try:
        inventory = load_inventory(inventory_path)
    except Exception as exc:
        raise LabHandoffError("LAB inventory is unavailable or invalid") from exc
    environment = next(
        (
            item
            for item in inventory.get("environments", [])
            if item.get("id") == environment_id
        ),
        None,
    )
    if not isinstance(environment, dict):
        raise LabHandoffError("The exact lab environment is not registered")
    if environment.get("kind") not in SUPPORTED_KINDS:
        raise LabHandoffError("This lab environment kind cannot be handed off")
    if environment.get("status") not in {"AVAILABLE_VERIFIED", "AVAILABLE_UNTESTED"}:
        raise LabHandoffError("This lab environment is blocked or unsafe")
    active = [
        item
        for item in inventory.get("reservations", [])
        if isinstance(item, dict)
        and item.get("environment_id") == environment_id
        and not item.get("released_at")
    ]
    if len(active) != 1 or active[0].get("reservation_id") != reservation_id:
        raise LabHandoffError(
            "Legacy lab reservation ownership is ambiguous, released or changed"
        )
    reservation = active[0]
    _safe_id(reservation.get("owner"), "legacy reservation owner task")
    if environment.get("kind") == "vm":
        _vm_is_stopped(environment, status_reader)
    if lab_handoff_control_pending(environment) or lab_handoff_control_pending(
        reservation
    ):
        raise LabHandoffError("Lab environment has a pending control operation or conflict")
    return (
        inventory,
        environment,
        reservation,
        lab_handoff_environment_digest(environment),
        _json_digest(reservation),
    )


def _validate_acquisition_inventory(
    root: Path,
    *,
    handoff: Mapping[str, Any],
    selected: Mapping[str, Any] | None,
    status_reader: Callable[[str], str],
) -> dict[str, Any]:
    environment_id = str(handoff.get("environment_id") or "")
    reservation_id = str(handoff.get("legacy_reservation_id") or "")
    (
        inventory,
        environment,
        _reservation,
        environment_digest,
        reservation_digest,
    ) = _inventory_fixture(
        root,
        environment_id=environment_id,
        reservation_id=reservation_id,
        status_reader=status_reader,
    )
    if reservation_digest != handoff.get("inventory_reservation_sha256"):
        raise LabHandoffError("The legacy inventory reservation drifted after offer")
    if environment_digest != handoff.get("environment_sha256"):
        raise LabHandoffError("The exact lab environment drifted after offer")
    if environment.get("kind") == "vm" and environment.get("uuid") != handoff.get(
        "pinned_uuid"
    ):
        raise LabHandoffError("The pinned VM UUID changed after offer")
    if selected is not None:
        reservation = selected.get("reservation")
        if not isinstance(reservation, Mapping):
            raise LabHandoffError("Selected environment does not expose its reservation")
        if reservation.get("reservation_id") != reservation_id:
            raise LabHandoffError("Selected environment reservation is not the exact legacy one")
    if handoff.get("environment_kind") != environment.get("kind"):
        raise LabHandoffError("Inventory environment kind drifted after offer")
    return inventory


class LabHandoffService:
    """Validate and operate the durable LAB handoff fence."""

    def __init__(
        self,
        root: str | Path,
        *,
        admission: AdmissionStore | None = None,
        utmctl_status: Callable[[str], str] | None = None,
    ):
        self.root = Path(root).expanduser().resolve(strict=False)
        self.admission = admission or AdmissionStore(self.root)
        self.utmctl_status = utmctl_status or _default_utmctl_status

    def offer(
        self,
        current_record: Mapping[str, Any],
        *,
        environment_id: str,
        legacy_reservation_id: str,
        borrower_project: str,
        borrower_task: str,
        checkpoint_note: str,
    ) -> dict[str, Any]:
        environment_id = _safe_id(environment_id, "environment ID")
        legacy_reservation_id = _safe_id(
            legacy_reservation_id, "legacy reservation ID"
        )
        borrower_project = _safe_id(borrower_project, "borrower project")
        borrower_task = _safe_id(borrower_task, "borrower task")
        checkpoint_note = _bounded(checkpoint_note, "checkpoint note")
        projects = _registry_projects(self.root)
        lender = _assert_registry_record(current_record, projects, role="lender")
        borrower = _assert_registry_record(
            projects.get(borrower_project, {}),
            projects,
            role="borrower",
        )
        if lender.get("project_id") == borrower.get("project_id"):
            raise LabHandoffError("The lender and borrower must be different BOSS projects")
        _, borrower_registered, borrower_digest = _assert_packet_registration(
            self.root,
            self.admission,
            task_id=borrower_task,
            project=borrower_project,
        )
        if borrower_registered.get("accepted"):
            raise LabHandoffError("An accepted borrower task cannot be fenced")
        if borrower_registered.get("lab_environment") != environment_id:
            raise LabHandoffError(
                "Borrower registration does not name the exact lab environment"
            )
        if claims(borrower_registered).get(_environment_claim(environment_id)) not in {
            "SHARED",
            EXCLUSIVE,
        }:
            raise LabHandoffError("Borrower registration lacks the exact environment claim")
        existing = self.admission.read_lab_handoffs(environment_id=environment_id)
        if len(existing) == 1:
            current = existing[0]
            if (
                current.get("legacy_reservation_id") == legacy_reservation_id
                and current.get("lender_project") == lender["project_id"]
                and current.get("lender_generation") == lender["generation"]
                and current.get("borrower_project") == borrower["project_id"]
                and current.get("borrower_task") == borrower_task
                and current.get("borrower_generation") == borrower["generation"]
                and current.get("borrower_attempt") == borrower_registered["attempt"]
                and current.get("borrower_packet_sha256") == borrower_digest
            ):
                return current
        if _project_paused(self.root, borrower["project_id"]):
            raise LabHandoffError("borrower BOSS is Owner-paused")
        _, lender_checkpoint_digest = _checkpoint(
            self.root, lender, role="lender"
        )
        _, borrower_checkpoint_digest = _checkpoint(
            self.root, borrower, role="borrower"
        )
        borrower_receipt = _runtime_receipt(
            self.root,
            _task_packet(self.root, borrower_task)[0],
            task_id=borrower_task,
            attempt=int(borrower_registered["attempt"]),
            role="borrower",
        )
        inventory_path = self.root / "lab-inventory.json"
        with inventory_lock(inventory_path):
            (
                _inventory,
                environment,
                inventory_reservation,
                environment_digest,
                inventory_digest,
            ) = _inventory_fixture(
                self.root,
                environment_id=environment_id,
                reservation_id=legacy_reservation_id,
                status_reader=self.utmctl_status,
            )
            lender_task_id = _safe_id(
                inventory_reservation.get("owner"),
                "legacy reservation owner task",
            )
            lender_packet, _ = _task_packet(self.root, lender_task_id)
            if lender_packet.get("project_id") != lender["project_id"]:
                raise LabHandoffError(
                    "Legacy reservation owner task belongs to a different BOSS project"
                )
            _, lender_registered, lender_digest = _assert_packet_registration(
                self.root,
                self.admission,
                task_id=lender_task_id,
                project=lender["project_id"],
            )
            lender_receipt = _runtime_receipt(
                self.root,
                lender_packet,
                task_id=lender_task_id,
                attempt=int(lender_registered["attempt"]),
                role="lender",
            )
            try:
                return self.admission.offer_lab_handoff(
                    {
                        "environment_id": environment_id,
                        "environment_kind": environment["kind"],
                        "legacy_reservation_id": legacy_reservation_id,
                        "lender_project": lender["project_id"],
                        "lender_task": lender_task_id,
                        "lender_generation": lender["generation"],
                        "lender_attempt": lender_registered["attempt"],
                        "borrower_project": borrower["project_id"],
                        "borrower_task": borrower_task,
                        "borrower_generation": borrower["generation"],
                        "borrower_attempt": borrower_registered["attempt"],
                        "borrower_packet_sha256": borrower_digest,
                        "environment_sha256": environment_digest,
                        "pinned_uuid": environment.get("uuid"),
                        "inventory_reservation_sha256": inventory_digest,
                        "lender_checkpoint_sha256": lender_checkpoint_digest,
                        "borrower_checkpoint_sha256": borrower_checkpoint_digest,
                        "lender_receipt_sha256": _json_digest(lender_receipt),
                        "borrower_receipt_sha256": _json_digest(borrower_receipt),
                        "checkpoint_note": checkpoint_note,
                    }
                )
            except AdmissionError as exc:
                raise LabHandoffError(str(exc)) from exc

    def status(
        self,
        current_record: Mapping[str, Any],
        *,
        environment_id: str | None = None,
    ) -> dict[str, Any]:
        projects = _registry_projects(self.root)
        current = _assert_registry_record(current_record, projects, role="current")
        if environment_id is not None:
            environment_id = _safe_id(environment_id, "environment ID")
        values = self.admission.read_lab_handoffs(environment_id=environment_id)
        visible = [
            item
            for item in values
            if current["project_id"]
            in (item.get("lender_project"), item.get("borrower_project"))
        ]
        if values and not visible:
            raise LabHandoffError("This LAB handoff belongs to other BOSS projects")
        return {"handoffs": visible}

    def cancel(
        self,
        current_record: Mapping[str, Any],
        *,
        environment_id: str,
        note: str,
    ) -> dict[str, Any]:
        projects = _registry_projects(self.root)
        lender = _assert_registry_record(current_record, projects, role="lender")
        environment_id = _safe_id(environment_id, "environment ID")
        note = _bounded(note, "cancellation note")
        inventory_path = self.root / "lab-inventory.json"
        with inventory_lock(inventory_path):
            try:
                return self.admission.cancel_lab_handoff(
                    environment_id,
                    lender_project=lender["project_id"],
                    lender_generation=lender["generation"],
                    note=note,
                )
            except AdmissionError as exc:
                raise LabHandoffError(str(exc)) from exc

    def return_environment(
        self,
        current_record: Mapping[str, Any],
        *,
        environment_id: str,
        borrower_task: str,
        cleanup_evidence: str,
    ) -> dict[str, Any]:
        projects = _registry_projects(self.root)
        borrower = _assert_registry_record(current_record, projects, role="borrower")
        environment_id = _safe_id(environment_id, "environment ID")
        borrower_task = _safe_id(borrower_task, "borrower task")
        cleanup_evidence = _bounded(cleanup_evidence, "cleanup evidence")
        active = self.admission.read_lab_handoffs(environment_id=environment_id)
        if len(active) != 1:
            raise LabHandoffError("No exact live LAB handoff is available to return")
        handoff = active[0]
        if (
            handoff.get("borrower_project") != borrower["project_id"]
            or handoff.get("borrower_task") != borrower_task
            or handoff.get("borrower_generation") != borrower["generation"]
        ):
            raise LabHandoffError("Only the exact current borrower can return this LAB")
        borrower_packet, borrower_digest = _task_packet(self.root, borrower_task)
        original_attempt = int(handoff["borrower_attempt"])
        if borrower_packet.get("attempt") == original_attempt:
            if borrower_digest != handoff.get("borrower_packet_sha256"):
                raise LabHandoffError("Borrower packet changed after LAB handoff offer")
            runtime_receipt = _runtime_receipt(
                self.root,
                borrower_packet,
                task_id=borrower_task,
                attempt=original_attempt,
                role="borrower",
            )
        else:
            runtime_receipt = _followup_return_receipt(
                self.root,
                self.admission,
                handoff=handoff,
                environment_id=environment_id,
                borrower_project=borrower["project_id"],
                borrower_task=borrower_task,
            )
        if runtime_receipt.get("state") != "TERMINAL":
            raise LabHandoffError(
                f"Borrower cleanup is not terminal ({runtime_receipt.get('state')}); "
                "handoff remains held"
            )
        inventory_path = self.root / "lab-inventory.json"
        with inventory_lock(inventory_path):
            (
                _inventory,
                environment,
                _reservation,
                environment_digest,
                inventory_digest,
            ) = _inventory_fixture(
                self.root,
                environment_id=environment_id,
                reservation_id=str(handoff["legacy_reservation_id"]),
                status_reader=self.utmctl_status,
            )
            if inventory_digest != handoff.get("inventory_reservation_sha256"):
                raise LabHandoffError("The retained legacy reservation drifted")
            if environment_digest != handoff.get("environment_sha256"):
                raise LabHandoffError("The exact lab environment drifted")
            if environment.get("kind") == "vm" and environment.get("uuid") != handoff.get(
                "pinned_uuid"
            ):
                raise LabHandoffError("The pinned VM UUID changed")
            try:
                return self.admission.return_lab_handoff(
                    environment_id,
                    borrower_project=borrower["project_id"],
                    borrower_task=borrower_task,
                    borrower_attempt=handoff["borrower_attempt"],
                    cleanup_evidence=cleanup_evidence,
                )
            except AdmissionError as exc:
                raise LabHandoffError(str(exc)) from exc

    def retire_legacy_environment(
        self,
        current_record: Mapping[str, Any],
        *,
        environment_id: str,
        legacy_reservation_id: str,
        cleanup_evidence: str,
    ) -> dict[str, Any]:
        from devroom_lease_authority import LeaseAuthorityError, retire_legacy_hold

        try:
            return retire_legacy_hold(
                self.root,
                current_record,
                environment_id=environment_id,
                reservation_id=legacy_reservation_id,
                cleanup_evidence=cleanup_evidence,
                status_reader=self.utmctl_status,
            )
        except LeaseAuthorityError as exc:
            raise LabHandoffError(str(exc)) from exc


def authorize_borrower_acquisition(
    root: str | Path,
    registered: Mapping[str, Any],
    *,
    environment_id: str,
    selected: Mapping[str, Any] | None,
    inventory_locked: bool = False,
    utmctl_status: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Revalidate a live offered fence immediately before admission."""

    root = Path(root).expanduser().resolve(strict=False)
    environment_id = _safe_id(environment_id, "environment ID")
    store = AdmissionStore(root)
    handoffs = store.read_lab_handoffs(environment_id=environment_id)
    if len(handoffs) != 1 or handoffs[0].get("state") != "offered":
        raise LabHandoffError("No offered LAB handoff authorizes this acquisition")
    handoff = handoffs[0]
    task_id = str(registered.get("task_id") or "")
    if (
        handoff.get("borrower_project") != registered.get("project_id")
        or handoff.get("borrower_task") != task_id
        or handoff.get("borrower_attempt") != registered.get("attempt")
        or handoff.get("borrower_packet_sha256") != registered.get("packet_sha256")
    ):
        raise LabHandoffError("LAB handoff fence names a different borrower task")
    packet, packet_digest = _task_packet(root, task_id)
    if (
        packet.get("project_id") != registered.get("project_id")
        or packet.get("attempt") != registered.get("attempt")
        or packet_digest != registered.get("packet_sha256")
        or packet_digest != handoff.get("borrower_packet_sha256")
    ):
        raise LabHandoffError("Borrower packet changed after LAB handoff offer")
    projects = _registry_projects(root)
    lender = _assert_registry_record(
        projects.get(handoff.get("lender_project"), {}),
        projects,
        role="lender",
    )
    borrower = _assert_registry_record(
        projects.get(handoff.get("borrower_project"), {}),
        projects,
        role="borrower",
    )
    if (
        lender.get("generation") != handoff.get("lender_generation")
        or borrower.get("generation") != handoff.get("borrower_generation")
    ):
        raise LabHandoffError("BOSS generation changed after LAB handoff offer")
    if _project_paused(root, borrower["project_id"]):
        raise LabHandoffError("borrower BOSS is Owner-paused")
    _, lender_checkpoint_digest = _checkpoint(root, lender, role="lender")
    _, borrower_checkpoint_digest = _checkpoint(root, borrower, role="borrower")
    if (
        lender_checkpoint_digest != handoff.get("lender_checkpoint_sha256")
        or borrower_checkpoint_digest != handoff.get("borrower_checkpoint_sha256")
    ):
        raise LabHandoffError("BOSS checkpoint changed after LAB handoff offer")
    if claims(registered).get(_environment_claim(environment_id)) not in {
        "SHARED",
        EXCLUSIVE,
    }:
        raise LabHandoffError("Borrower registration no longer claims the exact LAB")
    lender_packet, _ = _task_packet(root, str(handoff["lender_task"]))
    borrower_packet, _ = _task_packet(root, task_id)
    lender_receipt = _runtime_receipt(
        root,
        lender_packet,
        task_id=str(handoff["lender_task"]),
        attempt=int(handoff["lender_attempt"]),
        role="lender",
    )
    borrower_receipt = _runtime_receipt(
        root,
        borrower_packet,
        task_id=task_id,
        attempt=int(handoff["borrower_attempt"]),
        role="borrower",
    )
    if (
        _json_digest(lender_receipt) != handoff.get("lender_receipt_sha256")
        or _json_digest(borrower_receipt)
        != handoff.get("borrower_receipt_sha256")
    ):
        raise LabHandoffError("Task lifecycle receipts changed after LAB handoff offer")
    reader = utmctl_status or _default_utmctl_status
    inventory_path = root / "lab-inventory.json"
    if inventory_locked:
        _validate_acquisition_inventory(
            root,
            handoff=handoff,
            selected=selected,
            status_reader=reader,
        )
    else:
        with inventory_lock(inventory_path):
            _validate_acquisition_inventory(
                root,
                handoff=handoff,
                selected=selected,
                status_reader=reader,
            )
    return handoff


def handle_boss_command(
    root: str | Path,
    current_record: Mapping[str, Any],
    *,
    action: str,
    environment_id: str | None = None,
    legacy_reservation_id: str | None = None,
    borrower_project: str | None = None,
    borrower_task: str | None = None,
    checkpoint_note: str | None = None,
    cleanup_evidence: str | None = None,
) -> dict[str, Any]:
    """Small CLI-facing facade used by `devroom_boss_cli`."""

    service = LabHandoffService(root)
    if action == "lab-offer":
        return service.offer(
            current_record,
            environment_id=str(environment_id or ""),
            legacy_reservation_id=str(legacy_reservation_id or ""),
            borrower_project=str(borrower_project or ""),
            borrower_task=str(borrower_task or ""),
            checkpoint_note=str(checkpoint_note or ""),
        )
    if action == "lab-return":
        return service.return_environment(
            current_record,
            environment_id=str(environment_id or ""),
            borrower_task=str(borrower_task or ""),
            cleanup_evidence=str(cleanup_evidence or ""),
        )
    if action == "lab-retire":
        return service.retire_legacy_environment(
            current_record,
            environment_id=str(environment_id or ""),
            legacy_reservation_id=str(legacy_reservation_id or ""),
            cleanup_evidence=str(cleanup_evidence or ""),
        )
    if action == "lab-cancel":
        return service.cancel(
            current_record,
            environment_id=str(environment_id or ""),
            note=str(checkpoint_note or ""),
        )
    if action == "lab-status":
        return service.status(current_record, environment_id=environment_id)
    raise LabHandoffError("Unsupported LAB handoff command")
