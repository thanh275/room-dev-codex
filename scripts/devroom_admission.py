#!/usr/bin/env python3
"""Atomic admission and scheduling primitives for PHONG DEV CODEX V3.

The controller must call :meth:`AdmissionStore.try_acquire` before it launches
any process, then launch outside the admission lock.  A successful reservation
is durable and contains the selected key ID, worktree, normalized scopes and
shared resources.  It is not a process lease: the controller must record the
launched process identities with ``mark_launched`` as soon as they are known.

Public API (all paths and key values are public identifiers, never credentials):

``AdmissionStore(root, *, clock=time.time, resource_provider=measure_host_resources)``
    Open a store rooted at the room directory.

``register_task(task, *, accepted=False) -> dict``
    Atomically register one task packet or normalized task mapping.

``register_tasks(tasks, *, accepted=False) -> list[dict]``
    Atomically register a batch.  Use this for forward references; the final
    graph is rejected if it contains an unknown dependency, a cycle, or an
    accepted task whose dependency is neither already accepted nor accepted in
    the same batch.

``read_queue(*, keys=None, resources=None) -> dict``
    Read the durable queue, reservations, round-robin cursor and current block
    reasons.  ``keys`` may be supplied for a dry-run capacity view.

``try_acquire(task_id=None, *, keys, owner) -> dict | None``
    Atomically reserve by stable task ID or select the next ready task.  Return
    ``None`` when no launch is safe.  ``keys`` is an ordered sequence of key IDs
    or public metadata mappings such as
    ``{"id": "provider-1", "provider": "deepseek", "max_concurrency": 1,
    "enabled": True, "cooldown_until": 1760000000}``.

``mark_launched(reservation_id, *, owner, owned_processes) -> dict``
    Attach the controller-verified process identities to a reservation.

``adopt_reservation(reservation_id, *, owner, owned_processes) -> dict``
    Recover an existing reservation after a controller restart.  The new
    controller must first verify every process PID/fingerprint itself.

``release(reservation_id, *, owner, owned_processes_stopped) -> dict``
    Release only after the owning controller proves all processes stopped.

``mark_accepted(task_id) -> dict``
    Record the BOSS/controller decision that dependencies may consume.

``clear_key_mapping(task_id) -> None``
    Explicitly forget a stable key mapping after proving no owned process is
    running.  Ordinary release intentionally keeps the mapping.

Crash recovery contract
-----------------------
1. Every acquire and state transition is serialized by a room-wide flock and
   committed with an atomic JSON replacement.
2. The reservation is visible before launch.  If the controller crashes after
   writing the reservation, it must inspect durable task runtime ownership and
   either adopt matching processes or prove none exist before release.
3. A missing, disabled, cooling-down or over-capacity mapped key is a hard
   admission failure.  The module never guesses a replacement credential.
4. Release never infers that a process stopped.  A false/missing proof leaves
   the reservation active.
"""

from __future__ import annotations

import contextlib
import contextvars
import copy
import ctypes
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import posixpath
import re
import shutil
import subprocess
import tempfile
import time
from typing import Any, Callable, Iterable, Mapping, Sequence
import uuid


from devroom_resources import claims, conflicts, normalize_claims


SCHEMA_VERSION = 1
ACTIVE_RESERVATION_STATES = {"reserved", "launched"}
ACTIVE_LAB_HANDOFF_STATES = {"offered", "borrowed"}
SAFE_KEY_ID_RE = re.compile(r"^[A-Za-z0-9._:/@+-]+$")
SCHEDULER_OWNER_ACTORS = {"local_owner", "telegram_owner", "native_owner"}
SCHEDULER_MODES = {"MULTI_BOSS", "SOLO"}
WAITING_POLICY = "WAITING_POLICY"
_RESOURCE_SNAPSHOT_OVERRIDE: contextvars.ContextVar[
    dict[str, Any] | None
] = contextvars.ContextVar("devroom_resource_snapshot_override", default=None)
FAIRNESS_DIMENSIONS = ("cpu", "memory_mb", "disk_mb")
WINDOWS_CONTINUATION_HOLD = "windows_continuation"


class AdmissionError(RuntimeError):
    """Expected admission failure with a safe, actionable message."""


def _default_scheduler_mode() -> dict[str, Any]:
    return {
        "mode": "MULTI_BOSS",
        "project_id": None,
        "boss_id": None,
        "generation": None,
        "actor": None,
        "revision": 0,
        "updated_at": None,
    }


def _normalize_scheduler_mode(value: Any) -> dict[str, Any]:
    if value is None:
        return _default_scheduler_mode()
    if not isinstance(value, Mapping):
        raise AdmissionError("scheduler_mode must be an object")
    raw_mode = value.get("mode", "MULTI_BOSS")
    mode = str(raw_mode).strip().upper()
    if mode not in SCHEDULER_MODES:
        raise AdmissionError("scheduler_mode.mode must be MULTI_BOSS or SOLO")
    result = {
        "mode": mode,
        "project_id": value.get("project_id"),
        "boss_id": value.get("boss_id"),
        "generation": value.get("generation"),
        "actor": value.get("actor"),
        "revision": value.get("revision", 0),
        "updated_at": value.get("updated_at"),
    }
    if mode == "MULTI_BOSS":
        if any(
            result[field] is not None
            for field in ("project_id", "boss_id", "generation")
        ):
            raise AdmissionError("MULTI_BOSS scheduler_mode cannot target a project")
    else:
        for field in ("project_id", "boss_id"):
            item = result[field]
            if (
                not isinstance(item, str)
                or not item
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", item)
            ):
                raise AdmissionError(f"SOLO scheduler_mode requires {field}")
        if (
            type(result["generation"]) is not int
            or result["generation"] < 1
        ):
            raise AdmissionError(
                "SOLO scheduler_mode requires a positive generation"
            )
    if type(result["revision"]) is not int or result["revision"] < 0:
        raise AdmissionError("scheduler_mode.revision must be non-negative")
    actor = result["actor"]
    if actor is not None and (
        not isinstance(actor, str)
        or not actor
        or len(actor) > 128
        or re.search(r"[\x00-\x1f\x7f]", actor)
    ):
        raise AdmissionError("scheduler_mode.actor is invalid")
    return result


def _fairness_requirements(
    task: Mapping[str, Any],
    resources: Mapping[str, Any] | None = None,
) -> dict[str, float]:
    """Return non-negative requirements, including measured fallback minima."""

    requirements = {
        str(key): max(0.0, float(value))
        for key, value in task.get("requirements", {}).items()
    }
    resources = resources or {}
    if "cpu" not in requirements and "cpu_count" in resources:
        requirements["cpu"] = 1.0
    if (
        "memory_mb" not in requirements
        and "memory_total_mb" in resources
        and "cpu_count" in resources
        and float(resources["cpu_count"]) > 0
    ):
        requirements["memory_mb"] = (
            float(resources["memory_total_mb"]) / float(resources["cpu_count"])
        )
    for key in FAIRNESS_DIMENSIONS:
        requirements.setdefault(key, 0.0)
    return requirements


def _registered_epoch(task: Mapping[str, Any]) -> float:
    try:
        return datetime.fromisoformat(
            str(task.get("registered_at")).replace("Z", "+00:00")
        ).timestamp()
    except (TypeError, ValueError):
        return float("inf")


def active_commitments(
    reservations: Mapping[str, Any] | Iterable[Mapping[str, Any]],
) -> dict[str, dict[str, float]]:
    """Sum each active reservation exactly once by project and dimension."""

    values = (
        reservations.values()
        if isinstance(reservations, Mapping)
        else reservations
    )
    result: dict[str, dict[str, float]] = {}
    for reservation in values:
        if (
            not isinstance(reservation, Mapping)
            or reservation.get("state") not in ACTIVE_RESERVATION_STATES
        ):
            continue
        project = str(reservation.get("project_id", ""))
        current = result.setdefault(
            project, {key: 0.0 for key in FAIRNESS_DIMENSIONS}
        )
        requirements = reservation.get("requirements", {})
        if not isinstance(requirements, Mapping):
            continue
        for key in FAIRNESS_DIMENSIONS:
            current[key] += max(0.0, float(requirements.get(key, 0) or 0))
    return result


def _max_min_targets(
    demands: Mapping[str, float],
    capacity: float | None,
) -> dict[str, float]:
    """Water-fill finite project demands within one contended dimension."""

    positive = {
        str(project): max(0.0, float(value))
        for project, value in demands.items()
        if float(value) > 0
    }
    if not positive or capacity is None or float(capacity) <= 0:
        return {project: 0.0 for project in positive}
    remaining = min(float(capacity), sum(positive.values()))
    pending = set(positive)
    targets = {project: 0.0 for project in positive}
    while pending and remaining > 1e-12:
        share = remaining / len(pending)
        satisfied = [
            project for project in pending if positive[project] <= share + 1e-12
        ]
        if satisfied:
            for project in sorted(satisfied):
                targets[project] = positive[project]
                remaining -= positive[project]
                pending.remove(project)
            remaining = max(0.0, remaining)
            continue
        for project in pending:
            targets[project] = share
        break
    return targets


def demand_fairness_key(
    tasks: Mapping[str, Mapping[str, Any]],
    eligible_ids: Sequence[str],
    resources: Mapping[str, Any],
    *,
    reservations: Mapping[str, Any] | Iterable[Mapping[str, Any]] = (),
    capacities: Mapping[str, float | None] | None = None,
    grants: Mapping[str, Any] | None = None,
    order: Sequence[str] | None = None,
    queue_cursor: int | None = None,
    now: float | None = None,
    fair_wait_seconds: float = 30.0,
) -> dict[str, tuple[float, ...]]:
    """Return the shared demand-aware max-min key for admission and dispatch.

    ``eligible_ids`` is the already-admissible ready set. Active reservations
    are commitments, not second copies of pending demand. A dimension is
    compared only when at least two projects have actual demand on it.
    """

    unique_eligible: list[str] = []
    seen: set[str] = set()
    active = [
        reservation
        for reservation in (
            reservations.values()
            if isinstance(reservations, Mapping)
            else reservations
        )
        if isinstance(reservation, Mapping)
        and reservation.get("state") in ACTIVE_RESERVATION_STATES
    ]
    active_ids = {
        str(reservation.get("task_id", ""))
        for reservation in active
    }
    for task_id in eligible_ids:
        if (
            task_id in seen
            or task_id in active_ids
            or task_id not in tasks
        ):
            continue
        seen.add(task_id)
        unique_eligible.append(task_id)

    commitments = active_commitments(active)
    demand: dict[str, dict[str, float]] = {}
    for project, values in commitments.items():
        demand[project] = dict(values)
    for task_id in unique_eligible:
        task = tasks[task_id]
        project = str(task.get("project_id", ""))
        current = demand.setdefault(
            project, {key: 0.0 for key in FAIRNESS_DIMENSIONS}
        )
        requirements = _fairness_requirements(task, resources)
        for key in FAIRNESS_DIMENSIONS:
            current[key] += requirements[key]

    targets: dict[str, dict[str, float]] = {
        key: _max_min_targets(
            {
                project: values[key]
                for project, values in demand.items()
            },
            (capacities or {}).get(key),
        )
        for key in FAIRNESS_DIMENSIONS
    }
    all_order = list(order or tasks)
    positions = {task_id: index for index, task_id in enumerate(all_order)}
    ranks: dict[str, int] = {}
    project_positions: dict[str, int] = {}
    for task_id in all_order:
        task = tasks.get(task_id)
        if not isinstance(task, Mapping):
            continue
        project = str(task.get("project_id", ""))
        ranks[task_id] = project_positions.get(project, 0)
        project_positions[project] = ranks[task_id] + 1
    cursor_position = (
        int(queue_cursor) % len(all_order)
        if isinstance(queue_cursor, int) and all_order
        else 0
    )
    current_time = float(time.time() if now is None else now)
    result: dict[str, tuple[float, ...]] = {}
    for task_id in unique_eligible:
        task = tasks[task_id]
        project = str(task.get("project_id", ""))
        requirements = _fairness_requirements(task, resources)
        projected = commitments.get(
            project, {key: 0.0 for key in FAIRNESS_DIMENSIONS}
        )
        ratios: list[float] = []
        for key in FAIRNESS_DIMENSIONS:
            if requirements[key] <= 0:
                continue
            project_demands = {
                other: values[key]
                for other, values in demand.items()
                if values[key] > 0
            }
            if len(project_demands) < 2 or project not in project_demands:
                continue
            target = targets[key].get(project, 0.0)
            if target > 0:
                ratios.append(projected[key] / target)

        requested = claims(task)
        exclusive_overlap = any(
            str(tasks[other].get("project_id", "")) != project
            and bool(conflicts(requested, claims(tasks[other])))
            for other in unique_eligible
            if other != task_id
        )
        waited = max(0.0, current_time - _registered_epoch(task))
        exclusive_aged = 0.0 if (
            exclusive_overlap and waited >= max(0.0, fair_wait_seconds)
        ) else 1.0
        position = positions.get(task_id, len(all_order))
        circular = (
            float((position - cursor_position) % len(all_order))
            if all_order
            else float(position)
        )
        result[task_id] = (
            exclusive_aged,
            max(ratios, default=0.0),
            float((grants or {}).get(project, 0) or 0),
            _registered_epoch(task),
            circular,
            float(ranks.get(task_id, 0)),
            float(position),
        )
    return result


def _gate_passed(value: Any) -> bool:
    if value is True:
        return True
    if isinstance(value, Mapping):
        value = value.get("status", value.get("state"))
    return str(value or "").upper() in {
        "PASS",
        "PASSED",
        "COMPLETE",
        "COMPLETED",
        "REVIEWED",
        "READY",
    }


def _normalize_policy_hold(
    value: Any,
    *,
    task_id: str,
    project_id: str,
    project_checkpoint: Any,
) -> dict[str, Any] | None:
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise AdmissionError("policy_hold must be an object")
    kind = str(value.get("kind", "")).replace("-", "_")
    if kind != WINDOWS_CONTINUATION_HOLD:
        raise AdmissionError("policy_hold.kind is unsupported")
    if value.get("task_id") != task_id or value.get("project_id") != project_id:
        raise AdmissionError("policy_hold must identify the exact task and project")
    checkpoint = value.get("checkpoint", value.get("project_checkpoint"))
    plan = value.get("reviewed_plan")
    plan_checkpoint = (
        plan.get("checkpoint", plan.get("project_checkpoint"))
        if isinstance(plan, Mapping)
        else value.get("reviewed_plan_checkpoint")
    )
    if not checkpoint or checkpoint != plan_checkpoint:
        raise AdmissionError(
            "policy_hold requires one matching reviewed-plan checkpoint"
        )
    if project_checkpoint and checkpoint != project_checkpoint:
        raise AdmissionError("policy_hold checkpoint does not match project ownership")
    if not _gate_passed(value.get("gate_a")) or not _gate_passed(
        value.get("gate_b")
    ):
        raise AdmissionError("policy_hold requires true Gate-A and Gate-B markers")
    if not _gate_passed(plan):
        raise AdmissionError("policy_hold requires a reviewed plan")
    return {
        "kind": WINDOWS_CONTINUATION_HOLD,
        "task_id": task_id,
        "project_id": project_id,
        "checkpoint": str(checkpoint),
        "gate_a": "PASS",
        "gate_b": "PASS",
        "reviewed_plan": "REVIEWED",
    }


def lab_handoff_environment_digest(environment: Mapping[str, Any]) -> str:
    """Fingerprint security-relevant environment fields, not display metadata."""

    fields = (
        "id",
        "platform",
        "arch",
        "kind",
        "uuid",
        "status",
        "capabilities",
    )
    value = {key: environment.get(key) for key in fields}
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def lab_handoff_control_pending(value: Any) -> bool:
    if isinstance(value, Mapping):
        for key, item in value.items():
            normalized = str(key).casefold()
            if (
                normalized in {"control_pending", "pending", "pending_operation", "operation_pending", "conflict", "conflicts"}
                and item not in (None, False, "", [], {})
            ):
                return True
            if lab_handoff_control_pending(item):
                return True
    elif isinstance(value, list):
        return any(lab_handoff_control_pending(item) for item in value)
    return False


def _lab_inventory_problem(
    root: Path,
    handoff: Mapping[str, Any],
) -> str | None:
    environment_id = handoff.get("environment_id")
    reservation_id = handoff.get("legacy_reservation_id")
    if not isinstance(environment_id, str) or not isinstance(reservation_id, str):
        return "handoff inventory identity is incomplete"
    inventory = _read_json(root / "lab-inventory.json", {})
    environment = next(
        (
            item
            for item in inventory.get("environments", [])
            if isinstance(item, dict) and item.get("id") == environment_id
        ),
        None,
    )
    if not isinstance(environment, dict):
        return f"lab environment {environment_id} disappeared"
    if environment.get("status") not in {"AVAILABLE_VERIFIED", "AVAILABLE_UNTESTED"}:
        return f"lab environment {environment_id} is blocked or unsafe"
    if lab_handoff_environment_digest(environment) != handoff.get(
        "environment_sha256"
    ):
        return f"lab environment {environment_id} changed after offer"
    if environment.get("kind") == "vm":
        pinned_uuid = handoff.get("pinned_uuid")
        if not isinstance(pinned_uuid, str) or environment.get("uuid") != pinned_uuid:
            return "pinned VM UUID changed"
    active = [
        item
        for item in inventory.get("reservations", [])
        if isinstance(item, dict)
        and item.get("environment_id") == environment_id
        and not item.get("released_at")
    ]
    if len(active) != 1 or active[0].get("reservation_id") != reservation_id:
        return "legacy lab reservation ownership is ambiguous or changed"
    reservation = active[0]
    digest = hashlib.sha256(
        json.dumps(reservation, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
    ).hexdigest()
    if digest != handoff.get("inventory_reservation_sha256"):
        return "legacy lab reservation changed after offer"
    if lab_handoff_control_pending(environment) or lab_handoff_control_pending(
        reservation
    ):
        return "lab environment has a pending control operation or conflict"
    return None


@contextlib.contextmanager
def resource_snapshot_scope(
    snapshot: Mapping[str, Any],
) -> Iterable[None]:
    """Reuse one measured snapshot across a serial scheduler decision."""

    token = _RESOURCE_SNAPSHOT_OVERRIDE.set(copy.deepcopy(dict(snapshot)))
    try:
        yield
    finally:
        _RESOURCE_SNAPSHOT_OVERRIDE.reset(token)


def _timestamp(value: float | None = None) -> str:
    epoch = time.time() if value is None else value
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def _measurement_age_seconds(
    measured_at: Any,
    now: float,
) -> float | None:
    if not isinstance(measured_at, str) or not measured_at.strip():
        return None
    try:
        parsed = datetime.fromisoformat(measured_at.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return max(0.0, now - parsed.timestamp())


def _parse_linux_cpu_reading(text: str) -> tuple[float, float] | None:
    for line in text.splitlines():
        if not line.startswith("cpu "):
            continue
        fields = [int(value) for value in line.split()[1:] if value.isdigit()]
        if len(fields) < 4:
            return None
        total = float(sum(fields))
        idle = float(fields[3] + (fields[4] if len(fields) > 4 else 0))
        return total, idle
    return None


def _linux_cpu_utilization(
    *,
    sample_seconds: float = 0.15,
) -> dict[str, Any] | None:
    stat_path = Path("/proc/stat")
    try:
        first = _parse_linux_cpu_reading(stat_path.read_text(encoding="utf-8"))
        if first is None:
            return None
        time.sleep(max(0.05, min(float(sample_seconds), 0.5)))
        second = _parse_linux_cpu_reading(stat_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if second is None:
        return None
    total_delta = second[0] - first[0]
    idle_delta = second[1] - first[1]
    if total_delta <= 0:
        return None
    idle_ratio = max(0.0, min(1.0, idle_delta / total_delta))
    return {
        "cpu_idle_ratio": idle_ratio,
        "cpu_busy_ratio": 1.0 - idle_ratio,
        "cpu_measurement": "proc_stat_two_samples",
        "cpu_sample_seconds": max(0.05, min(float(sample_seconds), 0.5)),
    }


def _parse_top_cpu_utilization(text: str) -> dict[str, float] | None:
    readings: list[dict[str, float]] = []
    for line in text.splitlines():
        if "CPU usage:" not in line:
            continue
        values: dict[str, float] = {}
        for value, label in re.findall(
            r"([0-9]+(?:\.[0-9]+)?)%\s+([A-Za-z]+)",
            line,
        ):
            values[label.lower()] = float(value)
        if "idle" in values:
            readings.append(values)
    if not readings:
        return None
    reading = readings[-1]
    idle_ratio = max(0.0, min(1.0, reading["idle"] / 100.0))
    return {
        "cpu_idle_ratio": idle_ratio,
        "cpu_busy_ratio": 1.0 - idle_ratio,
    }


def _darwin_cpu_utilization(
    *,
    sample_seconds: float = 0.15,
) -> dict[str, Any] | None:
    try:
        kernel = ctypes.CDLL(
            "/usr/lib/system/libsystem_kernel.dylib",
            use_errno=True,
        )
        kernel.mach_host_self.restype = ctypes.c_uint
        kernel.host_statistics.argtypes = [
            ctypes.c_uint,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint),
        ]
        kernel.host_statistics.restype = ctypes.c_int

        class CpuLoad(ctypes.Structure):
            _fields_ = [("ticks", ctypes.c_uint * 4)]

        def read_cpu() -> tuple[int, list[int]] | None:
            value = CpuLoad()
            count = ctypes.c_uint(4)
            result = kernel.host_statistics(
                kernel.mach_host_self(),
                3,  # HOST_CPU_LOAD_INFO
                ctypes.byref(value),
                ctypes.byref(count),
            )
            if result != 0 or count.value != 4:
                return None
            return result, list(value.ticks)

        first = read_cpu()
        if first is not None:
            time.sleep(max(0.05, min(float(sample_seconds), 0.5)))
            second = read_cpu()
            if second is not None:
                delta = [
                    max(0, after - before)
                    for before, after in zip(first[1], second[1])
                ]
                total = sum(delta)
                if total > 0:
                    idle_ratio = delta[2] / total
                    return {
                        "cpu_idle_ratio": idle_ratio,
                        "cpu_busy_ratio": 1.0 - idle_ratio,
                        "cpu_measurement": "mach_host_cpu_load_two_samples",
                        "cpu_sample_seconds": max(
                            0.05, min(float(sample_seconds), 0.5)
                        ),
                    }
    except (AttributeError, OSError, ValueError):
        pass
    try:
        completed = subprocess.run(
            [
                "top",
                "-l",
                "2",
                "-n",
                "0",
                "-s",
                f"{max(0.05, min(float(sample_seconds), 0.5)):.2f}",
                "-stats",
                "cpu",
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=3,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    parsed = _parse_top_cpu_utilization(completed.stdout)
    if completed.returncode != 0 or parsed is None:
        return None
    return {
        **parsed,
        "cpu_measurement": "macos_top_two_samples",
        "cpu_sample_seconds": max(0.05, min(float(sample_seconds), 0.5)),
    }


def _darwin_memory_pressure() -> dict[str, Any]:
    try:
        raw = subprocess.check_output(
            ["sysctl", "-n", "kern.memorystatus_vm_pressure_level"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=2,
        ).strip()
        level = int(raw)
    except (OSError, ValueError, subprocess.SubprocessError):
        return {}
    state = {
        1: "normal",
        2: "warning",
        4: "critical",
    }.get(level, "unknown")
    result: dict[str, Any] = {
        "memory_pressure_level": level,
        "memory_pressure_state": state,
        "memory_pressure_source": "macos_ordinal_level",
    }
    return result


def _darwin_memory_measurement() -> dict[str, Any]:
    """Read macOS physical RAM and distinct vm_stat page categories.

    ``memory_available_mb`` is the conservative allocatable estimate
    (free + speculative + inactive), with each component also reported once.
    ``memory_used_mb`` is physical occupancy (total - free pages).
    """

    result: dict[str, Any] = {}
    unknowns: list[str] = []
    total_source: str | None = None
    try:
        raw_total = subprocess.check_output(
            ["sysctl", "-n", "hw.memsize"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=2,
        ).strip()
        total_bytes = int(raw_total)
        if total_bytes > 0:
            result["memory_total_mb"] = total_bytes / (1024 * 1024)
            total_source = "hw.memsize"
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    if "memory_total_mb" not in result:
        try:
            page_size = os.sysconf("SC_PAGE_SIZE")
            total_pages = os.sysconf("SC_PHYS_PAGES")
            total_bytes = int(page_size) * int(total_pages)
            if total_bytes > 0:
                result["memory_total_mb"] = total_bytes / (1024 * 1024)
                total_source = "SC_PHYS_PAGES"
        except (AttributeError, OSError, ValueError):
            pass
    if "memory_total_mb" not in result:
        unknowns.append("authoritative physical memory total")

    try:
        vm_stat = subprocess.check_output(
            ["vm_stat"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=2,
        )
        page_match = re.search(r"page size of (\d+) bytes", vm_stat)
        if page_match is None:
            raise ValueError("vm_stat page size is missing")
        page_size = int(page_match.group(1))
        counts: dict[str, int] = {}
        for line in vm_stat.splitlines():
            match = re.match(r"([^:]+):\s+([0-9]+)\.?\s*$", line)
            if match:
                counts[match.group(1)] = int(match.group(2))
        page_categories = {
            "memory_free_mb": "Pages free",
            "memory_speculative_mb": "Pages speculative",
            "memory_inactive_mb": "Pages inactive",
        }
        missing = [
            counter
            for counter in page_categories.values()
            if counter not in counts
        ]
        if missing:
            raise ValueError("vm_stat counters are missing")
        for field, counter in page_categories.items():
            result[field] = counts[counter] * page_size / (1024 * 1024)
        free_mb = float(result["memory_free_mb"])
        reclaimable_mb = float(
            result["memory_speculative_mb"] + result["memory_inactive_mb"]
        )
        result["memory_reclaimable_mb"] = reclaimable_mb
        if "memory_total_mb" in result:
            total_mb = float(result["memory_total_mb"])
            free_mb = min(total_mb, free_mb)
            available_mb = min(total_mb, free_mb + reclaimable_mb)
            result["memory_available_mb"] = available_mb
            result["memory_measurement"] = {
                "hw.memsize": "macos_hw_memsize_vm_stat",
                "SC_PHYS_PAGES": "macos_phys_pages_vm_stat",
            }.get(str(total_source), "macos_vm_stat")
            result["memory_measurement_detail"] = (
                f"{total_source} total; vm_stat free, speculative and inactive pages; "
                "available=free+speculative+inactive; "
                "used=total-free; nonreclaimable=active+wired+compressor"
            )
            result["memory_used_mb"] = max(0.0, total_mb - free_mb)
            result["memory_occupied_ratio"] = (
                result["memory_used_mb"] / total_mb if total_mb > 0 else 0.0
            )
            usage_categories = {
                "memory_active_mb": "Pages active",
                "memory_wired_mb": "Pages wired down",
                "memory_compressor_mb": "Pages occupied by compressor",
            }
            if all(counter in counts for counter in usage_categories.values()):
                for field, counter in usage_categories.items():
                    result[field] = counts[counter] * page_size / (1024 * 1024)
                result["memory_nonreclaimable_mb"] = min(
                    total_mb,
                    float(result["memory_active_mb"])
                    + float(result["memory_wired_mb"])
                    + float(result["memory_compressor_mb"]),
                )
            else:
                unknowns.append("vm_stat non-reclaimable-use counters")
    except (OSError, ValueError, subprocess.SubprocessError):
        unknowns.append("memory free/reclaimable from vm_stat")
    if unknowns:
        result["unknowns"] = list(dict.fromkeys(unknowns))
    return result


def _darwin_memory_availability() -> tuple[float, float, str] | None:
    """Compatibility wrapper for callers expecting the former tuple shape."""

    measurement = _darwin_memory_measurement()
    total = measurement.get("memory_total_mb")
    available = measurement.get("memory_available_mb")
    if total is None or available is None:
        return None
    return (
        float(total),
        float(available),
        str(measurement["memory_measurement"]),
    )


def _atomic_write_json(path: Path, value: Any, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temp = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(
                (json.dumps(value, indent=2, sort_keys=False) + "\n").encode("utf-8")
            )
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


def _read_json(path: Path, default: dict[str, Any]) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return copy.deepcopy(default)
    except (OSError, json.JSONDecodeError) as exc:
        raise AdmissionError(f"Invalid admission state JSON: {path}") from exc
    if not isinstance(value, dict):
        raise AdmissionError(f"Admission state must be a JSON object: {path}")
    return value


def _path_within(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _absolute_path(value: str | Path, base: Path) -> Path:
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = base / path
    return path.resolve(strict=False)


def _nonempty_string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AdmissionError(f"{field} must be a non-empty string")
    return value.strip()


def _string_list(value: Any, field: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(
        isinstance(item, str) and item.strip() for item in value
    ):
        raise AdmissionError(f"{field} must be a list of non-empty strings")
    result = [item.strip() for item in value]
    if len(result) != len(set(result)):
        raise AdmissionError(f"{field} contains duplicates")
    return result


def _positive_int(value: Any, field: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise AdmissionError(f"{field} must be a positive integer")
    return value


def _cooldown_epoch(value: Any) -> float | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str):
        text = value.strip()
        try:
            return float(text)
        except ValueError:
            pass
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError as exc:
            raise AdmissionError(f"Invalid key cooldown_until: {value}") from exc
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    raise AdmissionError("key cooldown_until must be a timestamp")


def _normalized_relative(value: str, field: str) -> str:
    candidate = value.strip().replace("\\", "/")
    if not candidate:
        raise AdmissionError(f"{field} contains an empty path")
    normalized = posixpath.normpath(candidate)
    if normalized in {"", "."} or normalized == ".." or normalized.startswith("../"):
        raise AdmissionError(f"{field} must stay inside the task worktree: {value}")
    return normalized


def _scope(path_value: str, worktree: Path, field: str) -> dict[str, Any]:
    declared = Path(path_value).expanduser()
    if declared.is_absolute():
        absolute = declared.resolve(strict=False)
        relative: str | None = None
        if _path_within(absolute, worktree):
            relative = absolute.relative_to(worktree).as_posix()
        return {"absolute": str(absolute), "relative": relative}
    relative = _normalized_relative(path_value, field)
    absolute = (worktree / relative).resolve(strict=False)
    if not _path_within(absolute, worktree):
        raise AdmissionError(f"{field} escapes the task worktree: {path_value}")
    return {
        "absolute": str(absolute),
        "relative": relative,
    }


def _scopes_overlap(left: dict[str, Any], right: dict[str, Any]) -> bool:
    left_path = Path(left["absolute"])
    right_path = Path(right["absolute"])
    return _path_within(left_path, right_path) or _path_within(right_path, left_path)


def _relative_scopes_overlap(left: dict[str, Any], right: dict[str, Any]) -> bool:
    left_rel = left.get("relative")
    right_rel = right.get("relative")
    if not isinstance(left_rel, str) or not isinstance(right_rel, str):
        return False
    left_path = Path("/scope") / left_rel
    right_path = Path("/scope") / right_rel
    return _path_within(left_path, right_path) or _path_within(right_path, left_path)


def _number(value: Any, field: str, *, allow_zero: bool = True) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise AdmissionError(f"{field} must be a number")
    numeric = float(value)
    if not math.isfinite(numeric) or numeric < 0 or (not allow_zero and numeric == 0):
        raise AdmissionError(f"{field} is outside its valid range")
    return numeric


def _task_requirements(data: Mapping[str, Any]) -> dict[str, float]:
    raw: Any = data.get(
        "resource_requirements",
        data.get("requirements", data.get("build_requirements", {})),
    )
    if not raw:
        runner = data.get("build_runner", data.get("runner", {}))
        if isinstance(runner, Mapping):
            raw = runner.get(
                "resource_requirements",
                runner.get("requirements", runner.get("resources", {})),
            )
    if raw is None:
        raw = {}
    if not isinstance(raw, Mapping):
        raise AdmissionError("resource_requirements must be an object")
    aliases = {
        "memory_mb": "memory_mb",
        "ram_mb": "memory_mb",
        "disk_mb": "disk_mb",
        "cpu": "cpu",
        "cpu_cores": "cpu",
        "max_memory_pressure": "max_memory_pressure",
    }
    result: dict[str, float] = {}
    for key, value in raw.items():
        normalized = aliases.get(str(key))
        if normalized is None:
            continue
        result[normalized] = _number(value, f"resource_requirements.{key}")
    if "max_memory_pressure" in result and result["max_memory_pressure"] > 1:
        raise AdmissionError("max_memory_pressure must be between 0 and 1")
    return result


def _normalize_task(data: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(data, Mapping):
        raise AdmissionError("Task registration must be an object")
    task_id = _nonempty_string(data.get("task_id"), "task_id")
    if "/" in task_id or "\0" in task_id:
        raise AdmissionError("task_id contains an unsafe character")
    project_id = _nonempty_string(data.get("project_id"), "project_id")
    attempt = _positive_int(data.get("attempt", 1), "attempt")
    cwd_value = _nonempty_string(data.get("cwd"), "cwd")
    cwd = Path(cwd_value).expanduser().resolve(strict=False)
    if not cwd.is_dir():
        raise AdmissionError(f"task cwd does not exist or is not a directory: {cwd}")
    worktree_value = data.get("worktree", str(cwd))
    worktree = _absolute_path(_nonempty_string(worktree_value, "worktree"), cwd)
    if not worktree.is_dir():
        raise AdmissionError(f"task worktree does not exist or is not a directory: {worktree}")

    write_paths = _string_list(data.get("write_paths", []), "write_paths")
    output_dirs = _string_list(data.get("output_dirs", []), "output_dirs")
    shared_resources = _string_list(
        data.get("shared_resources", []), "shared_resources"
    )
    try:
        resource_claims = normalize_claims(data.get("resource_claims", {}))
    except ValueError as exc:
        raise AdmissionError(str(exc)) from exc
    dependencies = _string_list(data.get("dependencies", []), "dependencies")
    if task_id in dependencies:
        raise AdmissionError("A task cannot depend on itself")

    provider = data.get("provider")
    if provider is not None:
        provider = _nonempty_string(provider, "provider")
    project_checkpoint = data.get("project_checkpoint")
    policy_hold = _normalize_policy_hold(
        data.get("policy_hold"),
        task_id=task_id,
        project_id=project_id,
        project_checkpoint=project_checkpoint,
    )
    return {
        "task_id": task_id,
        "project_id": project_id,
        "attempt": attempt,
        "project_checkpoint": project_checkpoint,
        "policy_hold": policy_hold,
        "cwd": str(cwd),
        "worktree": str(worktree),
        "dependencies": dependencies,
        "shared_resources": shared_resources,
        "resource_claims": resource_claims,
        "lab_claims": dict(data.get("lab_claims", {})),
        "lab_request": copy.deepcopy(data.get("lab_request")),
        "lab_environment": data.get("lab_environment"),
        "packet_sha256": data.get("packet_sha256"),
        "retry_runtime_sha256": data.get("retry_runtime_sha256"),
        "write_scopes": [
            _scope(item, worktree, "write_paths") for item in write_paths
        ],
        "output_scopes": [
            _scope(item, worktree, "output_dirs") for item in output_dirs
        ],
        "provider": provider,
        "requirements": _task_requirements(data),
    }


def _normalize_key(value: str | Mapping[str, Any], key_count: int) -> dict[str, Any]:
    if isinstance(value, str):
        raw: Mapping[str, Any] = {"id": value}
    elif isinstance(value, Mapping):
        raw = value
    else:
        raise AdmissionError("Each key must be an ID string or metadata object")
    key_id = _nonempty_string(raw.get("id"), "key.id")
    if not SAFE_KEY_ID_RE.fullmatch(key_id):
        raise AdmissionError(f"Unsafe key ID: {key_id}")
    provider = raw.get("provider")
    if provider is not None:
        provider = _nonempty_string(provider, f"key {key_id} provider")
    enabled = raw.get("enabled", True)
    if not isinstance(enabled, bool):
        raise AdmissionError(f"key {key_id} enabled must be boolean")
    capacity_value = raw.get(
        "max_concurrency",
        raw.get("capacity", raw.get("slots")),
    )
    if capacity_value is None and key_count > 1:
        capacity = 1
    elif capacity_value is None:
        capacity = None
    else:
        capacity = _positive_int(capacity_value, f"key {key_id} max_concurrency")
    return {
        "id": key_id,
        "provider": provider,
        "enabled": enabled,
        "capacity": capacity,
        "cooldown_until": _cooldown_epoch(raw.get("cooldown_until")),
    }


def _normalize_keys(
    keys: Sequence[str | Mapping[str, Any]],
) -> list[dict[str, Any]]:
    if isinstance(keys, (str, bytes)) or not isinstance(keys, Sequence):
        raise AdmissionError("keys must be an ordered sequence")
    result = [_normalize_key(item, len(keys)) for item in keys]
    ids = [item["id"] for item in result]
    if len(ids) != len(set(ids)):
        raise AdmissionError("keys contains duplicate IDs")
    return result


def _active_processes(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value:
        raise AdmissionError("owned_processes must be a non-empty list")
    result: list[dict[str, Any]] = []
    for index, item in enumerate(value):
        if not isinstance(item, Mapping):
            raise AdmissionError(f"owned_processes[{index}] must be an object")
        pid = item.get("pid")
        if not isinstance(pid, int) or isinstance(pid, bool) or pid < 1:
            raise AdmissionError(f"owned_processes[{index}].pid must be positive")
        fingerprint = _nonempty_string(
            item.get("fingerprint"), f"owned_processes[{index}].fingerprint"
        )
        result.append({"pid": pid, "fingerprint": fingerprint})
    return result


def measure_host_resources(
    workspace: str | Path | None = None,
) -> dict[str, Any]:
    """Return a live host snapshot with actual and commitment-safe fields.

    CPU is sampled from two cumulative counters (or macOS's bounded two-sample
    ``top`` route), never from one-minute load.  Memory availability is actual
    free capacity and macOS pressure is the native pressure level; occupancy is
    a separate field.  Disk is measured on the task workspace volume.
    Missing measurements are omitted and listed in ``unknowns``.
    """

    measured_at = _timestamp()
    cpu_count = os.cpu_count()
    cpu_count_float = float(cpu_count or 0)
    snapshot: dict[str, Any] = {
        "measured_at": measured_at,
        "units": {
            "cpu": "logical cores",
            "cpu_ratio": "fraction 0..1",
            "memory": "MiB",
            "disk": "MiB",
        },
        "unknowns": [],
    }
    if cpu_count_float > 0:
        snapshot["cpu_count"] = cpu_count_float
        snapshot["cpu_total"] = cpu_count_float

    try:
        snapshot["load_1"] = max(0.0, float(os.getloadavg()[0]))
    except (AttributeError, OSError, ValueError):
        snapshot["unknowns"].append("one-minute load")

    system = os.uname().sysname
    cpu_reading = (
        _darwin_cpu_utilization() if system == "Darwin" else _linux_cpu_utilization()
    )
    if cpu_reading is not None and cpu_count_float > 0:
        snapshot.update(cpu_reading)
        snapshot["cpu_busy"] = cpu_count_float * float(
            cpu_reading["cpu_busy_ratio"]
        )
        snapshot["cpu_available"] = cpu_count_float * float(
            cpu_reading["cpu_idle_ratio"]
        )
    else:
        snapshot["unknowns"].append("measured CPU utilization")

    if system == "Darwin":
        memory = _darwin_memory_measurement()
        for field in (
            "memory_total_mb",
            "memory_available_mb",
            "memory_used_mb",
            "memory_free_mb",
            "memory_speculative_mb",
            "memory_inactive_mb",
            "memory_reclaimable_mb",
            "memory_active_mb",
            "memory_wired_mb",
            "memory_compressor_mb",
            "memory_nonreclaimable_mb",
            "memory_occupied_ratio",
            "memory_measurement",
            "memory_measurement_detail",
        ):
            if field in memory:
                snapshot[field] = memory[field]
        snapshot["unknowns"].extend(memory.get("unknowns", []))
    else:
        memory_total_mb: float | None = None
        memory_available_mb: float | None = None
        try:
            page_size = os.sysconf("SC_PAGE_SIZE")
            total_pages = os.sysconf("SC_PHYS_PAGES")
            memory_total_mb = float(page_size * total_pages) / (1024 * 1024)
            available_pages = os.sysconf("SC_AVPHYS_PAGES")
            memory_available_mb = (
                float(available_pages * page_size) / (1024 * 1024)
            )
        except (AttributeError, OSError, ValueError):
            memory_total_mb = None
            memory_available_mb = None
        if memory_total_mb is not None and memory_available_mb is not None:
            memory_available_mb = min(
                memory_total_mb, max(0.0, memory_available_mb)
            )
            snapshot["memory_total_mb"] = memory_total_mb
            snapshot["memory_available_mb"] = memory_available_mb
            snapshot["memory_used_mb"] = memory_total_mb - memory_available_mb
            snapshot["memory_occupied_ratio"] = (
                snapshot["memory_used_mb"] / memory_total_mb
                if memory_total_mb > 0
                else 0.0
            )
            snapshot["memory_measurement"] = "sysconf"
        else:
            snapshot["unknowns"].append("memory total/available")

    if system == "Darwin":
        pressure = _darwin_memory_pressure()
        snapshot.update(pressure)
        if "memory_pressure_state" not in pressure:
            snapshot["memory_pressure_state"] = "unknown"
            snapshot["unknowns"].append("macOS memory pressure")

    disk_path = Path(workspace or Path.cwd()).expanduser().resolve(strict=False)
    try:
        disk = shutil.disk_usage(disk_path)
    except OSError:
        snapshot["unknowns"].append("task workspace disk")
    else:
        total_mb = float(disk.total) / (1024 * 1024)
        free_mb = float(disk.free) / (1024 * 1024)
        snapshot.update(
            {
                "disk_total_mb": total_mb,
                "disk_used_mb": max(0.0, total_mb - free_mb),
                "disk_free_mb": max(0.0, free_mb),
                "disk_measurement": "task_workspace_volume",
            }
        )
    return snapshot


def _empty_state() -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "scheduler_mode": _default_scheduler_mode(),
        "sequence": 0,
        "queue_cursor": 0,
        "key_cursor": None,
        "order": [],
        "tasks": {},
        "reservations": {},
        "key_mapping": {},
        "key_cooldowns": {},
        "project_requests": {},
        "project_grants": {},
        "lab_handoffs": {},
        "lab_handoff_history": [],
        "updated_at": _timestamp(),
    }


class AdmissionStore:
    """Durable room-wide admission queue.

    One instance is cheap and stateless.  Multiple stores/processes may point at
    the same root; the filesystem state and room lock are authoritative.
    """

    def __init__(
        self,
        root: str | Path,
        *,
        clock: Callable[[], float] = time.time,
        resource_provider: Callable[[], Mapping[str, Any]] = measure_host_resources,
    ):
        self.root = Path(root).expanduser().resolve(strict=False)
        self.runtime_dir = self.root / "tasks" / "runtime"
        self.state_path = self.runtime_dir / "admission.json"
        self.lock_path = self.runtime_dir / "admission.lock"
        self.clock = clock
        self.resource_provider = resource_provider

    @contextlib.contextmanager
    def _locked(self) -> Iterable[None]:
        self.runtime_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.runtime_dir.chmod(0o700)
        with self.lock_path.open("a+") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            handle.seek(0)
            handle.truncate()
            handle.write(f"{os.getpid()} {_timestamp(self.clock())}\n")
            handle.flush()
            try:
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def _read_state(self, *, resolve_handoff: bool = True) -> dict[str, Any]:
        state = _read_json(self.state_path, _empty_state())
        if state.get("schema_version") != SCHEMA_VERSION:
            raise AdmissionError("Unsupported admission state schema")
        state["scheduler_mode"] = _normalize_scheduler_mode(
            state.get("scheduler_mode")
        )
        if resolve_handoff:
            state["scheduler_mode"] = self._handoff_scheduler_mode(state["scheduler_mode"])
        state.setdefault("key_cooldowns", {})
        state.setdefault("project_requests", {})
        state.setdefault("project_grants", {})
        state.setdefault("lab_handoffs", {})
        state.setdefault("lab_handoff_history", [])
        for field in (
            "order",
            "tasks",
            "reservations",
            "key_mapping",
            "key_cooldowns",
            "project_requests",
            "project_grants",
            "lab_handoffs",
            "lab_handoff_history",
        ):
            if not isinstance(state.get(field), dict if field not in {"order", "lab_handoff_history"} else list):
                raise AdmissionError(f"Admission state field {field!r} is invalid")
        return state

    def _handoff_scheduler_mode(self, mode, *, binding=None):
        """Recover a committed BOSS handoff if its admission write did not finish."""
        if mode["mode"] != "SOLO" or mode["actor"] not in SCHEDULER_OWNER_ACTORS:
            return mode
        if binding is None:
            registry = _read_json(self.root / "runtime/boss/registry.json", {})
            projects = registry.get("projects")
            binding = projects.get(mode["project_id"]) if isinstance(projects, Mapping) else None
        if not isinstance(binding, Mapping) or binding.get("project_id") != mode["project_id"]:
            return mode
        handoff = binding.get("solo_handoff")
        if not isinstance(handoff, Mapping):
            return mode
        generation = binding.get("generation")
        if (
            handoff.get("from") != mode
            or handoff.get("boss_id") != binding.get("boss_id")
            or handoff.get("generation") != generation
            or type(generation) is not int
            or generation <= mode["generation"]
            or not isinstance(handoff.get("updated_at"), str)
        ):
            return mode
        return _normalize_scheduler_mode(dict(
            mode, boss_id=binding["boss_id"], generation=generation,
            revision=mode["revision"] + generation - mode["generation"],
            updated_at=handoff["updated_at"],
        ))

    def _write_state(self, state: dict[str, Any]) -> None:
        state["updated_at"] = _timestamp(self.clock())
        _atomic_write_json(self.state_path, state)

    def _binding_problem(
        self,
        mode: Mapping[str, Any],
    ) -> str | None:
        """Return safe proof of the exact ACTIVE BOSS binding, or a blocker."""

        if mode.get("mode") != "SOLO":
            return None
        project_id = mode.get("project_id")
        registry = _read_json(self.root / "runtime/boss/registry.json", {})
        projects = registry.get("projects")
        binding = (
            projects.get(project_id)
            if isinstance(projects, Mapping)
            else None
        )
        if not isinstance(binding, Mapping):
            return "active BOSS binding is unavailable"
        if (
            binding.get("project_id") != project_id
            or binding.get("boss_id") != mode.get("boss_id")
            or binding.get("generation") != mode.get("generation")
            or str(binding.get("status", "")).upper() != "ACTIVE"
        ):
            return "boss identity or generation changed"
        checkpoint_path = (
            self.root / "PROJECTS" / str(project_id) / "checkpoint.json"
        )
        if not checkpoint_path.is_file():
            return "project checkpoint is missing"
        checkpoint = _read_json(checkpoint_path, {})
        if checkpoint.get("project_id") != project_id:
            return "project checkpoint identity does not match"
        recorded_checkpoint = binding.get("checkpoint")
        if recorded_checkpoint is not None:
            if not isinstance(recorded_checkpoint, str):
                return "binding checkpoint receipt is invalid"
            try:
                expected = checkpoint_path.resolve()
                actual = Path(recorded_checkpoint).expanduser().resolve(
                    strict=False
                )
            except (OSError, RuntimeError, ValueError):
                return "binding checkpoint receipt is invalid"
            if actual != expected:
                return "binding checkpoint receipt does not match"
        return None

    def _scheduler_wait_reason(
        self,
        mode: Mapping[str, Any],
        task: Mapping[str, Any],
        binding_problem: str | None,
    ) -> str | None:
        if mode.get("mode") != "SOLO":
            return None
        if binding_problem:
            return (
                "SOLO scheduler authority proof is missing or stale: "
                f"{binding_problem}"
            )
        target = str(mode.get("project_id"))
        project = str(task.get("project_id", ""))
        if project != target:
            return (
                f"SOLO scheduler is bound to {target}; task project "
                f"{project or 'unknown'} remains queued"
            )
        return None

    def scheduler_mode(self) -> dict[str, Any]:
        """Return the durable mode descriptor without changing the queue.

        SOLO is an internal trusted-ingress state. Its target is exact:
        ``project_id``, ``boss_id`` and ``generation`` all identify one live
        BOSS binding. A malformed or stale descriptor fails closed.
        """

        with self._locked():
            state = self._read_state()
            mode = _normalize_scheduler_mode(state["scheduler_mode"])
            problem = self._binding_problem(mode)
            if problem:
                raise AdmissionError(
                    "SOLO scheduler authority proof is missing or stale: "
                    f"{problem}"
                )
            return copy.deepcopy(mode)

    def set_scheduler_mode(
        self,
        mode: str,
        *,
        project_id: str | None = None,
        boss_id: str | None = None,
        generation: int | None = None,
        actor: str | None = None,
    ) -> dict[str, Any]:
        """Switch durable scheduling mode under the admission lock.

        Trusted ingress must hold the scheduler-dispatch lock while calling.
        This method acquires the exact project binding lock itself, validates
        the ACTIVE registry record and checkpoint, then commits the mode with
        the admission lock. No credential or raw configuration is accepted.
        """

        normalized = _normalize_scheduler_mode(
            {
                "mode": mode,
                "project_id": project_id,
                "boss_id": boss_id,
                "generation": generation,
                "actor": actor,
                "revision": 0,
            }
        )
        if normalized["actor"] not in SCHEDULER_OWNER_ACTORS:
            raise AdmissionError("scheduler_mode changes require an authenticated Owner")
        if normalized["mode"] == "SOLO":
            from devroom_binding import identifier, registry_directory, registry_lock

            project = identifier(normalized["project_id"])
            project_lock = registry_lock(registry_directory(self.root), f"project-{project}", exclusive=False)
        else:
            project_lock = contextlib.nullcontext()
        with project_lock, self._locked():
            state = self._read_state()
            problem = self._binding_problem(normalized)
            if problem:
                raise AdmissionError(
                    f"Cannot enable SOLO without an exact ACTIVE binding: {problem}"
                )
            previous = state["scheduler_mode"]
            fields = ("mode", "project_id", "boss_id", "generation")
            if all(previous[field] == normalized[field] for field in fields):
                return copy.deepcopy(previous)
            normalized["revision"] = previous["revision"] + 1
            normalized["updated_at"] = _timestamp(self.clock())
            state["scheduler_mode"] = normalized
            # Prior requests and grants only rank cross-project contenders.
            state["project_requests"] = {}
            state["project_grants"] = {}
            self._write_state(state)
            return copy.deepcopy(normalized)

    def _validate_graph(self, tasks: Mapping[str, Mapping[str, Any]]) -> None:
        known = set(tasks)
        for task_id, task in tasks.items():
            unknown = sorted(set(task.get("dependencies", [])) - known)
            if unknown:
                raise AdmissionError(
                    f"Unknown dependencies for {task_id}: {', '.join(unknown)}"
                )
        visiting: set[str] = set()
        visited: set[str] = set()

        def visit(task_id: str) -> None:
            if task_id in visiting:
                raise AdmissionError(f"Dependency cycle includes task {task_id}")
            if task_id in visited:
                return
            visiting.add(task_id)
            for dependency in tasks[task_id].get("dependencies", []):
                visit(dependency)
            visiting.remove(task_id)
            visited.add(task_id)

        for task_id in tasks:
            visit(task_id)

    def _validate_accepted_graph(
        self, tasks: Mapping[str, Mapping[str, Any]]
    ) -> None:
        for task_id, task in tasks.items():
            if not task.get("accepted", False):
                continue
            unaccepted = [
                dependency
                for dependency in task.get("dependencies", [])
                if not tasks[dependency].get("accepted", False)
            ]
            if unaccepted:
                raise AdmissionError(
                    f"Accepted task {task_id} has unaccepted dependencies: "
                    + ", ".join(unaccepted)
                )

    def _active_reservations(self, state: Mapping[str, Any]) -> list[dict[str, Any]]:
        reservations = state.get("reservations", {})
        return [
            reservation
            for reservation in reservations.values()
            if isinstance(reservation, dict)
            and reservation.get("state") in ACTIVE_RESERVATION_STATES
        ]

    def _active_for_task(
        self, state: Mapping[str, Any], task_id: str
    ) -> list[dict[str, Any]]:
        return [
            reservation
            for reservation in self._active_reservations(state)
            if reservation.get("task_id") == task_id
        ]

    def _active_lab_handoffs(
        self, state: Mapping[str, Any]
    ) -> dict[str, dict[str, Any]]:
        return {
            str(environment_id): handoff
            for environment_id, handoff in state.get("lab_handoffs", {}).items()
            if isinstance(handoff, dict)
            and handoff.get("state") in ACTIVE_LAB_HANDOFF_STATES
        }

    @staticmethod
    def _lab_handoff_matches_task(
        handoff: Mapping[str, Any],
        task_id: str,
        task: Mapping[str, Any],
    ) -> bool:
        return (
            handoff.get("borrower_task") == task_id
            and handoff.get("borrower_project") == task.get("project_id")
            and handoff.get("borrower_attempt") == task.get("attempt")
            and handoff.get("borrower_packet_sha256")
            == task.get("packet_sha256")
        )

    def _lab_handoff_reasons(
        self,
        state: Mapping[str, Any],
        task_id: str,
        task: Mapping[str, Any],
        verified_handoff_id: str | None = None,
    ) -> list[str]:
        reasons: list[str] = []
        requested = claims(task)
        for environment_id, handoff in self._active_lab_handoffs(state).items():
            claim_id = f"lab:environment:{environment_id}"
            exact = self._lab_handoff_matches_task(handoff, task_id, task)
            if exact:
                if handoff.get("state") != "offered":
                    reasons.append(
                        f"lab handoff {environment_id} is already {handoff.get('state')}"
                    )
                elif verified_handoff_id != handoff.get("handoff_id"):
                    reasons.append(
                        f"lab handoff {environment_id} requires the controller-verified handoff ID"
                    )
                elif requested.get(claim_id) != "EXCLUSIVE":
                    reasons.append(
                        f"borrower task {task_id} must reserve {claim_id} exclusively"
                    )
                else:
                    problem = _lab_inventory_problem(self.root, handoff)
                    if problem:
                        reasons.append(problem)
            elif (
                task_id == handoff.get("lender_task")
                or requested.get(claim_id) in {"SHARED", "EXCLUSIVE"}
            ):
                reasons.append(
                    f"lab environment {environment_id} is fenced to "
                    f"{handoff.get('borrower_task', 'unknown')}; "
                    f"legacy holder {handoff.get('lender_task', 'unknown')} is denied"
                )
        return reasons

    def _dependency_reasons(
        self, state: Mapping[str, Any], task: Mapping[str, Any]
    ) -> list[str]:
        reasons: list[str] = []
        for dependency in task.get("dependencies", []):
            candidate = state["tasks"].get(dependency)
            if not isinstance(candidate, dict):
                reasons.append(f"dependency {dependency} is unknown")
            elif not candidate.get("accepted", False):
                reasons.append(f"dependency {dependency} is not accepted")
        return reasons

    def _conflict_reasons(
        self,
        state: Mapping[str, Any],
        task_id: str,
        task: Mapping[str, Any],
        lab_handoff_id: str | None = None,
    ) -> list[str]:
        reasons: list[str] = self._lab_handoff_reasons(
            state, task_id, task, lab_handoff_id
        )
        legacy_reason = self._legacy_inventory_hold_reason(
            state, task_id, task, lab_handoff_id
        )
        if legacy_reason:
            reasons.append(legacy_reason)
        requested = claims(task)
        for reservation in self._active_reservations(state):
            other_id = str(reservation.get("task_id", ""))
            if other_id == task_id:
                continue
            for resource_id in conflicts(requested, claims(reservation)):
                reasons.append(f"resource {resource_id} is active for {other_id}")
            if reservation.get("cwd") == task.get("cwd"):
                reasons.append(f"cwd is active for {other_id}: {task.get('cwd')}")
            for task_field, other_field, label in (
                ("write_scopes", "write_scopes", "write scope"),
                ("output_scopes", "output_scopes", "output scope"),
                ("write_scopes", "output_scopes", "write/output scope"),
                ("output_scopes", "write_scopes", "output/write scope"),
            ):
                overlap_found = False
                for left in task.get(task_field, []):
                    for right in reservation.get(other_field, []):
                        if _scopes_overlap(left, right):
                            reasons.append(
                                f"{label} overlaps {other_id}: {left['absolute']}"
                            )
                            overlap_found = True
                            break
                    if overlap_found:
                        break

            if (
                reservation.get("project_id") == task.get("project_id")
                and reservation.get("worktree") != task.get("worktree")
            ):
                overlap_found = False
                for left in task.get("write_scopes", []):
                    for right in reservation.get("write_scopes", []):
                        if _relative_scopes_overlap(left, right):
                            reasons.append(
                                "relative write scope overlaps "
                                f"{other_id}: {left.get('relative')}"
                            )
                            overlap_found = True
                            break
                    if overlap_found:
                        break
        return reasons

    def _resource_snapshot(self) -> dict[str, Any]:
        override = _RESOURCE_SNAPSHOT_OVERRIDE.get()
        if override is not None:
            snapshot = copy.deepcopy(override)
        elif self.resource_provider is measure_host_resources:
            snapshot = dict(measure_host_resources(self.root))
        else:
            snapshot = dict(self.resource_provider())
        policy = self._resource_policy()
        aliases = {
            "cpu_total": "cpu_count",
            "ram_total_mb": "memory_total_mb",
            "ram_available_mb": "memory_available_mb",
            "ram_used_mb": "memory_used_mb",
            "memory_pressure_ratio": "memory_pressure",
            "disk_available_mb": "disk_free_mb",
            "disk_total": "disk_total_mb",
            "disk_available": "disk_free_mb",
        }
        for source, target in aliases.items():
            if target not in snapshot and source in snapshot:
                snapshot[target] = snapshot[source]
        for field in (
            "cpu_count",
            "cpu_total",
            "load_1",
            "cpu_available",
            "cpu_busy",
            "cpu_busy_ratio",
            "cpu_idle_ratio",
            "memory_total_mb",
            "memory_available_mb",
            "memory_used_mb",
            "memory_free_mb",
            "memory_speculative_mb",
            "memory_inactive_mb",
            "memory_reclaimable_mb",
            "memory_active_mb",
            "memory_wired_mb",
            "memory_compressor_mb",
            "memory_nonreclaimable_mb",
            "memory_occupied_ratio",
            "memory_pressure",
            "memory_pressure_level",
            "disk_total_mb",
            "disk_used_mb",
            "disk_free_mb",
        ):
            if field in snapshot:
                snapshot[field] = _number(snapshot[field], f"resource snapshot {field}")
        for ratio_field in (
            "cpu_busy_ratio",
            "cpu_idle_ratio",
            "memory_occupied_ratio",
            "memory_pressure",
        ):
            if ratio_field in snapshot and float(snapshot[ratio_field]) > 1:
                raise AdmissionError(
                    f"resource snapshot {ratio_field} must be between 0 and 1"
                )
        unknown = snapshot.get("unknowns", [])
        if unknown is not None and (
            not isinstance(unknown, list)
            or not all(isinstance(item, str) for item in unknown)
        ):
            raise AdmissionError("resource snapshot unknowns must be a list of strings")
        snapshot.setdefault("unknowns", [])
        age = _measurement_age_seconds(snapshot.get("measured_at"), float(self.clock()))
        max_age = float(policy.get("measurement_max_age_seconds", 15))
        if age is not None and age > max_age:
            snapshot["measurement_stale"] = True
            snapshot["measurement_age_seconds"] = age
            snapshot["unknowns"] = list(dict.fromkeys(
                [*snapshot["unknowns"], "stale host measurement"]
            ))
        return snapshot

    def _resource_policy(self) -> dict[str, Any]:
        try:
            config = _read_json(self.root / "config/room.json", {})
        except AdmissionError:
            config = {}
        scheduler = config.get("scheduler", {})
        if not isinstance(scheduler, Mapping):
            return {}
        value = scheduler.get("resource_policy", {})
        return dict(value) if isinstance(value, Mapping) else {}

    def _owner_reserves(self) -> dict[str, float]:
        policy = self._resource_policy()
        raw = policy.get("owner_reserve", {})
        if not isinstance(raw, Mapping):
            raw = {}
        aliases = {"ram_mb": "memory_mb", "disk_free_mb": "disk_mb"}
        result: dict[str, float] = {}
        for source, value in raw.items():
            key = aliases.get(str(source), str(source))
            if key in {"cpu", "memory_mb", "disk_mb"}:
                result[key] = _number(value, f"owner_reserve.{source}")
        for key in ("cpu", "memory_mb", "disk_mb"):
            result.setdefault(key, 0.0)
        return result

    def _resource_accounting(
        self,
        state: Mapping[str, Any],
        resources: Mapping[str, Any],
        task: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        reserves = self._owner_reserves()
        active = self._active_reservations(state)
        committed = {"cpu": 0.0, "memory_mb": 0.0, "disk_mb": 0.0}
        for reservation in active:
            requirements = reservation.get("requirements", {})
            if not isinstance(requirements, Mapping):
                continue
            for key in committed:
                committed[key] += max(0.0, float(requirements.get(key, 0) or 0))

        total = {
            "cpu": resources.get("cpu_total", resources.get("cpu_count")),
            "memory_mb": resources.get("memory_total_mb"),
            "disk_mb": resources.get("disk_total_mb"),
        }
        observed_headroom = {
            "cpu": resources.get("cpu_available"),
            "memory_mb": resources.get("memory_available_mb"),
            "disk_mb": resources.get("disk_free_mb"),
        }
        actual_used = {
            "cpu": resources.get("cpu_busy"),
            "memory_mb": resources.get("memory_used_mb"),
            "disk_mb": resources.get("disk_used_mb"),
        }
        if resources.get("measurement_stale"):
            observed_headroom = dict.fromkeys(observed_headroom)
            actual_used = dict.fromkeys(actual_used)
        sources = {
            "cpu": (
                str(resources.get("cpu_measurement"))
                if resources.get("cpu_measurement")
                else "load-is-not-utilization"
                if resources.get("cpu_available") is None
                else "injected-measured"
            ),
            "memory_mb": str(
                resources.get("memory_measurement", "injected-measured")
            ),
            "disk_mb": str(
                resources.get("disk_measurement", "injected-measured")
            ),
        }
        units = {"cpu": "cores", "memory_mb": "MiB", "disk_mb": "MiB"}
        requirements = (
            self._effective_requirements(task, resources) if task is not None else {}
        )
        dimensions: dict[str, dict[str, Any]] = {}
        for key in ("cpu", "memory_mb", "disk_mb"):
            total_value = (
                max(0.0, float(total[key])) if total[key] is not None else None
            )
            observed = (
                max(0.0, float(observed_headroom[key]))
                if observed_headroom[key] is not None
                else None
            )
            reserve = reserves[key]
            allocatable = (
                max(0.0, observed - reserve) if observed is not None else None
            )
            commitment_capacity = (
                max(0.0, total_value - reserves[key])
                if total_value is not None
                else None
            )
            commitment_headroom = (
                max(0.0, commitment_capacity - committed[key])
                if commitment_capacity is not None
                else None
            )
            available_values = [
                value for value in (allocatable, commitment_headroom)
                if value is not None
            ]
            grant_headroom = min(available_values) if available_values else None
            requested = max(0.0, float(requirements.get(key, 0) or 0))
            actual_deficit = (
                max(0.0, requested - allocatable)
                if allocatable is not None
                else requested
                if task is not None and requested > 0 and total_value is None
                else 0.0
            )
            commitment_deficit = (
                max(0.0, requested - commitment_headroom)
                if commitment_headroom is not None
                else 0.0
            )
            deficit = max(actual_deficit, commitment_deficit)
            legacy_load_only = (
                key == "cpu"
                and observed is None
                and "load_1" in resources
                and "measured_at" not in resources
                and not resources.get("measurement_stale")
            )
            actual_used_value = actual_used[key]
            if (
                actual_used_value is None
                and total_value is not None
                and observed is not None
            ):
                actual_used_value = max(0.0, total_value - observed)
            dimensions[key] = {
                "unit": units[key],
                "total": total_value,
                "actual_used": (
                    max(0.0, float(actual_used_value))
                    if actual_used_value is not None
                    else None
                ),
                "observed_headroom": observed,
                "owner_reserve": reserve,
                "allocatable": allocatable,
                "committed": max(0.0, committed[key]),
                "commitment_capacity": commitment_capacity,
                "commitment_headroom": commitment_headroom,
                "available": grant_headroom,
                "source": sources[key],
                "requested": requested if task is not None else None,
                "deficit": deficit if task is not None else None,
                "unknown": allocatable is None,
                "admission_unknown": observed is None and not legacy_load_only,
            }

        holders: list[dict[str, Any]] = []
        if task is not None:
            wanted = claims(task)
            for reservation in active:
                reservation_claims = claims(reservation)
                shared = conflicts(wanted, reservation_claims)
                dimensions_held = [
                    key
                    for key in ("cpu", "memory_mb", "disk_mb")
                    if float(reservation.get("requirements", {}).get(key, 0) or 0) > 0
                    and dimensions[key]["deficit"] > 0
                ]
                if not shared and not dimensions_held:
                    continue
                holders.append(
                    {
                        "task_id": str(reservation.get("task_id", ""))[:100],
                        "project_id": str(reservation.get("project_id", ""))[:100],
                        "state": str(reservation.get("state", "unknown"))[:20],
                        "dimensions": dimensions_held,
                        "scope": [
                            item[:160]
                            for item in (
                                shared
                                or [
                                    item
                                    for item, mode in reservation_claims.items()
                                    if mode == "EXCLUSIVE"
                                ]
                            )
                        ][:8],
                    }
                )
        return {
            "measured_at": resources.get("measured_at"),
            "formula": "observed_headroom_and_separate_commitment_cap",
            "attribution": {
                "mode": "host_aggregate",
                "deduplicated": True,
                "detail": (
                    "host CPU/RAM/disk are measured once across root, workers and "
                    "attributed or unattributed VMs; reservation requirements are "
                    "admission commitments, not additional measured use"
                ),
            },
            "owner_reserve": reserves,
            "committed": committed,
            "memory_pressure": resources.get("memory_pressure"),
            "memory_pressure_state": resources.get("memory_pressure_state"),
            "memory_pressure_source": resources.get("memory_pressure_source"),
            "dimensions": dimensions,
            "holders": holders,
            "unknowns": list(dict.fromkeys(resources.get("unknowns", []))),
            "measurement_stale": bool(resources.get("measurement_stale", False)),
        }

    def _effective_requirements(
        self,
        task: Mapping[str, Any],
        resources: Mapping[str, Any],
    ) -> dict[str, float]:
        return _fairness_requirements(task, resources)

    def _resource_reasons(
        self,
        state: Mapping[str, Any],
        task: Mapping[str, Any],
        resources: Mapping[str, Any],
    ) -> list[str]:
        diagnostics = self._resource_diagnostics(state, task, resources)
        reasons: list[str] = []
        labels = {
            "cpu": "CPU",
            "memory_mb": "memory",
            "disk_mb": "disk",
        }
        for key in ("cpu", "memory_mb", "disk_mb"):
            dimension = diagnostics["dimensions"][key]
            if dimension["admission_unknown"] and dimension["requested"] > 0:
                reasons.append(f"live {labels[key]} headroom is unmeasured")
            elif dimension["deficit"] > 0:
                reasons.append(f"insufficient live {labels[key]} headroom")
        requirements = self._effective_requirements(task, resources)
        max_pressure = requirements.get("max_memory_pressure")
        pressure = resources.get("memory_pressure")
        if pressure is None:
            pressure = {
                "normal": 0.0,
                "warning": 0.5,
                "critical": 1.0,
            }.get(str(resources.get("memory_pressure_state", "")).lower())
        if max_pressure is not None and pressure is not None and float(pressure) > max_pressure:
            reasons.append("live memory pressure exceeds task limit")
        return reasons

    def _resource_diagnostics(
        self,
        state: Mapping[str, Any],
        task: Mapping[str, Any],
        resources: Mapping[str, Any],
    ) -> dict[str, Any]:
        return self._resource_accounting(state, resources, task)

    def _project_commitments(
        self,
        state: Mapping[str, Any],
        resources: Mapping[str, Any] | None = None,
    ) -> tuple[dict[str, dict[str, float]], dict[str, float | None]]:
        accounting = (
            self._resource_accounting(state, resources)
            if resources is not None
            else None
        )
        capacities: dict[str, float | None] = {}
        for key in ("cpu", "memory_mb", "disk_mb"):
            capacities[key] = (
                accounting["dimensions"][key]["commitment_capacity"]
                if accounting is not None
                else None
            )
        return active_commitments(self._active_reservations(state)), capacities

    @staticmethod
    def _registered_epoch(task: Mapping[str, Any]) -> float:
        return _registered_epoch(task)

    def _policy_hold_reasons(self, task: Mapping[str, Any]) -> list[str]:
        task_id = task.get("task_id")
        project = task.get("project_id")
        hold = task.get("policy_hold")
        if isinstance(hold, Mapping):
            return [f"Windows continuation policy hold is active for {task_id}"]
        # This attempt was registered before the V3 gate and has no new packet field.
        continuation_tasks = self._resource_policy().get("continuation_tasks", {})
        if not isinstance(continuation_tasks, Mapping) or not project:
            return []
        if continuation_tasks.get(task_id) != project:
            return []
        reason = ["Windows continuation requires Gate A, Gate B and the reviewed program plan"]
        path = self.root / "PROJECTS" / project / "checkpoint.json"
        if task.get("project_checkpoint") != str(path) or path.resolve() != path:
            return reason
        try:
            checkpoint = _read_json(path, {})
            if checkpoint.get("project_id") != project:
                return reason
            continuation = checkpoint.get("continuation_v3")
            if not isinstance(continuation, Mapping):
                return reason
            if (
                continuation.get("gate_a") == "PASS"
                and continuation.get("gate_b") == "PASS"
                and continuation.get("plan_reviewed") is True
            ):
                review = continuation.get("plan_receipt") or {}
                relative = Path(review.get("path") or ".")
                plan = self.root / relative
                if (
                    not relative.is_absolute()
                    and plan.resolve().is_relative_to(self.root)
                    and plan.is_file()
                    and hashlib.sha256(plan.read_bytes()).hexdigest()
                    == review.get("sha256")
                ):
                    return []
        except (AdmissionError, OSError, AttributeError, TypeError):
            pass
        return reason

    def _legacy_inventory_holds(self) -> list[dict[str, Any]]:
        try:
            inventory = _read_json(self.root / "lab-inventory.json", {})
        except AdmissionError:
            return []
        return [
            dict(reservation)
            for reservation in inventory.get("reservations", [])
            if isinstance(reservation, Mapping)
            and not reservation.get("released_at")
        ]

    def _legacy_inventory_hold_reason(
        self,
        state: Mapping[str, Any],
        task_id: str,
        task: Mapping[str, Any],
        verified_handoff_id: str | None,
    ) -> str | None:
        """Fence environment claims behind a live legacy inventory hold.

        The exact legacy owner and the exact controller-verified handoff remain
        compatible. A legacy whole-engine hold also conflicts with shared Docker.
        """

        requested = claims(task)
        if not any(claim.startswith("lab:environment:") for claim in requested):
            return None
        for hold in self._legacy_inventory_holds():
            environment_id = hold.get("environment_id")
            if not isinstance(environment_id, str):
                continue
            claim_id = f"lab:environment:{environment_id}"
            mode = requested.get(claim_id)
            if mode != "EXCLUSIVE" and not (
                mode == "SHARED" and environment_id.startswith("docker-")
            ):
                continue
            owner = hold.get("owner")
            if task_id == owner:
                continue
            handoff = self._active_lab_handoffs(state).get(environment_id)
            if (
                isinstance(handoff, dict)
                and handoff.get("handoff_id") == verified_handoff_id
                and self._lab_handoff_matches_task(handoff, task_id, task)
                and handoff.get("legacy_reservation_id")
                == hold.get("reservation_id")
            ):
                continue
            return (
                f"legacy inventory hold {hold.get('reservation_id', 'unknown')} "
                f"on {environment_id} is still live for {owner or 'unknown'}"
            )
        return None

    def _legacy_lab_busy(self, task: Mapping[str, Any]) -> bool:
        environment_id = task.get("lab_environment")
        if not environment_id:
            for claim in task.get("shared_resources", []):
                if claim.startswith("lab:environment:"):
                    environment_id = claim.removeprefix("lab:environment:")
                    break
        if not environment_id:
            return False
        return any(
            hold.get("environment_id") == environment_id
            for hold in self._legacy_inventory_holds()
        )

    def _capacity_guard_info(
        self,
        state: Mapping[str, Any],
        candidate_id: str,
        resources: Mapping[str, Any],
        *,
        fair_wait: float | None = None,
        keys: Sequence[str | Mapping[str, Any]] | None = None,
    ) -> dict[str, Any] | None:
        candidate = state.get("tasks", {}).get(candidate_id)
        order = state.get("order", [])
        if not isinstance(candidate, Mapping) or candidate_id not in order:
            return None
        candidate_position = order.index(candidate_id)
        candidate_requirements = self._effective_requirements(candidate, resources)
        scheduler_mode = _normalize_scheduler_mode(state.get("scheduler_mode"))
        solo_project = (
            scheduler_mode.get("project_id")
            if scheduler_mode.get("mode") == "SOLO"
            else None
        )
        if fair_wait is None:
            fair_wait = float(
                self._resource_policy().get("fair_wait_seconds", 30)
            )
        now = float(self.clock())
        active = self._active_reservations(state)
        normalized_keys = _normalize_keys(keys) if keys is not None else None

        for older_id in order[:candidate_position]:
            older = state["tasks"].get(older_id)
            if not isinstance(older, Mapping) or older.get("accepted", False):
                continue
            if (
                solo_project is not None
                and older.get("project_id") != solo_project
            ):
                # SOLO deliberately disables cross-project capacity fairness.
                # Intra-project age protection and every real resource gate stay.
                continue
            if self._policy_hold_reasons(older):
                continue
            if self._active_for_task(state, older_id):
                continue
            waited = now - self._registered_epoch(older)
            if waited < fair_wait:
                continue
            if self._dependency_reasons(state, older):
                continue
            if self._legacy_lab_busy(older):
                continue
            if normalized_keys is not None:
                try:
                    older_key = self._select_key(
                        state,
                        older,
                        normalized_keys,
                        now,
                    )
                except AdmissionError:
                    older_key = None
                if older_key is None:
                    continue
            reasons = self._resource_reasons(state, older, resources)
            if not reasons:
                continue
            if any(
                reason.startswith(("no key inventory", "no valid key"))
                for reason in reasons
            ):
                continue
            if any(
                reason.startswith("live memory pressure")
                for reason in reasons
            ):
                continue

            diagnostics = self._resource_diagnostics(state, older, resources)
            pressure_limit = older.get("requirements", {}).get(
                "max_memory_pressure"
            )
            pressure = diagnostics.get("memory_pressure")
            if pressure is None:
                pressure = {
                    "normal": 0.0,
                    "warning": 0.5,
                    "critical": 1.0,
                }.get(str(diagnostics.get("memory_pressure_state", "")).lower())
            pressure_blocks_memory = (
                pressure_limit is not None
                and pressure is not None
                and float(pressure) > float(pressure_limit)
            )
            remediable: dict[str, dict[str, float]] = {}
            for key, dimension in diagnostics["dimensions"].items():
                requested = float(dimension.get("requested") or 0)
                allocatable = dimension.get("allocatable")
                capacity = dimension.get("commitment_capacity")
                if (
                    float(dimension.get("deficit") or 0) <= 0
                    or allocatable is None
                    or capacity is None
                    or requested <= 0
                    or requested > float(allocatable)
                    or requested > float(capacity)
                    or (key == "memory_mb" and pressure_blocks_memory)
                ):
                    continue
                live_committed = sum(
                    max(
                        0.0,
                        float(
                            reservation.get("requirements", {}).get(key, 0)
                            or 0
                        ),
                    )
                    for reservation in active
                )
                if live_committed <= 0:
                    continue
                remediable[key] = {
                    "requested": requested,
                    "eligible": float(dimension.get("available") or 0),
                    "live_committed": live_committed,
                }
            required_deficits = {
                key
                for key, dimension in diagnostics["dimensions"].items()
                if (
                    float(dimension.get("deficit") or 0) > 0
                    or (
                        dimension.get("admission_unknown")
                        and float(dimension.get("requested") or 0) > 0
                    )
                )
            }
            if any(key not in remediable for key in required_deficits):
                continue
            if not remediable:
                continue
            if not any(
                float(candidate_requirements.get(key, 0) or 0) > 0
                for key in remediable
            ):
                continue
            return {
                "reason": "protect_releasable_live_commitments",
                "older_task_id": older_id,
                "older_project_id": str(older.get("project_id", "")),
                "wait_seconds": max(0.0, waited),
                "dimensions": remediable,
            }
        return None

    def _project_fairness_key(
        self,
        state: Mapping[str, Any],
        eligible_ids: Sequence[str],
        resources: Mapping[str, Any],
    ) -> dict[str, tuple[float, ...]]:
        _, capacities = self._project_commitments(state, resources)
        return demand_fairness_key(
            state.get("tasks", {}),
            eligible_ids,
            resources,
            reservations=state.get("reservations", {}),
            capacities=capacities,
            grants=state.get("project_grants", {}),
            order=[
                task_id for task_id in state.get("order", [])
                if task_id in state.get("tasks", {})
            ],
            queue_cursor=state.get("queue_cursor"),
            now=float(self.clock()),
            fair_wait_seconds=float(
                self._resource_policy().get("fair_wait_seconds", 30)
            ),
        )

    def _recent_contender_precedes_explicit_request(
        self,
        state: Mapping[str, Any],
        requested_id: str,
        keys: Sequence[Mapping[str, Any]],
        resources: Mapping[str, Any],
        now: float,
    ) -> bool:
        requested = state["tasks"][requested_id]
        requested_project = str(requested["project_id"])
        active_projects = {
            str(reservation.get("project_id", ""))
            for reservation in self._active_reservations(state)
        }
        recent_projects = {
            str(project)
            for project, stamp in state.get("project_requests", {}).items()
            if (
                str(project) != requested_project
                and now - float(stamp) < 20
                and str(project) not in active_projects
            )
        }
        if not recent_projects:
            return False

        scheduler_mode = _normalize_scheduler_mode(state.get("scheduler_mode"))
        binding_problem = self._binding_problem(scheduler_mode)
        contender_ids: list[str] = []
        for candidate_id in state.get("order", []):
            contender = state["tasks"].get(candidate_id)
            if (
                not isinstance(contender, dict)
                or self._scheduler_wait_reason(
                    scheduler_mode, contender, binding_problem
                )
                or str(contender.get("project_id", "")) not in recent_projects
                or contender.get("accepted", False)
                or self._active_for_task(state, candidate_id)
                or self._policy_hold_reasons(contender)
                or self._dependency_reasons(state, contender)
                or self._legacy_lab_busy(contender)
                or self._conflict_reasons(state, candidate_id, contender)
                or self._resource_reasons(state, contender, resources)
            ):
                continue
            try:
                selected = self._select_key(state, contender, keys, now)
            except AdmissionError:
                selected = None
            if selected is not None:
                contender_ids.append(candidate_id)

        if not contender_ids:
            return False
        fairness = self._project_fairness_key(
            state, [requested_id, *contender_ids], resources
        )
        best_contender = min(
            fairness[task_id] for task_id in contender_ids
        )
        return best_contender < fairness[requested_id]

    def _active_key_count(self, state: Mapping[str, Any], key_id: str) -> int:
        return sum(
            1
            for reservation in self._active_reservations(state)
            if reservation.get("key_id") == key_id
            and not reservation.get("provider_slot_release")
        )

    def record_windows_group_login_completed(
        self, reservation_id: str, *, task_id: str, packet_sha256: str,
        case_receipt_sha256: str,
    ) -> None:
        if task_id not in {"DEMO-WINDOWS-GROUP-EXEC", "DEMO-WINDOWS-GROUP-FIX", "DEMO-WINDOWS-GROUP-LAUNCH"}:
            raise AdmissionError("Unapproved Windows Login case completion")
        self.record_guest_login_completed(
            reservation_id, task_id=task_id, packet_sha256=packet_sha256,
            case_receipt_sha256=case_receipt_sha256,
        )

    def record_guest_login_completed(
        self, reservation_id: str, *, task_id: str, packet_sha256: str,
        case_receipt_sha256: str,
    ) -> None:
        """Return a verified terminal Login slot separately from its LAB lease."""
        approved_cases = {
            "DEMO-WINDOWS-GROUP-EXEC": ("lab:environment:utm-winlab", "W03"),
            "DEMO-WINDOWS-GROUP-FIX": ("lab:environment:utm-winlab", "W03"),
            "DEMO-WINDOWS-GROUP-LAUNCH": ("lab:environment:utm-winlab", "W03"),
            "DEMO-MAC-LOGIN": ("lab:environment:utm-maclab", "M03"),
        }
        case = approved_cases.get(task_id)
        if not case or not re.fullmatch(r"[0-9a-f]{64}", case_receipt_sha256):
            raise AdmissionError("Unapproved Guest Login case completion")
        claim, case_id = case
        with self._locked():
            state = self._read_state()
            row = state["reservations"].get(reservation_id) or {}
            registered = state["tasks"].get(task_id) or {}
            if (
                row.get("task_id") != task_id or row.get("state") != "launched"
                or row.get("provider") != "openai-login"
                or row.get("key_id") != "openai-login-account"
                or registered.get("packet_sha256") != packet_sha256
                or registered.get("attempt") != row.get("attempt")
                or registered.get("project_id") != row.get("project_id")
                or row.get("project_id") != "room-demo-000000000001"
                or claims(row).get(claim) != "EXCLUSIVE"
            ):
                raise AdmissionError("Login case completion does not match the launched lease")
            existing = row.get("provider_slot_release")
            if existing:
                if existing.get("case_receipt_sha256") != case_receipt_sha256:
                    raise AdmissionError("Login case completion already recorded differently")
                return
            row["provider_slot_release"] = {
                "case_id": case_id,
                "case_receipt_sha256": case_receipt_sha256,
                "released_at": _timestamp(self.clock()),
            }
            self._write_state(state)

    def _key_reasons(
        self,
        state: Mapping[str, Any],
        task: Mapping[str, Any],
        keys: Sequence[Mapping[str, Any]],
    ) -> list[str]:
        if not keys:
            return ["no key inventory supplied"]
        now = float(self.clock())
        try:
            mapped = self._mapped_key(state, task, keys, now, allow_cooldown=True)
        except AdmissionError:
            return ["mapped API key is unavailable"]
        potential: list[str] = []
        for key in ([mapped] if mapped else keys):
            if not key["enabled"]:
                continue
            if key["provider"] and task.get("provider") and key["provider"] != task["provider"]:
                continue
            if key["cooldown_until"] is not None and key["cooldown_until"] > now:
                continue
            capacity = key["capacity"]
            if (
                capacity is not None
                and self._active_key_count(state, key["id"]) >= capacity
            ):
                continue
            potential.append(key["id"])
        if potential:
            return []
        return ["no valid key has provider capacity"]

    def _public_task_status(
        self,
        state: Mapping[str, Any],
        task_id: str,
        *,
        keys: Sequence[Mapping[str, Any]] | None = None,
        resources: Mapping[str, Any] | None = None,
        binding_problem: str | None = None,
    ) -> dict[str, Any]:
        task = state["tasks"][task_id]
        public = copy.deepcopy(task)
        public["task_id"] = task_id
        active = [
            reservation["reservation_id"]
            for reservation in self._active_for_task(state, task_id)
        ]
        public["reservation_ids"] = active
        reasons: list[str] = []
        policy_wait = None
        if task.get("accepted", False):
            status = "accepted"
        elif active:
            status = "active"
        else:
            policy_wait = self._scheduler_wait_reason(
                state["scheduler_mode"], task, binding_problem
            )
            if policy_wait:
                reasons.append(policy_wait)
            reasons.extend(self._policy_hold_reasons(task))
            reasons.extend(self._dependency_reasons(state, task))
            reasons.extend(self._conflict_reasons(state, task_id, task))
            if not reasons and keys is not None:
                reasons.extend(self._key_reasons(state, task, keys))
            if not reasons and resources is not None:
                reasons.extend(self._resource_reasons(state, task, resources))
            status = "ready" if not reasons else "blocked"
        public["status"] = status
        public["block_reasons"] = reasons
        public["resource_diagnostics"] = (
            self._resource_diagnostics(state, task, resources)
            if resources is not None
            else {}
        )
        public["scheduler_state"] = {
            "accepted": "COMPLETED", "active": "RUNNING", "ready": "QUEUED",
            "blocked": WAITING_POLICY
            if policy_wait
            else "WAITING_POLICY_HOLD"
            if self._policy_hold_reasons(task)
            else "WAITING_DEPENDENCY" if self._dependency_reasons(state, task)
            else "WAITING_RESOURCE",
        }[status]
        return public

    def register_task(
        self,
        task: Mapping[str, Any],
        *,
        accepted: bool = False,
    ) -> dict[str, Any]:
        return self.register_tasks([task], accepted=accepted)[0]

    def register_tasks(
        self,
        tasks: Sequence[Mapping[str, Any]],
        *,
        accepted: bool = False,
    ) -> list[dict[str, Any]]:
        if isinstance(tasks, Mapping) or not isinstance(tasks, Sequence) or not tasks:
            raise AdmissionError("tasks must be a non-empty sequence")
        normalized = [_normalize_task(task) for task in tasks]
        ids = [task["task_id"] for task in normalized]
        if len(ids) != len(set(ids)):
            raise AdmissionError("tasks contains duplicate task IDs")
        with self._locked():
            state = self._read_state()
            draft = copy.deepcopy(state)
            for task in normalized:
                task_id = task["task_id"]
                if self._active_for_task(draft, task_id):
                    raise AdmissionError(f"Task {task_id} has an active reservation")
                fenced = [
                    handoff
                    for handoff in self._active_lab_handoffs(draft).values()
                    if task_id
                    in {
                        handoff.get("lender_task"),
                        handoff.get("borrower_task"),
                    }
                ]
                if fenced:
                    raise AdmissionError(
                        f"Task {task_id} is part of a live LAB handoff fence"
                    )
                existing = draft["tasks"].get(task_id)
                if isinstance(existing, dict) and existing["project_id"] != task["project_id"]:
                    raise AdmissionError(f"Task {task_id} already belongs to another project")
                if isinstance(existing, dict) and existing.get("accepted", False):
                    raise AdmissionError(f"Accepted task {task_id} cannot be replaced")
                task["accepted"] = bool(accepted)
                task["registered_at"] = _timestamp(self.clock())
                draft["tasks"][task_id] = task
                if task_id not in draft["order"]:
                    draft["order"].append(task_id)
            held = [
                task_id
                for task_id, task in draft["tasks"].items()
                if isinstance(task, Mapping) and task.get("policy_hold")
            ]
            if len(held) > 1:
                raise AdmissionError(
                    "Only one exact Windows continuation policy hold is allowed"
                )
            self._validate_graph(draft["tasks"])
            self._validate_accepted_graph(draft["tasks"])
            self._write_state(draft)
            binding_problem = self._binding_problem(draft["scheduler_mode"])
            return [
                self._public_task_status(
                    draft, task["task_id"], binding_problem=binding_problem
                )
                for task in normalized
            ]

    def read_queue(
        self,
        *,
        keys: Sequence[str | Mapping[str, Any]] | None = None,
        resources: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        normalized_keys = _normalize_keys(keys) if keys is not None else None
        snapshot = dict(resources) if resources is not None else None
        with self._locked():
            state = self._read_state()
            binding_problem = self._binding_problem(state["scheduler_mode"])
            tasks = [
                self._public_task_status(
                    state,
                    task_id,
                    keys=normalized_keys,
                    resources=snapshot,
                    binding_problem=binding_problem,
                )
                for task_id in state["order"]
                if task_id in state["tasks"]
            ]
            eligible_ids = [
                task["task_id"] for task in tasks
                if task.get("status") == "ready" and not task.get("reservation_ids")
            ]
            demand_by_project: dict[str, dict[str, float]] = {}
            for task in tasks:
                if task["task_id"] not in eligible_ids:
                    continue
                project = str(task["project_id"])
                current = demand_by_project.setdefault(
                    project, {key: 0.0 for key in FAIRNESS_DIMENSIONS}
                )
                requirements = _fairness_requirements(task, snapshot)
                for key in FAIRNESS_DIMENSIONS:
                    current[key] += requirements[key]
            commitments = active_commitments(state["reservations"])

            def grouped_counts(selected: Sequence[Mapping[str, Any]]) -> dict[str, int]:
                grouped: dict[str, int] = {}
                for item in selected:
                    project = str(item.get("project_id", ""))[:100] or "unknown"
                    grouped[project] = grouped.get(project, 0) + 1
                ordered = sorted(grouped.items(), key=lambda pair: (-pair[1], pair[0]))
                bounded = dict(ordered[:32])
                omitted = sum(value for _, value in ordered[32:])
                if omitted:
                    bounded["_other_projects"] = omitted
                return bounded

            actual_active = [
                item for item in tasks if item.get("status") == "active"
            ]
            ready = [item for item in tasks if item.get("status") == "ready"]
            waiting = [
                item for item in tasks
                if item.get("status") == "blocked"
                and item.get("task_id") not in eligible_ids
            ]
            workload = {
                "actual_active_reservations": sum(
                    len(item.get("reservation_ids", []))
                    for item in actual_active
                ),
                "active_tasks": len(actual_active),
                "ready_tasks": len(ready),
                "waiting_tasks": len(waiting),
                "active_by_project": grouped_counts(actual_active),
                "ready_by_project": grouped_counts(ready),
                "waiting_by_project": grouped_counts(waiting),
            }
            return {
                "schema_version": SCHEMA_VERSION,
                "scheduler_mode": copy.deepcopy(state["scheduler_mode"]),
                "solo_binding_current": binding_problem is None,
                "queue_cursor": state.get("queue_cursor", 0),
                "key_cursor": state.get("key_cursor"),
                "project_grants": copy.deepcopy(state.get("project_grants", {})),
                "tasks": tasks,
                "reservations": copy.deepcopy(state["reservations"]),
                "key_mapping": copy.deepcopy(state["key_mapping"]),
                "key_cooldowns": copy.deepcopy(state.get("key_cooldowns", {})),
                "demand": {
                    "complete": normalized_keys is not None and snapshot is not None,
                    "eligible_task_ids": eligible_ids,
                    "by_project": demand_by_project,
                    "commitments": commitments,
                },
                "workload": workload,
            }

    @staticmethod
    def _lab_handoff_receipt(handoff: Mapping[str, Any]) -> dict[str, Any]:
        fields = (
            "handoff_id",
            "environment_id",
            "legacy_reservation_id",
            "lender_project",
            "lender_task",
            "lender_generation",
            "borrower_project",
            "borrower_task",
            "borrower_generation",
            "borrower_attempt",
            "borrower_packet_sha256",
            "state",
            "consumed_reservation_id",
            "offered_at",
            "borrowed_at",
            "returned_at",
            "cancelled_at",
            "cleanup_evidence",
        )
        return {
            key: copy.deepcopy(handoff.get(key))
            for key in fields
            if handoff.get(key) is not None
        }

    def _append_lab_handoff_history(
        self, state: dict[str, Any], handoff: Mapping[str, Any]
    ) -> None:
        history = state.setdefault("lab_handoff_history", [])
        history.append(self._lab_handoff_receipt(handoff))
        del history[:-100]

    def read_lab_handoffs(
        self,
        *,
        environment_id: str | None = None,
        project_id: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._locked():
            state = self._read_state()
            values = list(state.get("lab_handoffs", {}).values())
            if environment_id is not None:
                values = [
                    item
                    for item in values
                    if item.get("environment_id") == environment_id
                ]
            if project_id is not None:
                values = [
                    item
                    for item in values
                    if project_id
                    in (item.get("lender_project"), item.get("borrower_project"))
                ]
            return copy.deepcopy(values)

    def offer_lab_handoff(self, value: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(value, Mapping):
            raise AdmissionError("Lab handoff offer must be an object")
        environment_id = _nonempty_string(
            value.get("environment_id"), "lab_handoff.environment_id"
        )
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:@+\-]{0,159}", environment_id):
            raise AdmissionError("Invalid lab handoff environment ID")
        lender_project = _nonempty_string(
            value.get("lender_project"), "lab_handoff.lender_project"
        )
        lender_task = _nonempty_string(
            value.get("lender_task"), "lab_handoff.lender_task"
        )
        borrower_project = _nonempty_string(
            value.get("borrower_project"), "lab_handoff.borrower_project"
        )
        borrower_task = _nonempty_string(
            value.get("borrower_task"), "lab_handoff.borrower_task"
        )
        if lender_project == borrower_project:
            raise AdmissionError("LAB handoff requires two registered BOSS projects")
        legacy_reservation_id = _nonempty_string(
            value.get("legacy_reservation_id"),
            "lab_handoff.legacy_reservation_id",
        )
        environment_kind = _nonempty_string(
            value.get("environment_kind"), "lab_handoff.environment_kind"
        )
        if environment_kind not in {"vm", "container-runtime", "simulator", "emulator"}:
            raise AdmissionError("Unsupported lab handoff environment kind")
        note = _nonempty_string(value.get("checkpoint_note"), "lab_handoff.checkpoint_note")
        if len(note) > 800:
            raise AdmissionError("Lab handoff checkpoint note exceeds 800 characters")
        lender_generation = _positive_int(
            value.get("lender_generation"), "lab_handoff.lender_generation"
        )
        lender_attempt = _positive_int(
            value.get("lender_attempt"), "lab_handoff.lender_attempt"
        )
        borrower_generation = _positive_int(
            value.get("borrower_generation"), "lab_handoff.borrower_generation"
        )
        borrower_attempt = _positive_int(
            value.get("borrower_attempt"), "lab_handoff.borrower_attempt"
        )
        for field in (
            "borrower_packet_sha256",
            "environment_sha256",
            "inventory_reservation_sha256",
            "lender_checkpoint_sha256",
            "borrower_checkpoint_sha256",
            "lender_receipt_sha256",
            "borrower_receipt_sha256",
        ):
            digest = value.get(field)
            if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise AdmissionError(f"Lab handoff {field} must be a SHA-256 digest")
        pinned_uuid = value.get("pinned_uuid")
        if environment_kind == "vm":
            if not isinstance(pinned_uuid, str) or not re.fullmatch(
                r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
                pinned_uuid,
            ):
                raise AdmissionError("VM lab handoff requires the exact pinned UUID")
        now = _timestamp(self.clock())
        handoff = {
            "schema_version": 1,
            "handoff_id": uuid.uuid4().hex,
            "environment_id": environment_id,
            "environment_kind": environment_kind,
            "legacy_reservation_id": legacy_reservation_id,
            "lender_project": lender_project,
            "lender_task": lender_task,
            "lender_generation": lender_generation,
            "lender_attempt": lender_attempt,
            "borrower_project": borrower_project,
            "borrower_task": borrower_task,
            "borrower_generation": borrower_generation,
            "borrower_attempt": borrower_attempt,
            "borrower_packet_sha256": value["borrower_packet_sha256"],
            "environment_sha256": value["environment_sha256"],
            "pinned_uuid": pinned_uuid,
            "inventory_reservation_sha256": value["inventory_reservation_sha256"],
            "lender_checkpoint_sha256": value["lender_checkpoint_sha256"],
            "borrower_checkpoint_sha256": value["borrower_checkpoint_sha256"],
            "lender_receipt_sha256": value["lender_receipt_sha256"],
            "borrower_receipt_sha256": value["borrower_receipt_sha256"],
            "checkpoint_note": note,
            "state": "offered",
            "offered_at": now,
        }
        immutable = (
            "environment_id",
            "environment_kind",
            "legacy_reservation_id",
            "lender_project",
            "lender_task",
            "lender_generation",
            "lender_attempt",
            "borrower_project",
            "borrower_task",
            "borrower_generation",
            "borrower_attempt",
            "borrower_packet_sha256",
            "environment_sha256",
            "pinned_uuid",
            "inventory_reservation_sha256",
            "lender_checkpoint_sha256",
            "borrower_checkpoint_sha256",
            "lender_receipt_sha256",
            "borrower_receipt_sha256",
            "checkpoint_note",
        )
        with self._locked():
            state = self._read_state()
            existing = state.get("lab_handoffs", {}).get(environment_id)
            if isinstance(existing, dict):
                if all(existing.get(field) == handoff.get(field) for field in immutable):
                    return copy.deepcopy(existing)
                raise AdmissionError("The lab environment already has a live handoff")
            lender = state["tasks"].get(lender_task)
            borrower = state["tasks"].get(borrower_task)
            if (
                not isinstance(lender, dict)
                or lender.get("project_id") != lender_project
                or lender.get("attempt") != lender_attempt
            ):
                raise AdmissionError("Legacy lender task is not registered in its BOSS project")
            if not isinstance(borrower, dict):
                raise AdmissionError("Borrower task is not registered")
            if (
                borrower.get("project_id") != borrower_project
                or borrower.get("attempt") != borrower_attempt
                or borrower.get("packet_sha256") != value["borrower_packet_sha256"]
            ):
                raise AdmissionError("Borrower task project, attempt or packet changed")
            if borrower.get("accepted"):
                raise AdmissionError("An accepted borrower task cannot use a LAB handoff")
            reason = self._lab_handoff_reasons(state, borrower_task, borrower)
            if reason:
                raise AdmissionError("; ".join(reason))
            claim_id = f"lab:environment:{environment_id}"
            if claims(borrower).get(claim_id) not in {"SHARED", "EXCLUSIVE"}:
                raise AdmissionError("Borrower task does not register the exact lab environment")
            for reservation in self._active_reservations(state):
                if claims(reservation).get(claim_id):
                    raise AdmissionError(
                        "The lab environment still has an active admission reservation"
                    )
                if reservation.get("task_id") in {lender_task, borrower_task}:
                    raise AdmissionError(
                        "Lender or borrower still has an active admission reservation"
                    )
            state.setdefault("lab_handoffs", {})[environment_id] = handoff
            self._write_state(state)
            return copy.deepcopy(handoff)

    def cancel_lab_handoff(
        self,
        environment_id: str,
        *,
        lender_project: str,
        lender_generation: int,
        note: str,
    ) -> dict[str, Any]:
        environment_id = _nonempty_string(environment_id, "environment_id")
        lender_project = _nonempty_string(lender_project, "lender_project")
        lender_generation = _positive_int(lender_generation, "lender_generation")
        note = _nonempty_string(note, "note")
        if len(note) > 800:
            raise AdmissionError("Lab handoff cancellation note exceeds 800 characters")
        with self._locked():
            state = self._read_state()
            handoff = state.get("lab_handoffs", {}).get(environment_id)
            if not isinstance(handoff, dict):
                raise AdmissionError("No live lab handoff exists for this environment")
            if (
                handoff.get("lender_project") != lender_project
                or handoff.get("lender_generation") != lender_generation
            ):
                raise AdmissionError("Only the exact current lender BOSS can cancel")
            if handoff.get("state") != "offered":
                raise AdmissionError("The borrower reservation exists; cancellation is closed")
            handoff["state"] = "cancelled"
            handoff["cancelled_at"] = _timestamp(self.clock())
            handoff["cancel_note"] = note
            receipt = copy.deepcopy(handoff)
            self._append_lab_handoff_history(state, handoff)
            state["lab_handoffs"].pop(environment_id, None)
            self._write_state(state)
            return receipt

    def return_lab_handoff(
        self,
        environment_id: str,
        *,
        borrower_project: str,
        borrower_task: str,
        borrower_attempt: int,
        cleanup_evidence: str,
    ) -> dict[str, Any]:
        environment_id = _nonempty_string(environment_id, "environment_id")
        borrower_project = _nonempty_string(borrower_project, "borrower_project")
        borrower_task = _nonempty_string(borrower_task, "borrower_task")
        borrower_attempt = _positive_int(borrower_attempt, "borrower_attempt")
        cleanup_evidence = _nonempty_string(cleanup_evidence, "cleanup_evidence")
        if len(cleanup_evidence) > 800:
            raise AdmissionError("Cleanup evidence exceeds 800 characters")
        with self._locked():
            state = self._read_state()
            handoff = state.get("lab_handoffs", {}).get(environment_id)
            if not isinstance(handoff, dict):
                raise AdmissionError("No live lab handoff exists for this environment")
            if (
                handoff.get("state") != "borrowed"
                or handoff.get("borrower_project") != borrower_project
                or handoff.get("borrower_task") != borrower_task
                or handoff.get("borrower_attempt") != borrower_attempt
            ):
                raise AdmissionError("Only the exact current borrower can return this LAB")
            if self._active_for_task(state, borrower_task):
                raise AdmissionError("Cannot return while the borrower reservation is active")
            reservation_id = handoff.get("consumed_reservation_id")
            reservation = state["reservations"].get(reservation_id)
            if (
                not isinstance(reservation, dict)
                or reservation.get("state") != "released"
                or not reservation.get("release_proof")
                or reservation.get("task_id") != borrower_task
                or reservation.get("attempt") != borrower_attempt
            ):
                raise AdmissionError(
                    "Official borrower admission release with process-stop proof is required"
                )
            if cleanup_evidence.strip().upper().startswith("STOP_PENDING"):
                raise AdmissionError("STOP_PENDING keeps the LAB handoff held")
            handoff["state"] = "returned"
            handoff["returned_at"] = _timestamp(self.clock())
            handoff["cleanup_evidence"] = cleanup_evidence
            receipt = copy.deepcopy(handoff)
            self._append_lab_handoff_history(state, handoff)
            state["lab_handoffs"].pop(environment_id, None)
            self._write_state(state)
            return receipt

    def _ordered_key_candidates(
        self,
        keys: Sequence[Mapping[str, Any]],
        state: Mapping[str, Any],
    ) -> list[Mapping[str, Any]]:
        last_key = state.get("key_cursor")
        start = 0
        if isinstance(last_key, str):
            for index, key in enumerate(keys):
                if key["id"] == last_key:
                    start = (index + 1) % len(keys)
                    break
        return list(keys[start:]) + list(keys[:start])

    def _mapped_key(
        self,
        state: Mapping[str, Any],
        task: Mapping[str, Any],
        keys: Sequence[Mapping[str, Any]],
        now: float,
        allow_cooldown: bool = False,
    ) -> dict[str, Any] | None:
        identity = f"{task['project_id']}\0{task['task_id']}"
        mapping = state["key_mapping"].get(identity)
        if not isinstance(mapping, dict):
            return None
        key_id = mapping.get("key_id")
        candidate = next((item for item in keys if item["id"] == key_id), None)
        if candidate is None:
            raise AdmissionError(
                f"Mapped key {key_id} for {task['task_id']} is no longer in inventory"
            )
        if not candidate["enabled"]:
            raise AdmissionError(
                f"Mapped key {key_id} for {task['task_id']} is disabled"
            )
        if (
            not allow_cooldown and candidate["cooldown_until"] is not None
            and candidate["cooldown_until"] > now
        ):
            raise AdmissionError(
                f"Mapped key {key_id} for {task['task_id']} is cooling down"
            )
        if candidate["provider"] and task.get("provider") and (
            candidate["provider"] != task["provider"]
        ):
            raise AdmissionError(
                f"Mapped key {key_id} provider no longer matches {task['task_id']}"
            )
        return candidate

    def _select_key(
        self,
        state: Mapping[str, Any],
        task: Mapping[str, Any],
        keys: Sequence[Mapping[str, Any]],
        now: float,
        allow_cooldown: bool = False,
    ) -> dict[str, Any] | None:
        mapped = self._mapped_key(state, task, keys, now, allow_cooldown)
        candidates = [mapped] if mapped is not None else self._ordered_key_candidates(keys, state)
        for key in candidates:
            if key is None or not key["enabled"]:
                continue
            if key["provider"] and task.get("provider") and (
                key["provider"] != task["provider"]
            ):
                continue
            if key["cooldown_until"] is not None and key["cooldown_until"] > now:
                continue
            if key["capacity"] is not None and (
                self._active_key_count(state, key["id"]) >= key["capacity"]
            ):
                continue
            return dict(key)
        return None

    def _candidate_ids(self, state: Mapping[str, Any]) -> Iterable[str]:
        order = [
            task_id for task_id in state["order"] if task_id in state["tasks"]
        ]
        if not order:
            return []
        start = int(state.get("queue_cursor", 0)) % len(order)
        return order[start:] + order[:start]

    def try_acquire(
        self,
        task_id: str | None = None,
        *,
        keys: Sequence[str | Mapping[str, Any]],
        owner: str,
        scheduled: bool = False,
        lab_claims: dict[str, str] | None = None,
        lab_handoff_id: str | None = None,
    ) -> dict[str, Any] | None:
        owner = _nonempty_string(owner, "owner")
        normalized_keys = _normalize_keys(keys)
        if not normalized_keys:
            raise AdmissionError("keys must not be empty")
        resources = self._resource_snapshot()
        now = float(self.clock())
        with self._locked():
            state = self._read_state()
            if task_id is not None:
                task_id = _nonempty_string(task_id, "task_id")
                if task_id not in state["tasks"]:
                    raise AdmissionError(f"Task is not registered: {task_id}")
                candidate_ids: Iterable[str] = [task_id]
            else:
                candidate_ids = self._candidate_ids(state)

            requests = state.setdefault("project_requests", {})
            grants = state.setdefault("project_grants", {})
            if task_id is not None:
                requests[state["tasks"][task_id]["project_id"]] = now
            state["project_requests"] = requests = {
                project: stamp for project, stamp in requests.items() if now - stamp < 20
            }

            candidate_tasks: dict[str, dict[str, Any]] = {}
            eligible_ids: list[str] = []
            selected_keys: dict[str, dict[str, Any]] = {}
            scheduler_mode = _normalize_scheduler_mode(
                state.get("scheduler_mode")
            )
            binding_problem = self._binding_problem(scheduler_mode)
            for candidate_id in candidate_ids:
                other = state["tasks"].get(candidate_id)
                if not isinstance(other, dict) or other.get("accepted", False):
                    continue
                if self._active_for_task(state, candidate_id):
                    continue
                if self._scheduler_wait_reason(
                    scheduler_mode, other, binding_problem
                ):
                    continue
                if lab_claims is not None and candidate_id == task_id:
                    other = dict(other, lab_claims=lab_claims)
                if self._policy_hold_reasons(other):
                    continue
                if self._dependency_reasons(state, other):
                    continue
                if self._conflict_reasons(
                    state,
                    candidate_id,
                    other,
                    lab_handoff_id
                    if task_id is not None and candidate_id == task_id
                    else None,
                ):
                    continue
                if self._resource_reasons(state, other, resources):
                    continue
                try:
                    selected = self._select_key(
                        state, other, normalized_keys, now, allow_cooldown=scheduled
                    )
                except AdmissionError:
                    if task_id is not None:
                        raise
                    selected = None
                if selected is None:
                    continue
                candidate_tasks[candidate_id] = other
                selected_keys[candidate_id] = selected
                eligible_ids.append(candidate_id)

            if task_id is None and len(eligible_ids) > 1:
                fairness = self._project_fairness_key(
                    state, eligible_ids, resources
                )
                eligible_ids.sort(key=lambda item: fairness[item])
            elif (
                task_id is not None
                and task_id in eligible_ids
                and not scheduled
                and self._recent_contender_precedes_explicit_request(
                    state,
                    task_id,
                    normalized_keys,
                    resources,
                    now,
                )
            ):
                eligible_ids = []

            for candidate_id in eligible_ids:
                if (
                    task_id is None
                    and not scheduled
                    and self._capacity_guard_info(
                        state,
                        candidate_id,
                        resources,
                        keys=normalized_keys,
                    )
                ):
                    continue
                task = candidate_tasks[candidate_id]
                selected_key = selected_keys[candidate_id]

                project = task["project_id"]
                state["sequence"] = int(state.get("sequence", 0)) + 1
                grants[project] = state["sequence"]
                reservation_id = uuid.uuid4().hex
                requirements = self._effective_requirements(task, resources)
                accounting = self._resource_accounting(state, resources, task)
                identity = f"{task['project_id']}\0{task['task_id']}"
                reservation = {
                    "schema_version": SCHEMA_VERSION,
                    "reservation_id": reservation_id,
                    "sequence": state["sequence"],
                    "state": "reserved",
                    "task_id": candidate_id,
                    "project_id": task["project_id"],
                    "attempt": task["attempt"],
                    "owner": owner,
                    "key_id": selected_key["id"],
                    "provider": selected_key["provider"],
                    "cwd": task["cwd"],
                    "worktree": task["worktree"],
                    "write_scopes": copy.deepcopy(task["write_scopes"]),
                    "output_scopes": copy.deepcopy(task["output_scopes"]),
                    "shared_resources": list(task["shared_resources"]),
                    "resource_claims": claims(task),
                    "requirements": requirements,
                    "resource_snapshot": copy.deepcopy(resources),
                    "resource_accounting": copy.deepcopy(accounting),
                    "lease_state": "reserved",
                    "owned_processes": [],
                    "reserved_at": _timestamp(now),
                }
                for environment_id, handoff in self._active_lab_handoffs(state).items():
                    if not self._lab_handoff_matches_task(
                        handoff, candidate_id, task
                    ):
                        continue
                    if handoff.get("handoff_id") != lab_handoff_id:
                        continue
                    claim_id = f"lab:environment:{environment_id}"
                    if reservation["resource_claims"].get(claim_id) != "EXCLUSIVE":
                        continue
                    handoff["state"] = "borrowed"
                    handoff["borrowed_at"] = _timestamp(now)
                    handoff["consumed_reservation_id"] = reservation_id
                    reservation["lab_handoff_id"] = handoff["handoff_id"]
                    reservation["lab_handoff_environment"] = environment_id
                    break
                state["reservations"][reservation_id] = reservation
                state["key_mapping"].setdefault(
                    identity,
                    {
                        "task_id": candidate_id,
                        "project_id": task["project_id"],
                        "key_id": selected_key["id"],
                        "mapped_at": _timestamp(now),
                    },
                )
                state["key_cursor"] = selected_key["id"]
                task_position = state["order"].index(candidate_id)
                state["queue_cursor"] = (task_position + 1) % len(state["order"])
                self._write_state(state)
                return copy.deepcopy(reservation)
            if task_id is not None:
                self._write_state(state)
            return None

    def mark_launched(
        self,
        reservation_id: str,
        *,
        owner: str,
        owned_processes: list[Mapping[str, Any]],
    ) -> dict[str, Any]:
        owner = _nonempty_string(owner, "owner")
        processes = _active_processes(owned_processes)
        with self._locked():
            state = self._read_state()
            reservation = state["reservations"].get(reservation_id)
            if not isinstance(reservation, dict):
                raise AdmissionError(f"Unknown reservation: {reservation_id}")
            if reservation.get("state") != "reserved":
                raise AdmissionError("Only a reserved launch can be marked launched")
            if reservation.get("owner") != owner:
                raise AdmissionError("Reservation owner does not match")
            reservation["state"] = "launched"
            reservation["lease_state"] = "launched"
            reservation["owned_processes"] = processes
            reservation["launched_at"] = _timestamp(self.clock())
            self._write_state(state)
            return copy.deepcopy(reservation)

    def adopt_reservation(
        self,
        reservation_id: str,
        *,
        owner: str,
        owned_processes: list[Mapping[str, Any]],
    ) -> dict[str, Any]:
        owner = _nonempty_string(owner, "owner")
        processes = _active_processes(owned_processes)
        with self._locked():
            state = self._read_state()
            reservation = state["reservations"].get(reservation_id)
            if not isinstance(reservation, dict):
                raise AdmissionError(f"Unknown reservation: {reservation_id}")
            if reservation.get("state") not in ACTIVE_RESERVATION_STATES:
                raise AdmissionError("Only an active reservation can be adopted")
            reservation["state"] = "launched"
            reservation["lease_state"] = "adopted_launched"
            reservation["owner"] = owner
            reservation["owned_processes"] = processes
            reservation["adopted_at"] = _timestamp(self.clock())
            reservation["adoption_count"] = int(
                reservation.get("adoption_count", 0)
            ) + 1
            self._write_state(state)
            return copy.deepcopy(reservation)

    def release(
        self,
        reservation_id: str,
        *,
        owner: str,
        owned_processes_stopped: bool,
    ) -> dict[str, Any]:
        owner = _nonempty_string(owner, "owner")
        if owned_processes_stopped is not True:
            raise AdmissionError(
                "Release requires explicit proof that owned processes stopped"
            )
        with self._locked():
            state = self._read_state()
            reservation = state["reservations"].get(reservation_id)
            if not isinstance(reservation, dict):
                raise AdmissionError(f"Unknown reservation: {reservation_id}")
            if reservation.get("state") not in ACTIVE_RESERVATION_STATES:
                raise AdmissionError("Reservation is not active")
            if reservation.get("owner") != owner:
                raise AdmissionError("Reservation owner does not match")
            reservation["state"] = "released"
            reservation["lease_state"] = "released"
            reservation["released_at"] = _timestamp(self.clock())
            reservation["release_proof"] = "owned_processes_stopped"
            self._write_state(state)
            return copy.deepcopy(reservation)

    def mark_accepted(self, task_id: str) -> dict[str, Any]:
        task_id = _nonempty_string(task_id, "task_id")
        with self._locked():
            state = self._read_state()
            task = state["tasks"].get(task_id)
            if not isinstance(task, dict):
                raise AdmissionError(f"Task is not registered: {task_id}")
            if self._active_for_task(state, task_id):
                raise AdmissionError("Cannot accept a task with an active reservation")
            reasons = self._dependency_reasons(state, task)
            if reasons:
                raise AdmissionError(
                    "Cannot accept a task before its dependencies: "
                    + "; ".join(reasons)
                )
            task["accepted"] = True
            task["accepted_at"] = _timestamp(self.clock())
            self._write_state(state)
            return self._public_task_status(state, task_id)

    def clear_key_mapping(self, task_id: str) -> None:
        task_id = _nonempty_string(task_id, "task_id")
        with self._locked():
            state = self._read_state()
            if task_id not in state["tasks"]:
                raise AdmissionError(f"Task is not registered: {task_id}")
            if self._active_for_task(state, task_id):
                raise AdmissionError(
                    "Cannot clear a key mapping while the task is active"
                )
            task = state["tasks"][task_id]
            identity = f"{task['project_id']}\0{task_id}"
            state["key_mapping"].pop(identity, None)
            self._write_state(state)

    def set_key_cooldown(
        self,
        key_id: str,
        *,
        cooldown_until: float,
        reason: str,
    ) -> dict[str, Any]:
        key_id = _nonempty_string(key_id, "key_id")
        if not SAFE_KEY_ID_RE.fullmatch(key_id):
            raise AdmissionError(f"Unsafe key ID: {key_id}")
        if isinstance(cooldown_until, bool) or not isinstance(
            cooldown_until, (int, float)
        ):
            raise AdmissionError("cooldown_until must be an epoch number")
        reason = _nonempty_string(reason, "reason")[:100]
        with self._locked():
            state = self._read_state()
            cooldowns = state.setdefault("key_cooldowns", {})
            current = cooldowns.get(key_id)
            if not isinstance(current, dict) or float(
                current.get("cooldown_until", 0)
            ) < float(cooldown_until):
                current = {
                    "key_id": key_id,
                    "cooldown_until": float(cooldown_until),
                    "reason": reason,
                }
                cooldowns[key_id] = current
                self._write_state(state)
            return copy.deepcopy(current)


def register_task(
    root: str | Path,
    task: Mapping[str, Any],
    *,
    accepted: bool = False,
) -> dict[str, Any]:
    return AdmissionStore(root).register_task(task, accepted=accepted)


def register_tasks(
    root: str | Path,
    tasks: Sequence[Mapping[str, Any]],
    *,
    accepted: bool = False,
) -> list[dict[str, Any]]:
    return AdmissionStore(root).register_tasks(tasks, accepted=accepted)


def read_queue(
    root: str | Path,
    *,
    keys: Sequence[str | Mapping[str, Any]] | None = None,
    resources: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    return AdmissionStore(root).read_queue(keys=keys, resources=resources)


def normalize_task(data: Mapping[str, Any]) -> dict[str, Any]:
    """Return the admission-normalized task shape without persisting it."""

    return _normalize_task(data)


def normalize_cooldown(value: Any) -> float | None:
    """Normalize numeric or ISO-8601 cooldown metadata to epoch seconds."""

    return _cooldown_epoch(value)


def try_acquire(
    root: str | Path,
    task_id: str | None = None,
    *,
    keys: Sequence[str | Mapping[str, Any]],
    owner: str,
    lab_handoff_id: str | None = None,
) -> dict[str, Any] | None:
    return AdmissionStore(root).try_acquire(
        task_id,
        keys=keys,
        owner=owner,
        lab_handoff_id=lab_handoff_id,
    )


def release(
    root: str | Path,
    reservation_id: str,
    *,
    owner: str,
    owned_processes_stopped: bool,
) -> dict[str, Any]:
    return AdmissionStore(root).release(
        reservation_id,
        owner=owner,
        owned_processes_stopped=owned_processes_stopped,
    )
