#!/usr/bin/env python3
"""Read-only, sanitized resource dashboard for Dev Room Workers."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import re
import time
from typing import Any, Callable, Mapping

import devroom_lab as lab
from devroom_admission import (
    AdmissionStore,
    _measurement_age_seconds,
)
from devroom_resources import claims


_ABSOLUTE_PATH = re.compile(r"(?<!\w)/(?:[^\s,;:<>]+)")
_HTML_UNSAFE = re.compile(r"[<>]")
WAITING_RUNTIME_STATES = {"WAITING_RESOURCE", "WAITING_DEPENDENCY"}
QUEUED_RUNTIME_STATUSES = {"QUEUED", "ADMISSION_RETRY"}
LIFECYCLE_PENDING_STATUSES = {
    "CLOSE_PENDING",
    "ACCEPT_PENDING_STOP",
    "ACCEPT_PENDING_RELEASE",
    "STOP_PENDING",
}
WAIT_CATEGORIES = ("resource", "dependency", "owner", "quarantine", "legacy")
OWNER_WAIT_STATES = {
    "NEEDS_INPUT",
    "WAITING_OWNER",
    "WAITING_FOR_OWNER",
    "WAIT_OWNER_RELEASED",
    "PAUSED",
}


def _safe_text(value: Any, limit: int = 240) -> str:
    text = str(value or "")
    text = _ABSOLUTE_PATH.sub("[đường-dẫn-riêng]", text)
    text = _HTML_UNSAFE.sub("", text)
    return " ".join(text.split())[:limit]


def _read_inventory(
    root: Path,
    supplied: Mapping[str, Any] | None,
) -> dict[str, Any]:
    if supplied is not None:
        return lab.validate_inventory(dict(supplied))
    path = root / "lab-inventory.json"
    if not path.is_file():
        return {}
    try:
        return lab.load_inventory(path)
    except lab.LabError:
        return {}


def _read_room_json(path: Path, default: Mapping[str, Any]) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return dict(default)
    return dict(value) if isinstance(value, Mapping) else dict(default)


def _boss_projects(root: Path) -> dict[str, dict[str, Any]]:
    registry = _read_room_json(
        root / "runtime/boss/registry.json",
        {"schema_version": 1, "projects": {}},
    )
    projects = registry.get("projects", {})
    if not isinstance(projects, Mapping):
        return {}
    return {
        str(project): dict(binding)
        for project, binding in projects.items()
        if isinstance(binding, Mapping)
    }


def _capacity_guard_lines(root: Path, task_id: str) -> list[str]:
    runtime = _read_room_json(
        root / "tasks" / task_id / "runtime.json",
        {},
    )
    admission = runtime.get("admission", {})
    if not isinstance(admission, Mapping):
        return []
    guard = admission.get("capacity_guard", {})
    dimensions = guard.get("dimensions", {}) if isinstance(guard, Mapping) else {}
    older_raw = guard.get("older_task_id") if isinstance(guard, Mapping) else None
    if (
        not isinstance(guard, Mapping)
        or not isinstance(older_raw, str)
        or not older_raw.strip()
        or not isinstance(dimensions, Mapping)
        or not dimensions
    ):
        return []
    older = _safe_text(older_raw, 100)
    if not older or older == "[đường-dẫn-riêng]":
        return []
    lines = [
        f"Scheduler protection: đang bảo vệ task {older}; "
        "các task mới không giữ phần headroom cần để task cũ tiếp tục khi lease được giải phóng."
    ]
    labels = {"cpu": "CPU", "memory_mb": "RAM", "disk_mb": "Đĩa"}
    units = {"cpu": "lõi", "memory_mb": "MiB", "disk_mb": "MiB"}
    for key, value in dimensions.items():
        if not isinstance(value, Mapping):
            continue
        label = labels.get(key, _safe_text(key, 40))
        unit = units.get(key, "")
        lines.append(
            f"Hộp bảo vệ {label}: requested "
            f"{_number_text(value.get('requested'), unit)}; eligible "
            f"{_number_text(value.get('eligible'), unit)}; live committed "
            f"{_number_text(value.get('live_committed'), unit)}."
        )
    return lines


def _runtime(root: Path, task_id: str) -> dict[str, Any]:
    return _read_room_json(root / "tasks" / task_id / "runtime.json", {})


def _runtime_is_waiting(runtime: Mapping[str, Any]) -> bool:
    status = runtime.get("status")
    scheduler_state = runtime.get("scheduler_state")
    reason = runtime.get("queue_reason")
    return bool(
        (
            status in QUEUED_RUNTIME_STATUSES
            and (
                scheduler_state in WAITING_RUNTIME_STATES
                or isinstance(reason, str) and bool(reason.strip())
            )
        )
        or scheduler_state in WAITING_RUNTIME_STATES and status not in {
            "ACCEPTED",
            "FAILED",
            "READY_FOR_REVIEW",
        }
    )


def _runtime_is_owner_wait(runtime: Mapping[str, Any]) -> bool:
    return bool(
        str(runtime.get("status") or "") in OWNER_WAIT_STATES
        or str(runtime.get("scheduler_state") or "") in OWNER_WAIT_STATES
    )


def _runtime_state_lines(runtime: Mapping[str, Any]) -> list[str]:
    if not runtime:
        return []
    lines = [
        "Runtime state: "
        f"status={_safe_text(runtime.get('status') or 'unknown', 60)}; "
        f"scheduler={_safe_text(runtime.get('scheduler_state') or 'none', 60)}."
    ]
    if runtime.get("queue_reason"):
        lines.append(
            "Runtime condition: " + _safe_text(runtime.get("queue_reason"), 300)
        )
    return lines


def _lifecycle_lines(runtime: Mapping[str, Any]) -> list[str]:
    status = str(runtime.get("status") or "")
    if status not in LIFECYCLE_PENDING_STATUSES:
        return []
    line = f"Lifecycle: {status}."
    if runtime.get("release_blocked"):
        line += (
            " Release blocker: "
            + _safe_text(runtime.get("release_blocked"), 180)
            + "."
        )
    return [line]


def _number_text(value: Any, unit: str) -> str:
    if value is None:
        return f"chưa đo {unit}"
    return f"{float(value):.1f} {unit}"


def _empty_resources() -> dict[str, float]:
    return {"cpu": 0.0, "memory_mb": 0.0, "disk_mb": 0.0}


def _add_resources(
    total: dict[str, float],
    requirements: Mapping[str, Any] | None,
) -> None:
    if not isinstance(requirements, Mapping):
        return
    for key in total:
        value = requirements.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            total[key] += max(0.0, float(value))


def _waiting_category(
    row: Mapping[str, Any],
    runtime: Mapping[str, Any],
    lab_details: list[Mapping[str, Any]],
    binding: Mapping[str, Any] | None,
) -> str:
    runtime_status = str(runtime.get("status") or "")
    scheduler_state = str(runtime.get("scheduler_state") or "")
    if (
        runtime_status in OWNER_WAIT_STATES
        or scheduler_state in OWNER_WAIT_STATES
        or binding is not None
        and str(binding.get("status") or "").upper() == "PAUSED"
    ):
        return "owner"
    if runtime_status in LIFECYCLE_PENDING_STATUSES:
        return "quarantine"
    if any(detail.get("status") == "BUSY" for detail in lab_details):
        return "legacy"
    if (
        row.get("scheduler_state") in {"WAITING_DEPENDENCY", "WAITING_POLICY_HOLD"}
        or runtime.get("scheduler_state") == "WAITING_DEPENDENCY"
    ):
        return "dependency"
    return "resource"


def _compact_resource_totals(
    values: Mapping[str, Any],
    *,
    units: Mapping[str, str] | None = None,
) -> str:
    labels = {
        "cpu": "CPU",
        "memory_mb": "RAM",
        "disk_mb": "SSD",
    }
    units = units or {
        "cpu": "lõi",
        "memory_mb": "GiB",
        "disk_mb": "GiB",
    }
    parts: list[str] = []
    for key in ("cpu", "memory_mb", "disk_mb"):
        raw = values.get(key)
        if raw is None:
            text = "chưa đo"
        else:
            number = float(raw)
            if key != "cpu":
                number /= 1024.0
            text = f"{number:.1f}"
        parts.append(f"{labels[key]} {text} {units[key]}")
    return ", ".join(parts)


def _boss_dashboard_lines(
    boss: Mapping[str, Any],
    *,
    label_prefix: str = "",
) -> str:
    waiting = boss.get("waiting_by_reason", {})
    waiting_parts = [
        f"{category} {int(waiting.get(category, 0) or 0)}"
        for category in WAIT_CATEGORIES
        if int(waiting.get(category, 0) or 0)
    ]
    holding = [
        _safe_text(item, 80)
        for item in boss.get("holding_tasks", [])
        if _safe_text(item, 80)
    ]
    if len(holding) > 2:
        holding_text = ", ".join(holding[:2]) + f" +{len(holding) - 2}"
    elif holding:
        holding_text = ", ".join(holding)
    else:
        holding_text = "không"
    name = _safe_text(boss.get("name") or "không tên", 80)
    return (
        f"{label_prefix}BOSS {name}: nhu cầu "
        f"{_compact_resource_totals(boss.get('demand', {}))}; cam kết "
        f"{_compact_resource_totals(boss.get('held', {}))}; đợi "
        f"{int(boss.get('waiting', 0) or 0)}"
        + (f" ({', '.join(waiting_parts)})" if waiting_parts else "")
        + f"; giữ task {holding_text}."
    )


def _aggregate_boss_metadata(
    root: Path,
    *,
    state: Mapping[str, Any],
    project_rows: Mapping[str, list[dict[str, Any]]],
    boss_projects: Mapping[str, Mapping[str, Any]],
    reservations: list[Mapping[str, Any]],
    runtimes: Mapping[str, Mapping[str, Any]],
    inventory: Mapping[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    projects = sorted(
        set(project_rows) | set(boss_projects),
        key=lambda value: (
            str((boss_projects.get(value) or {}).get("boss_id") or "").casefold(),
            value.casefold(),
        ),
    )
    labels: dict[str, str] = {}
    used_labels: dict[str, int] = {}
    for index, project in enumerate(projects):
        binding = boss_projects.get(project) or {}
        base = _safe_text(binding.get("boss_id"), 80) or f"#{index + 1}"
        count = used_labels.get(base, 0) + 1
        used_labels[base] = count
        labels[project] = base if count == 1 else f"{base} ({count})"

    records: dict[str, dict[str, Any]] = {}
    for project in projects:
        records[project] = {
            "name": labels[project],
            "project_id": project,
            "demand": _empty_resources(),
            "held": _empty_resources(),
            "eligible_waiting": _empty_resources(),
            "waiting": 0,
            "waiting_by_reason": dict.fromkeys(WAIT_CATEGORIES, 0),
            "holding_tasks": [],
            "actual_used": None,
        }

    active_by_task: dict[str, list[Mapping[str, Any]]] = {}
    for reservation in reservations:
        active_by_task.setdefault(str(reservation.get("task_id") or ""), []).append(
            reservation
        )
    processed_reservations: set[str] = set()
    total_waiting = dict.fromkeys(WAIT_CATEGORIES, 0)

    for project, rows in project_rows.items():
        record = records[project]
        binding = boss_projects.get(project)
        for row in rows:
            task_id = str(row.get("task_id") or "")
            task = state.get("tasks", {}).get(task_id, {})
            runtime = runtimes.get(task_id, {})
            held = active_by_task.get(task_id, [])
            if held:
                for reservation in held:
                    processed_reservations.add(
                        str(reservation.get("reservation_id") or "")
                    )
                    _add_resources(record["held"], reservation.get("requirements"))
                    _add_resources(record["demand"], reservation.get("requirements"))
                if task_id:
                    record["holding_tasks"].append(task_id)
                if str(runtime.get("status") or "") in LIFECYCLE_PENDING_STATUSES:
                    record["waiting"] += 1
                    record["waiting_by_reason"]["quarantine"] += 1
                    total_waiting["quarantine"] += 1
                continue
            if row.get("accepted") or task.get("accepted"):
                continue
            runtime_status = runtime.get("status")
            if runtime_status and runtime_status not in (
                QUEUED_RUNTIME_STATUSES | OWNER_WAIT_STATES | LIFECYCLE_PENDING_STATUSES
            ):
                continue
            lab_details = _lab_blocker_details(task, inventory)
            category = _waiting_category(row, runtime, lab_details, binding)
            record["waiting"] += 1
            record["waiting_by_reason"][category] += 1
            total_waiting[category] += 1
            if category == "resource":
                _add_resources(record["demand"], task.get("requirements"))
                _add_resources(
                    record["eligible_waiting"], task.get("requirements")
                )

    for reservation in reservations:
        reservation_id = str(reservation.get("reservation_id") or "")
        if reservation_id in processed_reservations:
            continue
        project = str(reservation.get("project_id") or "")
        if project not in records:
            records[project] = {
                "project_id": project,
                "name": _safe_text(
                    (boss_projects.get(project) or {}).get("boss_id"),
                    80,
                )
                or "chưa đăng ký",
                "demand": _empty_resources(),
                "held": _empty_resources(),
                "eligible_waiting": _empty_resources(),
                "waiting": 0,
                "waiting_by_reason": dict.fromkeys(WAIT_CATEGORIES, 0),
                "holding_tasks": [],
                "actual_used": None,
            }
        record = records[project]
        _add_resources(record["held"], reservation.get("requirements"))
        _add_resources(record["demand"], reservation.get("requirements"))
        task_id = str(reservation.get("task_id") or "")
        if task_id:
            record["holding_tasks"].append(task_id)

    ordered = [
        records[project]
        for project in sorted(
            records,
            key=lambda value: (
                str(records[value]["name"]).casefold(),
                value.casefold(),
            ),
        )
    ]
    return ordered, total_waiting


def render_resource_dashboard(snapshot: Mapping[str, Any]) -> str:
    """Render one compact Owner-facing resource message of 10-15 lines."""

    summary = snapshot.get("summary", {})
    usage = summary.get("usage", {})
    measured = _safe_text(
        summary.get("measured_at_utc7") or "chưa xác định",
        80,
    )
    lines = [f"Tài nguyên lúc {measured}."]
    for key, label, factor, unit in (
        ("cpu", "CPU", 1.0, "lõi"),
        ("memory", "RAM", 1024.0, "GiB"),
        ("disk", "SSD", 1024.0, "GiB"),
    ):
        item = usage.get(key, {})
        used = item.get("used")
        total = item.get("total")
        committed = summary.get("held", {}).get(
            {"cpu": "cpu", "memory": "memory_mb", "disk": "disk_mb"}[key]
        )
        available = item.get("grant_headroom")

        def amount(value: Any) -> str:
            if value is None:
                return "chưa đo"
            return f"{float(value) / factor:.1f}"

        lines.append(
            f"{label}: thực dùng {amount(used)}/{amount(total)} {unit}; "
            f"cam kết {amount(committed)} {unit}; cấp mới {amount(available)} {unit}."
        )
    dimensions = summary.get("eligible_pool", {})
    lines.append(
        "Pool khả dụng: "
        + f"CPU {_number_text(dimensions.get('cpu'), 'lõi')}; "
        + f"RAM {_number_text(dimensions.get('memory_mb'), 'MiB')}; "
        + f"SSD {_number_text(dimensions.get('disk_mb'), 'MiB')}."
    )
    bosses = [
        item for item in summary.get("bosses", []) if isinstance(item, Mapping)
    ]
    for boss in bosses[:3]:
        lines.append(_safe_text(_boss_dashboard_lines(boss), 500))
    if len(bosses) > 3:
        remainder = {
            "name": f"khác {len(bosses) - 3}",
            "demand": _empty_resources(),
            "held": _empty_resources(),
            "waiting": 0,
            "waiting_by_reason": dict.fromkeys(WAIT_CATEGORIES, 0),
            "holding_tasks": [],
        }
        for boss in bosses[3:]:
            _add_resources(remainder["demand"], boss.get("demand"))
            _add_resources(remainder["held"], boss.get("held"))
            remainder["waiting"] += int(boss.get("waiting", 0) or 0)
            for category in WAIT_CATEGORIES:
                remainder["waiting_by_reason"][category] += int(
                    (boss.get("waiting_by_reason") or {}).get(category, 0) or 0
                )
        lines.append(_safe_text(_boss_dashboard_lines(remainder), 500))
    elif not bosses:
        lines.append("BOSS: không có nhu cầu hoặc chưa đăng ký.")
    waiting = summary.get("waiting_by_reason", {})
    lines.append(
        "Chờ: tài nguyên "
        f"{int(waiting.get('resource', 0) or 0)}; phụ thuộc "
        f"{int(waiting.get('dependency', 0) or 0)}; Owner "
        f"{int(waiting.get('owner', 0) or 0)}; quarantine "
        f"{int(waiting.get('quarantine', 0) or 0)}; legacy "
        f"{int(waiting.get('legacy', 0) or 0)}."
    )
    blockers = [
        item for item in summary.get("blockers", []) if isinstance(item, Mapping)
    ][:2]
    if blockers:
        for index, blocker in enumerate(blockers, 1):
            lines.append(
                _safe_text(
                    f"Vướng mắc {index}: " + str(blocker.get("reason") or "chưa rõ"),
                    240,
                )
            )
    else:
        lines.append("Vướng mắc: không có blocker đang hiện.")
    unknowns = [
        _safe_text(item, 120)
        for item in summary.get("unknowns", [])
        if _safe_text(item, 120)
    ]
    lines.append(
        "Chưa biết: "
        + ("; ".join(unknowns) if unknowns else "không có dữ liệu thiếu được khai báo")
        + "."
    )
    lines.append(
        f"Chi tiết: /workers /status; còn "
        f"{int(summary.get('remaining_waiting', 0) or 0)} task chờ không có blocker riêng."
    )
    return "\n".join(lines[:15])


def _measurement_text(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        return "chưa xác định"
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return "không hợp lệ"
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    local = parsed.astimezone(timezone(timedelta(hours=7)))
    return local.strftime("%d/%m %H:%M UTC+7")


def _metric_lines(accounting: Mapping[str, Any]) -> list[str]:
    labels = {
        "cpu": ("CPU", "lõi"),
        "memory_mb": ("RAM", "MiB"),
        "disk_mb": ("Đĩa workspace", "MiB"),
    }
    lines: list[str] = []
    for key, (label, unit) in labels.items():
        value = accounting["dimensions"][key]
        lines.append(
            f"{label}: tổng {_number_text(value['total'], unit)}; "
            f"thực dùng {_number_text(value['actual_used'], unit)}; "
            f"còn quan sát {_number_text(value['observed_headroom'], unit)}; "
            f"chừa Owner {_number_text(value['owner_reserve'], unit)}; "
            f"có thể cấp theo đo {_number_text(value['allocatable'], unit)}; "
            f"đã cam kết {_number_text(value['committed'], unit)}; "
            f"còn cấp mới {_number_text(value['available'], unit)}."
        )
    lines.append(
        "Lease: actual host aggregate được đo một lần cho root process, Worker "
        "và VM; commitment từ reservation được kiểm tra trên trục riêng."
    )
    pressure_state = accounting.get("memory_pressure_state")
    if (
        accounting.get("memory_pressure_source") == "macos_ordinal_level"
        and pressure_state
    ):
        lines.append(
            "Áp lực RAM: "
            + _safe_text(pressure_state, 60)
            + " (macOS ordinal category; không biểu diễn thành ratio 0)."
        )
    elif accounting.get("memory_pressure") is not None:
        lines.append(
            "Áp lực RAM: "
            + _number_text(accounting.get("memory_pressure"), "ratio")
            + (
                f" ({_safe_text(pressure_state, 60)})"
                if pressure_state
                else ""
            )
            + "."
        )
    elif pressure_state:
        lines.append("Áp lực RAM: " + _safe_text(pressure_state, 60) + ".")
    return lines


def _dimension_blocker_lines(
    diagnostics: Mapping[str, Any],
    resources: Mapping[str, Any],
) -> list[str]:
    labels = {"cpu": ("CPU", "lõi"), "memory_mb": ("RAM", "MiB"), "disk_mb": ("Đĩa", "MiB")}
    lines: list[str] = []
    for key, (label, unit) in labels.items():
        value = diagnostics["dimensions"][key]
        if value["deficit"] > 0:
            lines.append(
                f"{label}: cần {_number_text(value['requested'], unit)}, "
                f"có thể cấp {_number_text(value['available'], unit)}, "
                f"thiếu {_number_text(value['deficit'], unit)}; "
                f"cam kết hiện tại {_number_text(value['committed'], unit)}."
            )
        elif value["admission_unknown"] and value["requested"] > 0:
            lines.append(f"{label}: yêu cầu {_number_text(value['requested'], unit)} nhưng chưa đo được sức chứa.")
    if (
        resources.get("memory_pressure_source") == "macos_ordinal_level"
        and resources.get("memory_pressure_state")
    ):
        lines.append(
            "Áp lực RAM: "
            + _safe_text(resources.get("memory_pressure_state"), 60)
            + " (macOS ordinal category; không biểu diễn thành ratio 0)."
        )
    elif resources.get("memory_pressure") is not None:
        state = resources.get("memory_pressure_state")
        lines.append(
            "Áp lực RAM: "
            + _number_text(resources["memory_pressure"], "ratio")
            + (f" ({_safe_text(state)})" if state else "")
            + "."
        )
    if resources.get("measurement_stale"):
        lines.append(
            "FAIL-SAFE: số đo host đã cũ; admission không cấp mới dựa trên headroom đo cũ."
        )
    return lines


def _waiting_resource_lines(diagnostics: Mapping[str, Any]) -> list[str]:
    labels = {
        "cpu": ("CPU", "lõi"),
        "memory_mb": ("RAM", "MiB"),
        "disk_mb": ("Đĩa", "MiB"),
    }
    lines: list[str] = []
    dimensions = diagnostics.get("dimensions", {})
    if not isinstance(dimensions, Mapping):
        return lines
    for key, (label, unit) in labels.items():
        value = dimensions.get(key, {})
        if not isinstance(value, Mapping):
            continue
        lines.append(
            f"{label} demand: requested "
            f"{_number_text(value.get('requested'), unit)}; eligible "
            f"{_number_text(value.get('available'), unit)}; deficit "
            f"{_number_text(value.get('deficit'), unit)}; measured "
            f"{_number_text(value.get('observed_headroom'), unit)}; committed "
            f"{_number_text(value.get('committed'), unit)}."
        )
    return lines


def _holder_lines(diagnostics: Mapping[str, Any]) -> list[str]:
    result: list[str] = []
    for holder in diagnostics.get("holders", []):
        scope = ", ".join(_safe_text(item, 100) for item in holder.get("scope", []))
        dimensions = ", ".join(_safe_text(item, 40) for item in holder.get("dimensions", []))
        detail = [f"đang giữ {holder.get('state', 'unknown')}"]
        if dimensions:
            detail.append(f"chiều {dimensions}")
        if scope:
            detail.append(f"scope {scope}")
        result.append(
            f"Holder: task {_safe_text(holder.get('task_id'), 100)} / "
            f"project {_safe_text(holder.get('project_id'), 100)}; "
            + "; ".join(detail)
            + "."
        )
    return result


def _lab_blocker_details(
    task: Mapping[str, Any],
    inventory: Mapping[str, Any],
) -> list[dict[str, Any]]:
    if not inventory:
        return (
            [
                {
                    "kind": "lab",
                    "environment": "Lab",
                    "status": "inventory chưa có hoặc không đọc được",
                }
            ]
            if task.get("lab_request") or task.get("lab_environment")
            else []
        )
    environments = {
        str(item.get("id")): item
        for item in inventory.get("environments", [])
        if isinstance(item, dict)
    }
    active = lab.active_reservations(dict(inventory))
    by_environment: dict[str, list[dict[str, Any]]] = {}
    for reservation in active:
        by_environment.setdefault(str(reservation.get("environment_id")), []).append(
            reservation
        )

    environment_id = str(task.get("lab_environment") or "")
    if not environment_id:
        for claim in task.get("shared_resources", []):
            if isinstance(claim, str) and claim.startswith("lab:environment:"):
                environment_id = claim.removeprefix("lab:environment:")
                break
    candidates: list[dict[str, Any]] = []
    request = task.get("lab_request")
    if not environment_id and not request:
        return []
    if environment_id in environments:
        candidates = [environments[environment_id]]
    elif isinstance(request, Mapping):
        try:
            candidates = lab.select_environments(
                dict(inventory),
                platform_name=request.get("platform"),
                architecture=request.get("arch"),
                capabilities=request.get("capabilities", []),
                verified_only=bool(request.get("verified_only", False)),
                include_busy=True,
            )
        except (KeyError, TypeError, ValueError, lab.LabError):
            candidates = []

    if not candidates:
        return [
            {
                "kind": "lab",
                "environment": "Lab",
                "status": "không có môi trường khớp yêu cầu",
            }
        ]
    details: list[dict[str, Any]] = []
    for environment in candidates[:3]:
        identifier = str(environment["id"])
        reservations = by_environment.get(identifier, [])
        name = _safe_text(environment.get("name"), 100)
        if reservations:
            for reservation in reservations:
                details.append(
                    {
                        "kind": "lab",
                        "environment": name,
                        "environment_id": identifier,
                        "reservation_id": _safe_text(
                            reservation.get("reservation_id"), 80
                        ),
                        "owner": _safe_text(reservation.get("owner"), 80),
                        "status": "BUSY",
                    }
                )
        elif environment.get("status") not in {
            "AVAILABLE_VERIFIED",
            "AVAILABLE_UNTESTED",
        }:
            details.append(
                {
                    "kind": "lab",
                    "environment": name,
                    "status": _safe_text(environment.get("status"), 60),
                }
            )
    return details


def _lab_blockers(
    task: Mapping[str, Any],
    inventory: Mapping[str, Any],
) -> list[str]:
    lines: list[str] = []
    for detail in _lab_blocker_details(task, inventory):
        environment = detail.get("environment") or "Lab"
        status = detail.get("status") or "không khả dụng"
        if status == "BUSY":
            lines.append(
                f"Lab: {environment} đang BUSY bởi reservation "
                f"{detail.get('reservation_id')} ({detail.get('owner')}). "
                "Đây là legacy inventory lock; inventory không chứng minh mức sử dụng sống."
            )
        else:
            lines.append(f"Lab: {environment} có trạng thái {status}.")
    return lines


def _deficit_text(diagnostics: Mapping[str, Any]) -> str:
    labels = {"cpu": ("CPU", "lõi"), "memory_mb": ("RAM", "MiB"), "disk_mb": ("SSD", "MiB")}
    parts: list[str] = []
    for key in ("memory_mb", "disk_mb", "cpu"):
        value = diagnostics.get("dimensions", {}).get(key, {})
        if not isinstance(value, Mapping):
            continue
        deficit = value.get("deficit")
        label, unit = labels[key]
        if isinstance(deficit, (int, float)) and not isinstance(deficit, bool) and deficit > 0:
            parts.append(f"thiếu {label} {_number_text(deficit, unit)}")
        elif value.get("admission_unknown") and float(value.get("requested", 0) or 0) > 0:
            parts.append(f"chưa đo {label}")
    return ", ".join(parts)


def _waiting_blocker(
    project_id: str,
    task_id: str,
    diagnostics: Mapping[str, Any],
    lab_details: list[Mapping[str, Any]],
    runtime: Mapping[str, Any],
) -> dict[str, Any] | None:
    if lab_details:
        detail = lab_details[0]
        status = detail.get("status") or "không khả dụng"
        if status == "BUSY":
            reason = (
                f"{detail.get('environment')} đang giữ bởi "
                f"{detail.get('owner') or detail.get('reservation_id')}"
            )
        else:
            reason = f"{detail.get('environment')} {status}"
        return {
            "project_id": project_id,
            "task_id": task_id,
            "kind": "lab",
            "priority": (
                0 if status == "BUSY" and str(detail.get("environment_id", "")).startswith("docker-")
                else 1 if status == "BUSY"
                else 5
            ),
            "reason": _safe_text(reason, 140),
        }
    holders = diagnostics.get("holders", [])
    if holders:
        holder = holders[0]
        dimensions = holder.get("dimensions", [])
        labels = {"cpu": "CPU", "memory_mb": "RAM", "disk_mb": "SSD"}
        held = ", ".join(labels.get(str(item), _safe_text(item, 20)) for item in dimensions)
        reason = f"chờ {_safe_text(holder.get('task_id'), 80)} nhả {held or 'tài nguyên'}"
        return {
            "project_id": project_id,
            "task_id": task_id,
            "kind": "holder",
            "reason": _safe_text(reason, 140),
        }
    deficits = _deficit_text(diagnostics)
    if deficits:
        return {
            "project_id": project_id,
            "task_id": task_id,
            "kind": "resource",
            "reason": _safe_text(deficits, 140),
        }
    reasons = runtime.get("queue_reason")
    if isinstance(reasons, str) and reasons.strip():
        return {
            "project_id": project_id,
            "task_id": task_id,
            "kind": "runtime",
            "reason": _safe_text(reasons, 140),
        }
    runtime_state = runtime.get("status") or runtime.get("scheduler_state")
    if runtime_state:
        return {
            "project_id": project_id,
            "task_id": task_id,
            "kind": "runtime",
            "reason": _safe_text(f"runtime {runtime_state}", 140),
        }
    return None


def _lease_lines(
    task_id: str,
    reservations: list[Mapping[str, Any]],
    accounting: Mapping[str, Any],
) -> list[str]:
    lines = [
        f"Lease của task: {(item.get('lease_state') or item.get('state') or 'unknown')}."
        for item in reservations
    ]
    providers = _provider_slot_counts(reservations)
    if providers:
        lines.append(
            "API slot reservation: " + ", ".join(
                f"{provider}={count}"
                for provider, count in sorted(providers.items())
            )
            + "; quota tài khoản/provider: chưa hỗ trợ đo, trạng thái unknown."
        )
    for key, label in (("cpu", "CPU"), ("memory_mb", "RAM"), ("disk_mb", "Đĩa")):
        value = accounting["dimensions"][key]
        lines.append(
            f"{label} đã cấp cho {task_id}: {_number_text(value['requested'], value['unit'])}; "
            f"headroom còn {_number_text(value['available'], value['unit'])}."
        )
    return lines


def _provider_slot_counts(
    reservations: list[Mapping[str, Any]],
) -> dict[str, int]:
    counts: dict[str, int] = {}
    for reservation in reservations:
        provider = _safe_text(reservation.get("provider"), 80)
        if not provider:
            provider = "unknown"
        counts[provider] = counts.get(provider, 0) + 1
    return counts


def _api_slot_lines(reservations: list[Mapping[str, Any]]) -> list[str]:
    active_slots = [row for row in reservations if not row.get("provider_slot_release")]
    providers = _provider_slot_counts(active_slots)
    return [
        f"API slots: {len(active_slots)} reservation đang dùng"
        + (
            " theo provider "
            + ", ".join(
                f"{provider}={count}"
                for provider, count in sorted(providers.items())
            )
            if providers
            else ""
        )
        + "; quota tài khoản/provider chưa hỗ trợ nên unknown. "
        "Đây là API slot reservation, không phải quota telemetry."
    ]


def _lock_details(
    reservations: list[Mapping[str, Any]],
    inventory: Mapping[str, Any],
) -> list[dict[str, Any]]:
    details: list[dict[str, Any]] = []
    for reservation in reservations:
        exclusive = [
            name
            for name, mode in claims(reservation).items()
            if mode == "EXCLUSIVE"
        ]
        if exclusive:
            details.append(
                {
                    "kind": "admission",
                    "project_id": str(reservation.get("project_id") or ""),
                    "task_id": _safe_text(reservation.get("task_id"), 100),
                    "scope": [
                        _safe_text(item, 120) for item in exclusive[:8]
                    ],
                }
            )
    environments = {
        str(item.get("id")): item
        for item in inventory.get("environments", [])
        if isinstance(item, dict)
    }
    for reservation in lab.active_reservations(dict(inventory)) if inventory else []:
        environment = environments.get(str(reservation.get("environment_id")), {})
        details.append(
            {
                "kind": "lab",
                "environment": _safe_text(
                    environment.get("name") or reservation.get("environment_id"),
                    100,
                ),
                "reservation_id": _safe_text(
                    reservation.get("reservation_id"), 80
                ),
                "owner": _safe_text(reservation.get("owner"), 80),
            }
        )
    return details


def _lock_lines(
    reservations: list[Mapping[str, Any]],
    inventory: Mapping[str, Any],
) -> list[str]:
    lines: list[str] = []
    for detail in _lock_details(reservations, inventory):
        if detail["kind"] == "admission":
            lines.append(
                f"Admission {detail['task_id']}: "
                + ", ".join(detail["scope"])
            )
        else:
            lines.append(
                f"Lab {detail['environment']}: "
                f"{detail['reservation_id']} ({detail['owner']})"
            )
    return lines


def resource_dashboard(
    root: Path,
    *,
    resource_provider: Callable[[], Mapping[str, Any]] | None = None,
    inventory: Mapping[str, Any] | None = None,
    clock: Callable[[], float] = time.time,
    max_age_seconds: float = 15,
) -> dict[str, Any]:
    """Return the fixed, sanitized Telegram Worker dashboard contract."""

    root = Path(root).expanduser().resolve(strict=False)
    if resource_provider is None:
        store = AdmissionStore(root, clock=clock)
    else:
        store = AdmissionStore(
            root,
            clock=clock,
            resource_provider=resource_provider,
        )
    resources = store._resource_snapshot()
    age = _measurement_age_seconds(resources.get("measured_at"), float(clock()))
    if age is not None and age > max_age_seconds:
        resources["measurement_stale"] = True
        resources["unknowns"] = list(dict.fromkeys(
            [*resources.get("unknowns", []), "stale host measurement"]
        ))
    inventory_data = _read_inventory(root, inventory)
    boss_projects = _boss_projects(root)

    with store._locked():
        state = store._read_state()
        rows = [
            store._public_task_status(
                state,
                task_id,
                resources=resources,
            )
            for task_id in state.get("order", [])
            if task_id in state.get("tasks", {})
        ]
        reservations = store._active_reservations(state)

    accounting = store._resource_accounting(state, resources)
    metrics = _metric_lines(accounting)
    metrics.extend(
        "Chưa biết: " + _safe_text(item)
        for item in resources.get("unknowns", [])
    )
    metrics.extend(_api_slot_lines(reservations))
    projects: dict[str, dict[str, list[Any]]] = {}
    project_rows: dict[str, list[dict[str, Any]]] = {}
    runtimes: dict[str, dict[str, Any]] = {}
    blockers: list[dict[str, Any]] = []
    waiting_blocker_keys: set[str] = set()
    for project in boss_projects:
        project_rows.setdefault(project, [])
    for row in rows:
        project_rows.setdefault(str(row["project_id"]), []).append(row)

    for project, project_tasks in project_rows.items():
        entries = {"allocated": [], "active": [], "waiting": []}
        binding = boss_projects.get(project)
        if binding:
            entries["allocated"].append(
                "BOSS: "
                f"{_safe_text(binding.get('boss_id'), 100)}; "
                f"trạng thái {_safe_text(binding.get('status'), 40)}."
            )
        else:
            entries["allocated"].append("BOSS: chưa có binding trong room registry.")
        for row in project_tasks:
            task = state["tasks"][row["task_id"]]
            task_id = str(row["task_id"])
            runtime = runtimes[task_id] = _runtime(root, task_id)
            lifecycle_lines = _lifecycle_lines(runtime)
            task_reservations = [
                reservation
                for reservation in reservations
                if reservation.get("task_id") == row["task_id"]
            ]
            if task_reservations and lifecycle_lines:
                blockers.append(
                    {
                        "project_id": str(row["project_id"]),
                        "task_id": task_id,
                        "kind": "lifecycle",
                        "reason": _safe_text(
                            runtime.get("release_blocked") or runtime.get("status"),
                            140,
                        ),
                    }
                )
            if task_reservations:
                diagnostics = store._resource_diagnostics(state, task, resources)
                active_lines = list(lifecycle_lines)
                active_lines.extend(
                    _lease_lines(task_id, task_reservations, diagnostics)
                )
                entries["active"].append(
                    {"task_id": task_id, "lines": active_lines, "running": not lifecycle_lines}
                )
                for reservation in task_reservations:
                    requirements = reservation.get("requirements", {})
                    entries["allocated"].append(
                        f"{row['task_id']}: "
                        f"CPU {_number_text(requirements.get('cpu'), 'lõi')}, "
                        f"RAM {_number_text(requirements.get('memory_mb'), 'MiB')}, "
                        f"đĩa {_number_text(requirements.get('disk_mb'), 'MiB')}; "
                        f"lease {_safe_text(reservation.get('lease_state') or reservation.get('state'))}"
                    )
                continue
            lab_details = _lab_blocker_details(task, inventory_data)
            lab_blockers = _lab_blockers(task, inventory_data)
            runtime_waiting = _runtime_is_waiting(runtime)
            owner_waiting = _runtime_is_owner_wait(runtime) or (
                boss_projects.get(project) is not None
                and str(
                    (boss_projects.get(project) or {}).get("status") or ""
                ).upper()
                == "PAUSED"
            )
            if (
                not row.get("accepted")
                and (
                    row["block_reasons"] or lab_blockers or runtime_waiting
                    or owner_waiting
                    or (not runtime.get("status") and row.get("status") == "ready")
                )
            ):
                diagnostics = store._resource_diagnostics(state, task, resources)
                lines = _waiting_resource_lines(diagnostics)
                lines.extend(_dimension_blocker_lines(diagnostics, resources))
                lines.extend(_holder_lines(diagnostics))
                lines.extend(
                    "Admission: " + _safe_text(reason)
                    for reason in row.get("block_reasons", [])
                )
                lines.append(
                    "Admission state: "
                    f"status={_safe_text(row.get('status'), 60)}; "
                    f"scheduler={_safe_text(row.get('scheduler_state'), 60)}."
                )
                lines.extend(_runtime_state_lines(runtime))
                lines.extend(lab_blockers)
                lines.extend(_capacity_guard_lines(root, task_id))
                entries["waiting"].append(
                    {
                        "task_id": task_id,
                        "lines": list(dict.fromkeys(lines)),
                    }
                )
                blocker = _waiting_blocker(
                    str(row["project_id"]),
                    task_id,
                    diagnostics,
                    lab_details,
                    runtime,
                )
                if blocker is not None:
                    blocker["wait_category"] = _waiting_category(
                        row,
                        runtime,
                        lab_details,
                        boss_projects.get(project),
                    )
                    blockers.append(blocker)
                    waiting_blocker_keys.add(task_id)
        projects[_safe_text(project, 120)] = entries

    boss_metadata, waiting_by_reason = _aggregate_boss_metadata(
        root,
        state=state,
        project_rows=project_rows,
        boss_projects=boss_projects,
        reservations=reservations,
        runtimes=runtimes,
        inventory=inventory_data,
    )
    rank = {"holder": 2, "resource": 3, "lifecycle": 4, "lab": 5, "runtime": 6}
    blockers.sort(
        key=lambda item: (
            item.get("priority", rank.get(str(item.get("kind")), 9)),
            str(item.get("project_id", "")).casefold(),
            str(item.get("task_id", "")).casefold(),
        )
    )
    waiting_count = sum(int(item.get("waiting", 0) or 0) for item in boss_metadata)
    running_count = sum(
        sum(item["running"] for item in entries["active"]) for entries in projects.values()
    )
    lock_details = _lock_details(reservations, inventory_data)
    lock_lines = _lock_lines(reservations, inventory_data)
    dimensions = accounting["dimensions"]
    eligible_pool = {
        key: dimensions[key]["available"]
        for key in ("cpu", "memory_mb", "disk_mb")
    }
    demand_totals = _empty_resources()
    held_totals = _empty_resources()
    for boss in boss_metadata:
        _add_resources(demand_totals, boss.get("demand"))
        _add_resources(held_totals, boss.get("held"))
    unknowns = list(dict.fromkeys(
        [
            *(
                "số đo host đã cũ"
                if item == "stale host measurement"
                else _safe_text(item)
                for item in resources.get("unknowns", [])
            ),
            "thực dùng theo từng BOSS chưa được quy thuộc",
            "quota provider chưa có telemetry",
            "GPU chưa được đo trong dashboard",
        ]
    ))
    summary = {
        "measured_at_utc7": _measurement_text(resources.get("measured_at")),
        "usage": {
            "cpu": {
                "used": dimensions["cpu"]["actual_used"],
                "total": dimensions["cpu"]["total"],
                "committed": dimensions["cpu"]["committed"],
                "grant_headroom": dimensions["cpu"]["available"],
                "unit": "cores",
            },
            "memory": {
                "used": dimensions["memory_mb"]["actual_used"],
                "total": dimensions["memory_mb"]["total"],
                "available": dimensions["memory_mb"]["observed_headroom"],
                "free": resources.get("memory_free_mb"),
                "speculative": resources.get("memory_speculative_mb"),
                "inactive": resources.get("memory_inactive_mb"),
                "reclaimable": resources.get("memory_reclaimable_mb"),
                "active": resources.get("memory_active_mb"),
                "wired": resources.get("memory_wired_mb"),
                "compressor": resources.get("memory_compressor_mb"),
                "nonreclaimable": resources.get("memory_nonreclaimable_mb"),
                "grant_headroom": dimensions["memory_mb"]["available"],
                "pressure": accounting.get("memory_pressure_state")
                or accounting.get("memory_pressure"),
                "unit": "MiB",
            },
            "disk": {
                "used": dimensions["disk_mb"]["actual_used"],
                "total": dimensions["disk_mb"]["total"],
                "free": resources.get("disk_free_mb"),
                "grant_headroom": dimensions["disk_mb"]["available"],
                "unit": "MiB",
            },
        },
        "demand": demand_totals,
        "held": held_totals,
        "eligible_pool": eligible_pool,
        "bosses": boss_metadata,
        "waiting_by_reason": waiting_by_reason,
        "unknowns": unknowns,
        "counts": {
            "projects": len(projects),
            "running": running_count,
            "waiting": waiting_count,
            "locks": len(lock_lines),
        },
        "blockers": blockers[:2],
        "remaining_waiting": max(0, waiting_count - min(2, len(blockers))),
        "lock_entries": lock_details,
        "detail_commands": ["/workers", "/status"],
    }
    return {
        "measured_at": resources.get("measured_at"),
        "metrics": list(dict.fromkeys(_safe_text(line, 800) for line in metrics)),
        "projects": projects,
        "locks": list(dict.fromkeys(_safe_text(line, 240) for line in lock_lines)),
        "summary": summary,
    }
