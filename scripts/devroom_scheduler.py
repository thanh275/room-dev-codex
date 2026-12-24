#!/usr/bin/env python3
"""One durable admission coordinator per Dev Room."""

from __future__ import annotations

import argparse
import fcntl
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
import time

from devroom_admission import demand_fairness_key, resource_snapshot_scope
from devroom_boss import BossRegistry, event_id, identifier
from devroom_events import EventError, _atomic_write_json, _read_json


def policy(root):
    return _read_json(root / "config/room.json", {}).get("scheduler", {})


def enabled(root):
    return policy(root).get("enabled") is True


def _receipt(root):
    return root / "runtime/boss/scheduler.json"


def running(root):
    registry = BossRegistry(root)
    try:
        with registry.lock("scheduler-run", nonblocking=True):
            return False
    except EventError:
        return True


def start(root):
    if not enabled(root):
        return
    registry = BossRegistry(root)
    with registry.lock("scheduler-start"):
        if running(root):
            return
        from devroom import SECRET_ENV_NAMES

        script = root / "scripts/devroom_scheduler.py"
        venv = root / "runtime/tools/bootstrap-venv/bin/python"
        interpreter = str(venv) if venv.is_file() else sys.executable
        environment = {key: value for key, value in os.environ.items()
                       if key not in SECRET_ENV_NAMES | {"CODEX_HOME", "CODEX_THREAD_ID"}}
        child = subprocess.Popen(
            [interpreter, str(script), "run"], cwd=root, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
            env=environment,
        )
        deadline = time.monotonic() + 5
        while child.poll() is None and time.monotonic() < deadline:
            if running(root) and _read_json(_receipt(root), {}).get("pid") == child.pid:
                return
            time.sleep(0.05)
        raise EventError("Room scheduler did not publish a startup receipt")


def _inline_watch_active(root, project=None):
    # A watch process loaded before rollout can finish its lease in place.
    location = (root / "PROJECTS" / project / "events") if project else root / "tasks/runtime"
    if project and _read_json(location / "active_wait.json", {}).get("background_scheduler"):
        return False
    try:
        with (location / "listener.lock").open("rb") as handle:
            fcntl.flock(handle, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    except FileNotFoundError:
        pass
    return False


def _task_paths(root, task_id):
    task_dir = root / "tasks" / task_id
    return task_dir / "task.json", task_dir / "runtime.json"


def task_state(root, row, binding=None, event_type=None):
    if row["accepted"]:
        return "COMPLETED", ""
    if binding and binding["status"] == "PAUSED":
        return "PAUSED", ""
    if event_type in {"BLOCKED", "NEEDS_INPUT", "READY_FOR_REVIEW", "FAILED"}:
        return event_type, ""
    runtime = _read_json(_task_paths(root, row["task_id"])[1], {})
    if runtime.get("attempt") == row["attempt"]:
        if runtime.get("status") in {"BLOCKED", "NEEDS_INPUT", "FAILED", "STOPPED", "READY_FOR_REVIEW"}:
            return runtime["status"], ""
        if runtime.get("scheduler_state"):
            return runtime["scheduler_state"], runtime.get("queue_reason", "")
    return row["scheduler_state"], ", ".join(row.get("block_reasons", []))


def _blocked_event(ctl, root, row, runtime, reason=None):
    inbox = ctl._event_inbox(root)
    reason = reason or runtime["queue_reason"]
    inbox.enqueue(inbox.make_event(
        "ADMISSION_BLOCKED", task_id=row["task_id"], attempt=row["attempt"],
        worker_id=runtime["worker_id"], thread_id="", turn_id="",
        summary=reason, identity_key=hashlib.sha256(reason.encode()).hexdigest(),
    ))


def _schedulable(row, runtime, packet, path):
    return (
        not row["accepted"] and not row["reservation_ids"]
        and not packet.with_name("acceptance.json").is_file()
        and (not runtime or (
            runtime.get("attempt") == row["attempt"]
            and runtime.get("status") in {"QUEUED", "ADMISSION_RETRY"}
        ) or (
            row.get("retry_runtime_sha256")
            and hashlib.sha256(path.read_bytes()).hexdigest() == row["retry_runtime_sha256"]
        ))
    )


def _display_reason(reason):
    for prefix, friendly in (
        ("insufficient live CPU", "CPU"),
        ("insufficient live memory", "RAM"),
        ("live CPU headroom is unmeasured", "CPU chưa đo được"),
        ("live memory headroom is unmeasured", "RAM chưa đo được"),
        ("live disk headroom is unmeasured", "dung lượng đĩa chưa đo được"),
        ("live memory pressure", "áp lực RAM"),
        ("insufficient live disk", "dung lượng đĩa"),
        ("no key inventory", "credential API"),
        ("no valid key", "slot API hoặc cooldown"),
        ("resource lab:environment:docker-", "Docker Desktop hoặc tài nguyên Docker"),
        ("resource lab:reservation:", "môi trường lab"),
        ("resource host:port:", "port " + reason.removeprefix("resource host:port:").split()[0]
         if reason.startswith("resource host:port:") else ""),
        ("cwd is active", "worktree"),
        ("relative write scope", "phạm vi ghi"),
        ("write", "phạm vi ghi"),
        ("output", "thư mục kết quả"),
    ):
        if reason.startswith(prefix):
            return friendly
    if reason.startswith(("lab resource ", "resource ")):
        return reason.split()[2 if reason.startswith("lab ") else 1]
    return reason[:180]


_NOTICE_PATH = re.compile(r"(?<!\w)/(?:[^\s,;:<>]+)")


def _safe_notice(value):
    text = _NOTICE_PATH.sub("[đường-dẫn-riêng]", str(value or ""))
    return " ".join(text.replace("<", "").replace(">", "").split())[:500]


def _diagnostic_notice_reason(reasons, diagnostics, capacity_guard=None):
    values = []
    labels = {"cpu": "CPU", "memory_mb": "RAM", "disk_mb": "disk"}
    for key, label in labels.items():
        dimension = (diagnostics.get("dimensions") or {}).get(key) or {}
        requested = dimension.get("requested")
        deficit = dimension.get("deficit")
        if (deficit is not None and float(deficit) > 0) or (
            dimension.get("admission_unknown")
            and requested is not None
            and float(requested) > 0
        ):
            values.append(
                f"{label}: requested={requested}; "
                f"eligible={dimension.get('available')}; "
                f"deficit={deficit}; measured={dimension.get('observed_headroom')}; "
                f"committed={dimension.get('committed')}"
            )
    for holder in diagnostics.get("holders", [])[:6]:
        scope = ",".join(_safe_notice(item) for item in holder.get("scope", [])) or "none"
        values.append(
            f"holder={_safe_notice(holder.get('task_id'))}/"
            f"{_safe_notice(holder.get('project_id'))}; "
            f"lease={_safe_notice(holder.get('state'))}; scope={scope}"
        )
    if capacity_guard:
        protected = _safe_notice(capacity_guard.get("older_task_id"))
        for key, value in (capacity_guard.get("dimensions") or {}).items():
            values.append(
                f"protecting_older={protected}; dimension={key}; "
                f"requested={value.get('requested')}; "
                f"eligible={value.get('eligible')}; "
                f"live_committed={value.get('live_committed')}"
            )
    capacity_prefixes = (
        "insufficient live CPU",
        "insufficient live memory",
        "insufficient live disk",
        "live CPU headroom is unmeasured",
        "live memory headroom is unmeasured",
        "live disk headroom is unmeasured",
        "live memory pressure",
    )
    for reason in reasons:
        if reason.startswith(capacity_prefixes):
            continue
        text = _safe_notice(_display_reason(reason))
        if text:
            values.append(text)
    if not values:
        values = [
            _safe_notice(_display_reason(value))
            for value in reasons
        ]
    return "; ".join(dict.fromkeys(values))[:1000]


def _notice(
    registry,
    binding,
    row,
    state,
    reasons=(),
    diagnostics=None,
    capacity_guard=None,
):
    if not binding:
        return
    task_id = row["task_id"]
    if state == "WAITING_POLICY":
        return
    reason = (
        _diagnostic_notice_reason(reasons, diagnostics, capacity_guard)
        if state == "WAITING_RESOURCE" and (diagnostics or capacity_guard)
        else ", ".join(
            dict.fromkeys(_safe_notice(_display_reason(value)) for value in reasons)
        )
    )
    text = {
        "WAITING_RESOURCE": "Scheduler sẽ tự xét lại khi có tài nguyên. Bạn không cần thao tác.",
        "WAITING_DEPENDENCY": "Scheduler sẽ xét lại sau khi task phụ thuộc được nghiệm thu.",
        "TASK_STARTED": "Worker đã bắt đầu thực hiện task.",
        "BLOCKED": "BOSS cần kiểm tra trở ngại kỹ thuật của task.",
    }[state]
    registry.notice(
        binding, state, text, reason=reason[:1000],
        key=event_id("scheduler", task_id, str(row["attempt"])),
        task_id=task_id, once=True,
    )


_DISPATCH_FAILURES = {
    "PACKET_VALIDATION": ("Kiểm tra packet", "Đối chiếu schema, checkpoint và digest đã đăng ký."),
    "ADMISSION": ("Admission", "Kiểm tra điều kiện cấp tài nguyên và biên nhận."),
    "LAUNCHER_STARTUP": ("Khởi động launcher", "Kiểm tra preflight, CLI và profile của đúng attempt."),
    "APP_SERVER_STARTUP": ("Khởi động App Server", "Kiểm tra tiến trình và log cục bộ của attempt."),
    "SOCKET_CONNECTION": ("Kết nối socket hoặc thread", "Đối chiếu socket, tiến trình và thread của attempt."),
    "THREAD_INITIALIZATION": ("Chuẩn bị thread", "Kiểm tra biên nhận khởi tạo của thread."),
    "TERMINAL_ATTACH": ("Kết nối Terminal/TUI", "Đối chiếu tiêu đề, TTY và biên nhận launcher."),
    "MODEL_AUTHENTICATION": ("Xác thực model", "Kiểm tra trạng thái xác thực qua route của provider."),
    "PROVIDER_FAILURE": ("Phản hồi từ provider", "Đối chiếu phân loại lỗi và cooldown trước khi thử lại."),
    "TURN_DISPATCH": ("Gửi lượt cho Worker", "Đối soát turn trên đúng thread trước khi gửi lại."),
}


def _dispatch_failure_notices(registry, failures):
    groups = {}
    for failure in failures:
        project = failure.get("project_id")
        stage = failure.get("stage")
        if project and stage in _DISPATCH_FAILURES:
            task = (failure["task_id"], failure["attempt"])
            groups.setdefault((project, stage), set()).add(task)
    for (project, stage), entries in groups.items():
        tasks = sorted(entries)
        label, action = _DISPATCH_FAILURES[stage]
        with registry.lock(f"project-{project}", exclusive=False):
            binding = registry.snapshot().get(project)
            if not binding:
                continue
            for start in range(0, len(tasks), 12):
                batch = tasks[start:start + 12]
                identities = [f"{task} #{attempt}" for task, attempt in batch]
                registry.notice(
                    binding, "BLOCKED",
                    f"{label} · " + ", ".join(identities),
                    key=event_id("scheduler-dispatch-failure", stage, *identities),
                    remaining=action,
                    task_id=batch[0][0] if len(batch) == 1 else None,
                    once=True,
                )


def _publish_started(ctl, root, registry, binding, row, runtime):
    if (not runtime.get("scheduler_launch") or not runtime.get("turn_id")
            or not runtime.get("thread_id") or runtime.get("attempt") != row["attempt"]):
        return
    inbox = ctl._event_inbox(root)
    event = inbox.make_event(
        "TASK_STARTED", task_id=row["task_id"], attempt=row["attempt"],
        worker_id=runtime["worker_id"], thread_id=runtime["thread_id"], turn_id=runtime["turn_id"],
        summary="Worker đã bắt đầu thực hiện task.",
    )
    inbox.enqueue(event)
    _notice(registry, binding, row, "TASK_STARTED")


def _registered_epoch(row):
    try:
        return datetime.fromisoformat(
            str(row.get("registered_at")).replace("Z", "+00:00")
        ).timestamp()
    except (TypeError, ValueError):
        return float("inf")


def _order(
    rows,
    grants,
    reservations=None,
    capacities=None,
    *,
    resources=None,
    all_tasks=None,
    demand_ids=None,
    order=None,
    queue_cursor=0,
    now=None,
    fair_wait_seconds=30.0,
):
    """Rank with the same demand-aware max-min key used by admission."""

    unique_rows = {}
    for row in rows:
        unique_rows.setdefault(row["task_id"], row)
    values = list(unique_rows.values())
    if demand_ids is None:
        has_status = any("status" in row for row in values)
        demand_ids = [
            row["task_id"] for row in values
            if not has_status or row.get("status") == "ready"
        ]
    demand_ids = [
        task_id for task_id in demand_ids
        if task_id in unique_rows
    ]
    canonical_order = list(order or unique_rows)
    task_universe = all_tasks or unique_rows
    fairness = demand_fairness_key(
        task_universe,
        demand_ids,
        resources or {},
        reservations=reservations or {},
        capacities=capacities or {},
        grants=grants,
        order=canonical_order,
        queue_cursor=queue_cursor,
        now=now,
        fair_wait_seconds=fair_wait_seconds,
    )
    positions = {
        task_id: index for index, task_id in enumerate(canonical_order)
    }
    project_positions = {}
    fallback = {}
    for task_id in canonical_order:
        row = unique_rows.get(task_id)
        if row is None:
            continue
        project = str(row.get("project_id", ""))
        rank = project_positions.get(project, 0)
        project_positions[project] = rank + 1
        position = positions[task_id]
        fallback[task_id] = (
            2.0,
            0.0,
            float(grants.get(project, 0) or 0),
            _registered_epoch(row),
            float(position),
            float(rank),
            float(position),
        )
    return sorted(
        values,
        key=lambda row: (
            fairness.get(row["task_id"], fallback.get(row["task_id"])),
            row["task_id"],
        ),
    )


def _capacity_hold(
    store,
    snapshot,
    rows,
    reservations,
    runtimes,
    age,
    keys=None,
    key_mapping=None,
    key_cooldowns=None,
):
    guard_rows = [
        row for row in rows
        if runtimes.get(row["task_id"], {}).get("scheduler_state") != "BLOCKED"
    ]
    state = {
        "tasks": {row["task_id"]: row for row in guard_rows},
        "order": [row["task_id"] for row in guard_rows],
        "reservations": reservations,
        "project_grants": {},
        "key_mapping": key_mapping or {},
        "key_cooldowns": key_cooldowns or {},
        "queue_cursor": 0,
    }

    def protection(candidate):
        return store._capacity_guard_info(
            state,
            candidate["task_id"],
            snapshot,
            fair_wait=age,
            keys=keys,
        )

    protection.guard_state = state
    return protection


def _age_guard_rows(root, rows, task_id_re, allowed_projects=None):
    guard_rows = []
    runtimes = {}
    for row in rows:
        if not task_id_re.fullmatch(row["task_id"]):
            continue
        if (
            allowed_projects is not None
            and row["project_id"] not in allowed_projects
        ):
            continue
        if row.get("scheduler_state") in {
            "WAITING_POLICY_HOLD", "WAITING_POLICY"
        }:
            continue
        packet, runtime_path = _task_paths(root, row["task_id"])
        runtime = _read_json(runtime_path, {})
        if _schedulable(row, runtime, packet, runtime_path):
            guard_rows.append(row)
            runtimes[row["task_id"]] = runtime
    return guard_rows, runtimes


def dispatch_ready(ctl, root):
    """Read the registered queue, launch eligible tasks and keep waiting reasons durable."""
    registry = BossRegistry(root)
    with registry.lock("scheduler-dispatch"):
        return _dispatch_ready(ctl, root, registry)


def _dispatch_ready(ctl, root, registry):
    bindings = registry.snapshot()
    inline_projects = {project for project in bindings if _inline_watch_active(root, project)}
    unbound_inline = _inline_watch_active(root)
    store = ctl.AdmissionStore(root)
    result = {"results": [], "skipped": [], "failures": []}
    try:
        keys = ctl._admission_keys(root)
    except ctl.RoomError:
        keys = []
    snapshot = store._resource_snapshot()
    fair_wait = float(policy(root).get("fair_wait_seconds", 30))

    with resource_snapshot_scope(snapshot):
        queue = store.read_queue(keys=keys, resources=snapshot)
        rows = []
        for row in queue["tasks"]:
            task_id = row["task_id"]
            if not ctl.TASK_ID_RE.fullmatch(task_id):
                continue
            binding = bindings.get(row["project_id"])
            if (row["project_id"] in inline_projects
                    or (not binding and unbound_inline)
                    or (binding and registry.admission_paused(binding))):
                continue
            if row["accepted"]:
                continue
            if row["scheduler_state"] == "WAITING_POLICY_HOLD":
                continue
            packet, path = _task_paths(root, task_id)
            runtime = _read_json(path, {})
            if row["reservation_ids"]:
                _publish_started(ctl, root, registry, binding, row, runtime)
                continue
            if _schedulable(row, runtime, packet, path):
                if row["scheduler_state"] != "WAITING_POLICY":
                    rows.append(row)
        if not rows:
            return result

        allowed_projects = {row["project_id"] for row in rows}
        candidate_universe = {row["task_id"] for row in rows}
        accounting = store._resource_accounting({"reservations": {}}, snapshot)
        capacities = {
            key: accounting["dimensions"][key]["commitment_capacity"]
            for key in ("cpu", "memory_mb", "disk_mb")
        }
        indexed = {item["task_id"]: item for item in queue["tasks"]}
        remaining = {
            row["task_id"] for row in rows
            if row["task_id"] in indexed
        }
        attempted = set()
        guard_rows, guard_runtimes = _age_guard_rows(
            root,
            queue["tasks"],
            ctl.TASK_ID_RE,
            allowed_projects,
        )
        held = _capacity_hold(
            store,
            snapshot,
            guard_rows,
            queue["reservations"],
            guard_runtimes,
            fair_wait,
            keys,
            queue["key_mapping"],
            queue["key_cooldowns"],
        )
        while remaining:
            current_rows = [
                item for item in queue["tasks"]
                if item["task_id"] in remaining
                and item["status"] not in {"accepted", "active"}
                and ctl.TASK_ID_RE.fullmatch(item["task_id"])
            ]
            if not current_rows:
                break
            ranked = _order(
                current_rows,
                queue["project_grants"],
                queue["reservations"],
                capacities,
                resources=snapshot,
                all_tasks={
                    item["task_id"]: item for item in queue["tasks"]
                },
                demand_ids=[
                    item["task_id"] for item in current_rows
                    if item.get("status") == "ready"
                ],
                order=[item["task_id"] for item in queue["tasks"]],
                queue_cursor=queue.get("queue_cursor", 0),
                now=time.time(),
                fair_wait_seconds=fair_wait,
            )
            row = ranked[0]
            task_id = row["task_id"]
            remaining.remove(task_id)
            attempted.add(task_id)
            protection = held(row)
            try:
                project = identifier(row["project_id"])
            except EventError:
                result["failures"].append(
                    {"task_id": task_id, "reason": "Invalid project ID"}
                )
                continue
            packet, runtime_path = _task_paths(root, task_id)
            with registry.lock(f"project-{project}", exclusive=False):
                binding = registry.snapshot().get(project)
                if binding and registry.admission_paused(binding):
                    continue
                stage = "PACKET_VALIDATION"
                try:
                    task = ctl.load_task(packet, root=root, registered=True)
                    if binding and task.data.get("project_checkpoint") != binding["checkpoint"]:
                        raise ctl.RoomError(
                            "Task checkpoint does not match BOSS ownership"
                        )
                    mismatch = ctl._registered_packet_mismatch(task, row)
                    if mismatch:
                        raise ctl.RoomError(mismatch)
                    stage = "ADMISSION"
                    if row["scheduler_state"] == "WAITING_DEPENDENCY":
                        runtime = ctl._queue_runtime(
                            task,
                            reason=", ".join(row["block_reasons"]),
                            admission=row,
                            state="WAITING_DEPENDENCY",
                        )
                    elif protection:
                        protected_id = protection["older_task_id"]
                        guarded = dict(row)
                        guarded["capacity_guard"] = protection
                        runtime = ctl._queue_runtime(
                            task,
                            reason=(
                                "Scheduler đang bảo vệ task chờ lâu hơn "
                                f"{protected_id}."
                            ),
                            admission=guarded,
                        )
                    else:
                        runtime = ctl._dispatch_claimed_task(
                            packet,
                            root=root,
                            scheduled=True,
                            registered=row,
                            keys=keys,
                        )
                except (
                    OSError,
                    ValueError,
                    ctl.RoomError,
                    ctl.AdmissionError,
                ):
                    # The reservation and runtime remain authoritative after an ambiguous launch.
                    if stage == "ADMISSION":
                        failed_runtime = _read_json(runtime_path, {})
                        runtime_error = failed_runtime.get("error") or {}
                        recorded_stage = runtime_error.get("stage") if isinstance(runtime_error, dict) else None
                        if (
                            failed_runtime.get("attempt") == row["attempt"]
                            and isinstance(recorded_stage, str)
                            and recorded_stage in _DISPATCH_FAILURES
                        ):
                            stage = recorded_stage
                    label, action = _DISPATCH_FAILURES[stage]
                    result["failures"].append({
                        "task_id": task_id, "project_id": project,
                        "attempt": row["attempt"], "stage": stage,
                        "reason": label, "next_action": action,
                    })
                    continue
            state = runtime.get("scheduler_state")
            if state:
                admission = runtime.get("admission") or {}
                reasons = admission.get("block_reasons") or [
                    runtime["queue_reason"]
                ]
                _notice(
                    registry, binding, row, state, reasons,
                    diagnostics=admission.get("resource_diagnostics"),
                    capacity_guard=admission.get("capacity_guard"),
                )
                if state == "BLOCKED":
                    held.guard_state["tasks"].pop(task_id, None)
                    _blocked_event(ctl, root, row, runtime)
            else:
                _publish_started(ctl, root, registry, binding, row, runtime)
            result["results"].append(runtime)
            if not state:
                # A grant changes current allocations. Refresh once and re-rank
                # all untried candidates against the same measured snapshot.
                queue = store.read_queue(keys=keys, resources=snapshot)
                indexed = {
                    item["task_id"]: item for item in queue["tasks"]
                }
                remaining = {
                    task_id for task_id in indexed
                    if task_id in candidate_universe
                    and task_id not in attempted
                    and indexed[task_id]["status"] not in {"accepted", "active"}
                    and ctl.TASK_ID_RE.fullmatch(task_id)
                }
                guard_rows, guard_runtimes = _age_guard_rows(
                    root,
                    queue["tasks"],
                    ctl.TASK_ID_RE,
                    allowed_projects,
                )
                held = _capacity_hold(
                    store,
                    snapshot,
                    guard_rows,
                    queue["reservations"],
                    guard_runtimes,
                    fair_wait,
                    keys,
                    queue["key_mapping"],
                    queue["key_cooldowns"],
                )
    _dispatch_failure_notices(registry, result["failures"])
    return result


def _monitor(ctl, root, stop, wake):
    def watch(task_id, signature):
        ctl._watch_task_guard(task_id, root, inbox, stop, wake)
        finished[task_id] = signature

    registry = BossRegistry(root)
    inbox = ctl._event_inbox(root)
    finished = {}
    threads = {}
    try:
        while not stop.is_set():
            try:
                bindings = registry.snapshot()
                inline_projects = {project for project in bindings if _inline_watch_active(root, project)}
                unbound_inline = _inline_watch_active(root)
                rows = ctl.AdmissionStore(root).read_queue()["tasks"]
                scoped = {
                    row["task_id"]: row for row in rows
                    if not row["accepted"] and row["project_id"] not in inline_projects
                    and (not unbound_inline or row["project_id"] in bindings)
                }
                active = set(ctl._active_task_ids(root, list(scoped)))
                ctl._lifecycle_pending_events(inbox, root, list(scoped))
                for event in ctl._reconcile_pending_events(inbox, root, list(scoped)):
                    row = scoped[event["task_id"]]
                    binding = bindings.get(row["project_id"])
                    if binding and event["type"] not in {"TASK_STARTED", "ADMISSION_BLOCKED"}:
                        ctl._publish_worker_notice(registry, binding, event)
                for task_id, thread in list(threads.items()):
                    if not thread.is_alive():
                        del threads[task_id]
                for task_id in finished.keys() - active:
                    del finished[task_id]
                for task_id in active:
                    if task_id in threads:
                        continue
                    row = scoped[task_id]
                    if not row["reservation_ids"]:
                        continue
                    runtime = _read_json(_task_paths(root, task_id)[1], {})
                    signature = tuple(runtime.get(key) for key in (
                        "attempt", "turn_id", "pid", "tui_pid", "status", "completion_status"
                    ))
                    if (signature == finished.get(task_id) or runtime.get("completion_status")
                            or not runtime.get("thread_id")
                            or (not runtime.get("turn_id") and runtime.get("status") != "TURN_SEND_UNKNOWN")):
                        continue
                    thread = threads[task_id] = threading.Thread(
                        target=watch, args=(task_id, signature), daemon=True,
                    )
                    thread.start()
            except (OSError, ValueError, EventError, ctl.RoomError, ctl.AdmissionError):
                pass
            stop.wait(2)
    finally:
        for thread in threads.values():
            thread.join()


def run(root):
    import devroom as ctl

    if not enabled(root):
        raise EventError("Room scheduler is disabled")
    stop, wake = threading.Event(), threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: (stop.set(), wake.set()))

    registry = BossRegistry(root)
    with registry.lock("scheduler-run", nonblocking=True):
        receipt = _receipt(root)
        _atomic_write_json(receipt, {"pid": os.getpid(), "started_at": time.time()})
        monitor = threading.Thread(target=_monitor, args=(ctl, root, stop, wake), daemon=True)
        monitor.start()
        try:
            previous_error = None
            while not stop.is_set():
                wake.clear()
                try:
                    dispatch_ready(ctl, root)
                    error = None
                except (OSError, ValueError, EventError, ctl.RoomError, ctl.AdmissionError) as exc:
                    error = type(exc).__name__
                if error != previous_error:
                    _atomic_write_json(receipt, {
                        "pid": os.getpid(), "last_error": error, "updated_at": time.time()
                    })
                    previous_error = error
                wake.wait(float(policy(root).get("resource_check_seconds", 2)))
        finally:
            stop.set()
            monitor.join()
            receipt.unlink(missing_ok=True)


def main():
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["start", "run", "status"])
    args = parser.parse_args()
    try:
        if args.command == "run":
            run(root)
        elif args.command == "start":
            start(root)
        else:
            active = running(root)
            print(json.dumps({
                "enabled": enabled(root), "running": active,
                **(_read_json(_receipt(root), {}) if active else {}),
            }))
        return 0
    except (EventError, OSError, ValueError) as exc:
        print(f"Scheduler error ({type(exc).__name__}): {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
