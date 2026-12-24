"""Owner entry points for the room's existing Scheduler policy."""

from __future__ import annotations

import os
from pathlib import Path
import sys

from devroom_admission import (
    ACTIVE_RESERVATION_STATES, AdmissionError, AdmissionStore,
    SCHEDULER_MODES, SCHEDULER_OWNER_ACTORS,
)
from devroom_boss import BossRegistry, IDENTIFIER
from devroom_events import _read_json
from devroom_scheduler import _schedulable, _task_paths


LAUNCH_STATES = {"RESERVED", "SERVER_STARTED", "THREAD_CREATED", "TUI_PRESENT", "ACK", "GUEST_RUNNING"}


def status(root) -> dict:
    root = Path(root).resolve()
    queue = AdmissionStore(root).read_queue()
    selection = queue["scheduler_mode"]
    mode = selection["mode"]
    project = selection.get("project_id")
    boss = selection.get("boss_id")
    generation = selection.get("generation")
    def task_files(task_id):
        if isinstance(task_id, str) and IDENTIFIER.fullmatch(task_id):
            packet, runtime_path = _task_paths(root, task_id)
            return packet, runtime_path, _read_json(runtime_path, {})
        return None, None, {}

    active = []
    for row in queue["reservations"].values():
        if row["state"] not in ACTIVE_RESERVATION_STATES:
            continue
        _, _, runtime = task_files(row["task_id"])
        runtime_state = runtime.get("status") if runtime.get("attempt") == row["attempt"] else None
        active.append({
            "project_id": row["project_id"], "task_id": row["task_id"],
            "state": row["state"], "runtime_state": runtime_state,
        })

    waiting_other = 0
    if mode == "SOLO":
        for row in queue["tasks"]:
            if row["project_id"] == project or row["scheduler_state"] != "WAITING_POLICY":
                continue
            packet, runtime_path, runtime = task_files(row["task_id"])
            if packet and packet.is_file() and _schedulable(row, runtime, packet, runtime_path):
                waiting_other += 1
    return {
        "scheduler_mode": mode,
        "solo_project": project,
        "solo_boss": boss,
        "generation": generation,
        "solo_target_current": queue["solo_binding_current"],
        "revision": selection["revision"],
        "active_workloads": active,
        "running": sum(row["runtime_state"] in LAUNCH_STATES for row in active),
        "waiting_other": waiting_other,
    }


def set_mode(root, mode: str, project_id: str | None = None, *, actor: str) -> dict:
    """Dispatch an already-authenticated Owner request."""

    if actor not in SCHEDULER_OWNER_ACTORS or mode not in SCHEDULER_MODES:
        raise AdmissionError("Owner authorization or Scheduler mode is invalid")
    if mode == "MULTI_BOSS" and project_id is not None:
        raise AdmissionError("Multi-BOSS mode does not take a selected project")
    root = Path(root).resolve()
    registry = BossRegistry(root)
    store = AdmissionStore(root)
    with registry.lock("scheduler-dispatch"):
        if mode == "MULTI_BOSS":
            committed = store.set_scheduler_mode(mode, actor=actor)
        else:
            selected = registry.snapshot().get(project_id)
            if not selected or selected.get("status") != "ACTIVE":
                raise AdmissionError("Select an active BOSS project for SOLO")
            committed = store.set_scheduler_mode(
                mode, project_id=project_id, boss_id=selected["boss_id"],
                generation=selected["generation"], actor=actor,
            )
    observed = status(root)
    expected = {
        "scheduler_mode": committed["mode"],
        "solo_project": committed["project_id"],
        "solo_boss": committed["boss_id"],
        "generation": committed["generation"],
        "revision": committed["revision"],
    }
    if any(observed.get(k) != v for k, v in expected.items()) or (
        mode == "SOLO" and observed.get("solo_target_current") is not True
    ):
        raise AdmissionError("Scheduler selection changed. Check current mode before retrying.")
    return observed


def set_local_mode(root, mode: str, project_id: str | None = None) -> dict:
    """Use the authenticated Mac console operator as the local Owner."""

    root = Path(root).resolve()
    try:
        console = Path("/dev/console").stat().st_uid
    except OSError as exc:
        raise AdmissionError("Open a Terminal on the Owner's Mac console") from exc
    if (
        os.environ.get("CODEX_THREAD_ID")
        or not sys.stdin.isatty() or not sys.stdout.isatty()
        or os.geteuid() != console or os.geteuid() != root.stat().st_uid
    ):
        raise AdmissionError("Mode changes require the Owner's local signed-in Terminal")
    return set_mode(root, mode, project_id, actor="local_owner")
