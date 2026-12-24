from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from devroom_admission import (  # noqa: E402
    AdmissionError,
    AdmissionStore,
    demand_fairness_key,
)
from devroom_scheduler import _age_guard_rows, _order  # noqa: E402


class MutableClock:
    def __init__(self, value: float = 2_000_000_000.0):
        self.value = value

    def __call__(self) -> float:
        return self.value


BASE_RESOURCES = {
    "cpu_count": 16,
    "cpu_total": 16,
    "cpu_available": 16,
    "memory_total_mb": 32_000,
    "memory_available_mb": 32_000,
    "disk_total_mb": 1_000_000,
    "disk_free_mb": 1_000_000,
}


class GateAFairAllocationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        (self.root / "config").mkdir()
        (self.root / "config/room.json").write_text(
            json.dumps(
                {
                    "scheduler": {
                        "fair_wait_seconds": 30,
                        "resource_policy": {
                            "fair_wait_seconds": 30,
                            "owner_reserve": {
                                "cpu": 0,
                                "memory_mb": 0,
                                "disk_mb": 0,
                            },
                        },
                    }
                }
            ),
            encoding="utf-8",
        )
        self.clock = MutableClock()
        self.resources = copy.deepcopy(BASE_RESOURCES)

    def store(self) -> AdmissionStore:
        return AdmissionStore(
            self.root,
            clock=self.clock,
            resource_provider=lambda: copy.deepcopy(self.resources),
        )

    def task(
        self,
        task_id: str,
        project_id: str,
        *,
        cpu: float = 1,
        memory: float = 100,
        disk: float = 10,
        exclusive: str | None = None,
        project_checkpoint: str | None = None,
        policy_hold: dict | None = None,
        extra: dict | None = None,
    ) -> dict:
        worktree = self.root / "worktrees" / task_id
        worktree.mkdir(parents=True, exist_ok=True)
        value = {
            "task_id": task_id,
            "project_id": project_id,
            "attempt": 1,
            "cwd": str(worktree),
            "worktree": str(worktree),
            "write_paths": [],
            "output_dirs": [],
            "resource_requirements": {
                "cpu": cpu,
                "memory_mb": memory,
                "disk_mb": disk,
            },
            "resource_claims": {exclusive: "EXCLUSIVE"} if exclusive else {},
        }
        if project_checkpoint is not None:
            value["project_checkpoint"] = project_checkpoint
        if policy_hold is not None:
            value["policy_hold"] = policy_hold
        if extra:
            value.update(extra)
        return value

    @staticmethod
    def keys(capacity: int = 100) -> list[dict]:
        return [{"id": "strict-key", "max_concurrency": capacity}]

    def release(self, store: AdmissionStore, reservation: dict) -> None:
        store.release(
            reservation["reservation_id"],
            owner=reservation["owner"],
            owned_processes_stopped=True,
        )

    def test_r01_zero_demand_has_no_idle_reservation(self):
        store = self.store()
        queue = store.read_queue(keys=self.keys(), resources=self.resources)
        self.assertEqual(queue["reservations"], {})
        self.assertEqual(queue["demand"]["eligible_task_ids"], [])
        self.assertEqual(queue["demand"]["by_project"], {})

    def test_r02_one_project_can_use_the_whole_available_pool(self):
        store = self.store()
        store.register_tasks(
            [
                self.task("A-ONE", "A", cpu=4),
                self.task("A-TWO", "A", cpu=4),
            ]
        )
        first = store.try_acquire(keys=self.keys(), owner="owner")
        second = store.try_acquire(keys=self.keys(), owner="owner")
        self.assertIsNotNone(first)
        self.assertIsNotNone(second)
        self.assertEqual(
            sum(
                reservation["requirements"]["cpu"]
                for reservation in (first, second)
            ),
            8.0,
        )

    def test_r03_two_equal_projects_share_by_demand(self):
        store = self.store()
        store.register_tasks(
            [
                self.task("A-HOLDER", "A", cpu=2),
                self.task("B-HOLDER", "B", cpu=1),
                self.task("A-NEXT", "A", cpu=1),
                self.task("B-NEXT", "B", cpu=1),
            ]
        )
        self.assertIsNotNone(
            store.try_acquire("A-HOLDER", keys=self.keys(), owner="owner")
        )
        self.assertIsNotNone(
            store.try_acquire("B-HOLDER", keys=self.keys(), owner="owner")
        )
        selected = store.try_acquire(keys=self.keys(), owner="owner")
        self.assertEqual(selected["task_id"], "B-NEXT")

    def test_r04_three_equal_projects_share_by_demand(self):
        store = self.store()
        store.register_tasks(
            [
                self.task("A-HOLDER", "A", cpu=4),
                self.task("B-HOLDER", "B", cpu=4),
                self.task("A-NEXT", "A", cpu=1),
                self.task("B-NEXT", "B", cpu=1),
                self.task("C-NEXT", "C", cpu=1),
            ]
        )
        for task_id in ("A-HOLDER", "B-HOLDER"):
            self.assertIsNotNone(
                store.try_acquire(task_id, keys=self.keys(), owner="owner")
            )
        selected = store.try_acquire(keys=self.keys(), owner="owner")
        self.assertEqual(selected["task_id"], "C-NEXT")

    def test_r05_twenty_eighty_demand_is_work_conserving(self):
        store = self.store()
        store.register_tasks(
            [
                self.task("LOW-DEMAND", "LOW", cpu=2),
                self.task("HIGH-DEMAND", "HIGH", cpu=8),
            ]
        )
        first = store.try_acquire(keys=self.keys(), owner="owner")
        second = store.try_acquire(keys=self.keys(), owner="owner")
        self.assertEqual(
            {first["task_id"], second["task_id"]},
            {"LOW-DEMAND", "HIGH-DEMAND"},
        )
        self.assertEqual(first["requirements"]["cpu"] + second["requirements"]["cpu"], 10)

    def test_r06_new_project_reranks_at_a_safe_checkpoint(self):
        store = self.store()
        store.register_tasks(
            [
                self.task("A-HOLDER", "A", cpu=6),
                self.task("A-NEXT", "A", cpu=2),
                self.task("B-NEW", "B", cpu=1),
            ]
        )
        self.assertIsNotNone(
            store.try_acquire("A-HOLDER", keys=self.keys(), owner="owner")
        )
        selected = store.try_acquire(keys=self.keys(), owner="owner")
        self.assertEqual(selected["task_id"], "B-NEW")

    def test_r08_finished_task_returns_demand_without_idle_lease(self):
        store = self.store()
        store.register_task(self.task("DONE", "A", cpu=1))
        reservation = store.try_acquire(
            "DONE", keys=self.keys(), owner="owner"
        )
        self.assertIsNotNone(reservation)
        self.release(store, reservation)
        store.mark_accepted("DONE")
        queue = store.read_queue(keys=self.keys(), resources=self.resources)
        self.assertEqual(queue["demand"]["eligible_task_ids"], [])
        self.assertEqual(queue["demand"]["commitments"], {})
        active = [
            item for item in queue["reservations"].values()
            if item.get("state") in {"reserved", "launched"}
        ]
        self.assertEqual(active, [])

    def test_r10_exclusive_overlap_is_serial_and_aging_is_qualifying(self):
        store = self.store()
        store.register_tasks(
            [
                self.task("AGED", "A", exclusive="lab:vm:one"),
                self.task("NEWER", "B", exclusive="lab:vm:one"),
            ]
        )
        with store._locked():
            state = store._read_state()
            state["tasks"]["AGED"]["registered_at"] = time.strftime(
                "%Y-%m-%dT%H:%M:%SZ",
                time.gmtime(self.clock.value - 100),
            )
            store._write_state(state)
        queue = store.read_queue(keys=self.keys(), resources=self.resources)
        rows = [row for row in queue["tasks"] if row["status"] == "ready"]
        ordered = _order(
            list(reversed(rows)),
            queue["project_grants"],
            queue["reservations"],
            {
                "cpu": self.resources["cpu_total"],
                "memory_mb": self.resources["memory_total_mb"],
                "disk_mb": self.resources["disk_total_mb"],
            },
            resources=self.resources,
            order=[row["task_id"] for row in rows],
            now=self.clock.value,
            fair_wait_seconds=30,
        )
        self.assertEqual(ordered[0]["task_id"], "AGED")
        first = store.try_acquire("NEWER", keys=self.keys(), owner="owner")
        self.assertIsNotNone(first)
        self.assertIsNone(
            store.try_acquire("AGED", keys=self.keys(), owner="other")
        )
        self.release(store, first)
        selected = store.try_acquire(keys=self.keys(), owner="other")
        self.assertEqual(selected["task_id"], "AGED")

    def test_r14_restart_does_not_duplicate_the_active_task(self):
        store = self.store()
        store.register_task(self.task("ONCE", "A"))
        reservation = store.try_acquire(
            "ONCE", keys=self.keys(), owner="owner"
        )
        restarted = self.store()
        self.assertIsNone(
            restarted.try_acquire(keys=self.keys(), owner="owner-2")
        )
        active = [
            item
            for item in restarted.read_queue()["reservations"].values()
            if item.get("state") in {"reserved", "launched"}
            and item.get("task_id") == "ONCE"
        ]
        self.assertEqual(
            [item["reservation_id"] for item in active],
            [reservation["reservation_id"]],
        )

    def test_r17_login_slot_is_global_and_r18_host_guest_share_policy(self):
        store = self.store()
        store.register_tasks(
            [
                self.task("HOST", "HOST-PROJECT"),
                self.task("GUEST", "GUEST-PROJECT"),
                self.task("HOST-NEXT", "HOST-PROJECT"),
                self.task("GUEST-NEXT", "GUEST-PROJECT"),
            ]
        )
        one_slot = self.keys(capacity=1)
        first = store.try_acquire(keys=one_slot, owner="owner")
        self.assertIsNotNone(first)
        self.assertIsNone(store.try_acquire(keys=one_slot, owner="owner"))
        self.release(store, first)
        second = store.try_acquire(keys=one_slot, owner="owner")
        self.assertIsNotNone(second)
        self.assertNotEqual(first["project_id"], second["project_id"])
        fairness = store._project_fairness_key(
            store._read_state(),
            ["HOST-NEXT", "GUEST-NEXT"],
            self.resources,
        )
        self.assertEqual(set(fairness), {"HOST-NEXT", "GUEST-NEXT"})

    def test_r19_non_overlapping_dimensions_do_not_reduce_each_other(self):
        store = self.store()
        store.register_tasks(
            [
                self.task("CPU-ONLY", "A", cpu=2, memory=0, disk=0),
                self.task("RAM-ONLY", "B", cpu=0, memory=2_000, disk=0),
                self.task("CPU-NEXT", "A", cpu=1, memory=0, disk=0),
                self.task("RAM-NEXT", "B", cpu=0, memory=1_000, disk=0),
            ]
        )
        first = store.try_acquire(keys=self.keys(), owner="owner")
        second = store.try_acquire(keys=self.keys(), owner="owner")
        self.assertIsNotNone(first)
        self.assertIsNotNone(second)
        self.assertEqual(
            {first["task_id"], second["task_id"]},
            {"CPU-ONLY", "RAM-ONLY"},
        )
        fairness = store._project_fairness_key(
            store._read_state(),
            ["CPU-NEXT", "RAM-NEXT"],
            self.resources,
        )
        self.assertEqual(fairness["CPU-NEXT"][1], 0.0)
        self.assertEqual(fairness["RAM-NEXT"][1], 0.0)

    def test_ready_demand_excludes_stale_unknown_and_active_rows(self):
        store = self.store()
        store.register_tasks(
            [
                self.task("ACTIVE", "A", memory=200),
                self.task("WAITING", "A", memory=200),
            ]
        )
        active = store.try_acquire(
            "ACTIVE", keys=self.keys(), owner="owner"
        )
        self.assertIsNotNone(active)
        stale = copy.deepcopy(self.resources)
        stale["measurement_stale"] = True
        queue = store.read_queue(keys=self.keys(), resources=stale)
        self.assertEqual(queue["demand"]["eligible_task_ids"], [])
        self.assertEqual(
            queue["demand"]["commitments"]["A"]["memory_mb"],
            200.0,
        )
        self.assertNotIn("ACTIVE", queue["demand"]["eligible_task_ids"])
        self.assertNotIn("WAITING", queue["demand"]["eligible_task_ids"])

    def test_duplicate_pending_identity_is_counted_once(self):
        tasks = {
            "A": {
                "task_id": "A",
                "project_id": "PROJECT-A",
                "registered_at": "2033-05-18T03:33:20Z",
                "requirements": {"cpu": 1, "memory_mb": 0, "disk_mb": 0},
            },
            "B": {
                "task_id": "B",
                "project_id": "PROJECT-B",
                "registered_at": "2033-05-18T03:33:20Z",
                "requirements": {"cpu": 1, "memory_mb": 0, "disk_mb": 0},
            },
        }
        capacities = {"cpu": 16, "memory_mb": 32_000, "disk_mb": 1_000_000}
        once = demand_fairness_key(
            tasks,
            ["A", "B"],
            self.resources,
            capacities=capacities,
            order=["A", "B"],
            now=self.clock.value,
        )
        duplicate = demand_fairness_key(
            tasks,
            ["A", "A", "B"],
            self.resources,
            capacities=capacities,
            order=["A", "B"],
            now=self.clock.value,
        )
        self.assertEqual(once, duplicate)

    def test_terminal_runtime_and_policy_hold_are_not_demand(self):
        store = self.store()
        checkpoint = "windows-plan-sha256"
        hold = {
            "kind": "windows-continuation",
            "task_id": "WINDOWS",
            "project_id": "WINDOWS-PROJECT",
            "checkpoint": checkpoint,
            "gate_a": {"status": "PASS"},
            "gate_b": {"status": "PASS"},
            "reviewed_plan": {"status": "REVIEWED", "checkpoint": checkpoint},
        }
        store.register_tasks(
            [
                self.task(
                    "WINDOWS",
                    "WINDOWS-PROJECT",
                    project_checkpoint=checkpoint,
                    policy_hold=hold,
                ),
                self.task("OTHER", "OTHER-PROJECT"),
            ]
        )
        queue = store.read_queue(keys=self.keys(), resources=self.resources)
        by_id = {row["task_id"]: row for row in queue["tasks"]}
        self.assertEqual(by_id["WINDOWS"]["scheduler_state"], "WAITING_POLICY_HOLD")
        self.assertEqual(by_id["OTHER"]["status"], "ready")
        self.assertNotIn("WINDOWS", queue["demand"]["eligible_task_ids"])
        self.assertIsNone(
            store.try_acquire("WINDOWS", keys=self.keys(), owner="owner")
        )

        task_dir = self.root / "tasks/TERMINAL"
        task_dir.mkdir(parents=True)
        (task_dir / "task.json").write_text("{}", encoding="utf-8")
        (task_dir / "runtime.json").write_text(
            json.dumps(
                {
                    "attempt": 1,
                    "status": "CLOSE_PENDING",
                    "completion_status": "STOPPED",
                }
            ),
            encoding="utf-8",
        )
        allowed = {"WINDOWS-PROJECT", "OTHER-PROJECT"}
        guard_rows, _ = _age_guard_rows(
            self.root,
            [
                {
                    "task_id": "TERMINAL",
                    "project_id": "OTHER-PROJECT",
                    "attempt": 1,
                    "accepted": False,
                    "reservation_ids": [],
                },
                by_id["WINDOWS"],
            ],
            __import__("devroom").TASK_ID_RE
            if "devroom" in sys.modules
            else __import__("re").compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@+\-]{0,159}$"),
            allowed,
        )
        self.assertEqual(guard_rows, [])

    def test_invalid_or_duplicate_windows_policy_hold_fails_closed(self):
        store = self.store()
        bad = {
            "kind": "windows_continuation",
            "task_id": "WINDOWS",
            "project_id": "WINDOWS",
            "checkpoint": "checkpoint",
            "gate_a": {"status": "FAIL"},
            "gate_b": {"status": "PASS"},
            "reviewed_plan": {
                "status": "REVIEWED",
                "checkpoint": "checkpoint",
            },
        }
        with self.assertRaises(AdmissionError):
            store.register_task(
                self.task(
                    "WINDOWS",
                    "WINDOWS",
                    project_checkpoint="checkpoint",
                    policy_hold=bad,
                )
            )

    def test_passive_pause_field_is_not_a_policy_allowance(self):
        store = self.store()
        store.register_task(
            self.task("PASSIVE", "A", extra={"status": "PAUSED"})
        )
        queue = store.read_queue(keys=self.keys(), resources=self.resources)
        self.assertEqual(queue["tasks"][0]["status"], "ready")
        self.assertIn("PASSIVE", queue["demand"]["eligible_task_ids"])

    def test_scheduler_and_admission_share_one_fairness_key(self):
        store = self.store()
        store.register_tasks(
            [
                self.task("A-HOLDER", "A", cpu=3),
                self.task("B-HOLDER", "B", cpu=1),
                self.task("A-NEXT", "A", cpu=1),
                self.task("B-NEXT", "B", cpu=1),
            ]
        )
        for task_id in ("A-HOLDER", "B-HOLDER"):
            self.assertIsNotNone(
                store.try_acquire(task_id, keys=self.keys(), owner="owner")
            )
        queue = store.read_queue(keys=self.keys(), resources=self.resources)
        rows = [
            row for row in queue["tasks"]
            if row["status"] == "ready" and not row["reservation_ids"]
        ]
        eligible = [row["task_id"] for row in rows]
        state = store._read_state()
        admission = store._project_fairness_key(
            state, eligible, self.resources
        )
        scheduler = _order(
            list(reversed(rows)),
            queue["project_grants"],
            queue["reservations"],
            {
                "cpu": self.resources["cpu_total"],
                "memory_mb": self.resources["memory_total_mb"],
                "disk_mb": self.resources["disk_total_mb"],
            },
            resources=self.resources,
            all_tasks={row["task_id"]: row for row in queue["tasks"]},
            demand_ids=eligible,
            order=[row["task_id"] for row in queue["tasks"]],
            queue_cursor=queue["queue_cursor"],
            now=self.clock.value,
            fair_wait_seconds=30,
        )
        scheduler_keys = demand_fairness_key(
            {row["task_id"]: row for row in queue["tasks"]},
            eligible,
            self.resources,
            reservations=queue["reservations"],
            capacities={
                "cpu": self.resources["cpu_total"],
                "memory_mb": self.resources["memory_total_mb"],
                "disk_mb": self.resources["disk_total_mb"],
            },
            grants=queue["project_grants"],
            order=[row["task_id"] for row in queue["tasks"]],
            queue_cursor=queue["queue_cursor"],
            now=self.clock.value,
            fair_wait_seconds=30,
        )
        self.assertEqual(
            [row["task_id"] for row in scheduler],
            sorted(eligible, key=lambda task_id: admission[task_id]),
        )
        self.assertEqual(admission, scheduler_keys)


if __name__ == "__main__":
    unittest.main()
