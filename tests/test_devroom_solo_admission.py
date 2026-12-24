from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


EVIDENCE_DIR = Path(__file__).resolve().parent
ROOM_ROOT = EVIDENCE_DIR.parent
SCRIPTS_DIR = ROOM_ROOT / "scripts"
# Evidence copies are intentionally first so this focused suite proves the
# staged implementation rather than an older room module.
sys.path.append(str(SCRIPTS_DIR))

from devroom_admission import AdmissionError, AdmissionStore  # noqa: E402
from devroom_boss import BossRegistry, EventError  # noqa: E402
import devroom_scheduler as scheduler  # noqa: E402


class Clock:
    def __init__(self, value: int = 1_900_000_000):
        self.value = value

    def __call__(self) -> int:
        return self.value


class SoloFixture:
    def __init__(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.clock = Clock()
        self.resources = {
            "cpu_count": 8,
            "cpu_total": 8,
            "cpu_available": 8,
            "memory_total_mb": 16000,
            "memory_available_mb": 16000,
            "memory_used_mb": 0,
            "disk_total_mb": 100000,
            "disk_free_mb": 100000,
            "disk_used_mb": 0,
        }
        config = self.root / "config" / "room.json"
        config.parent.mkdir(parents=True)
        config.write_text(
            json.dumps(
                {
                    "scheduler": {
                        "fair_wait_seconds": 0,
                        "resource_policy": {
                            "measurement_max_age_seconds": 60,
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

    def close(self):
        self.temp.cleanup()

    def store(self) -> AdmissionStore:
        return AdmissionStore(
            self.root,
            clock=self.clock,
            resource_provider=lambda: dict(self.resources),
        )

    def bind(
        self,
        project_id: str,
        *,
        boss_id: str = "boss-one",
        generation: int = 1,
        status: str = "ACTIVE",
    ) -> dict:
        checkpoint = (
            self.root / "PROJECTS" / project_id / "checkpoint.json"
        )
        checkpoint.parent.mkdir(parents=True, exist_ok=True)
        checkpoint.write_text(
            json.dumps(
                {"schema_version": 1, "project_id": project_id}
            ),
            encoding="utf-8",
        )
        registry_path = self.root / "runtime" / "boss" / "registry.json"
        registry_path.parent.mkdir(parents=True, exist_ok=True)
        registry = (
            json.loads(registry_path.read_text(encoding="utf-8"))
            if registry_path.is_file()
            else {"schema_version": 1, "projects": {}}
        )
        record = {
            "project_id": project_id,
            "boss_id": boss_id,
            "generation": generation,
            "status": status,
            "checkpoint": str(checkpoint),
        }
        registry["projects"][project_id] = record
        registry_path.write_text(json.dumps(registry), encoding="utf-8")
        return record

    def task(
        self,
        task_id: str,
        project_id: str,
        *,
        cpu: float = 1,
        memory_mb: float = 512,
        disk_mb: float = 64,
    ) -> dict:
        worktree = self.root / "worktrees" / task_id
        worktree.mkdir(parents=True, exist_ok=True)
        output = self.root / "tasks" / task_id / "output"
        output.mkdir(parents=True, exist_ok=True)
        return {
            "task_id": task_id,
            "project_id": project_id,
            "attempt": 1,
            "cwd": str(worktree),
            "worktree": str(worktree),
            "dependencies": [],
            "write_paths": [f"src/{task_id}/"],
            "output_dirs": [str(output)],
            "shared_resources": [],
            "resource_requirements": {
                "cpu": cpu,
                "memory_mb": memory_mb,
                "disk_mb": disk_mb,
            },
            "provider": "deepseek",
        }

    def register(self, *tasks: dict):
        return self.store().register_tasks(list(tasks))

    @staticmethod
    def keys(capacity: int = 10, *, cooldown_until=None):
        return [
            {
                "id": "public-key",
                "provider": "deepseek",
                "max_concurrency": capacity,
                "cooldown_until": cooldown_until,
            }
        ]


class SoloAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.fixture = SoloFixture()
        self.addCleanup(self.fixture.close)

    def activate_solo(
        self,
        store: AdmissionStore,
        project_id: str,
        *,
        boss_id: str = "boss-one",
        generation: int = 1,
    ) -> dict:
        return store.set_scheduler_mode(
            "SOLO",
            project_id=project_id,
            boss_id=boss_id,
            generation=generation,
            actor="native_owner",
        )

    def test_prepared_task_rebinds_solo_without_changing_admissions(self):
        root = self.fixture.root
        registry = BossRegistry(root)
        source = root / "alpha"
        source.mkdir()
        first = registry.claim("aaaaaaaa-0000-4000-8000-000000000001", source)
        project = first["project_id"]
        next_thread = "bbbbbbbb-0000-4000-8000-000000000001"
        third = "cccccccc-0000-4000-8000-000000000001"
        store = self.fixture.store()
        other_source = root / "beta"
        other_source.mkdir()
        other = registry.claim("dddddddd-0000-4000-8000-000000000001", other_source)["project_id"]
        self.fixture.register(
            self.fixture.task("A-FIRST", project), self.fixture.task("A-NEXT", project),
            self.fixture.task("B-FIRST", other),
        )
        mode = self.activate_solo(store, project, boss_id=first["boss_id"])
        lease = store.try_acquire("A-FIRST", keys=self.fixture.keys(), owner="scheduler", scheduled=True)
        self.assertIsNotNone(lease)
        registry.prepare_handoff(first, "R13-04")
        with self.assertRaisesRegex(EventError, "exact task"):
            registry.claim(next_thread, source, handoff_task="R13-07B")
        self.assertEqual(store.scheduler_mode(), mode)
        moved = registry.claim(next_thread, source, handoff_task="R13-04")
        self.assertEqual(registry.claim(next_thread, source, handoff_task="R13-04"), moved)
        self.assertIsNone(registry.binding(first["thread_id"]))
        with self.assertRaisesRegex(EventError, "exact task"):
            registry.claim(third, source, handoff_task="R13-04")
        now = store.scheduler_mode()
        self.assertEqual((now["boss_id"], now["generation"], now["revision"], now["actor"]),
                         (moved["boss_id"], 2, mode["revision"] + 1, mode["actor"]))
        queue = store.read_queue(keys=self.fixture.keys(), resources=self.fixture.resources)
        self.assertEqual(queue["reservations"][lease["reservation_id"]], lease)
        by_id = {t["task_id"]: t for t in queue["tasks"]}
        self.assertEqual(by_id["A-NEXT"]["status"], "ready")
        self.assertEqual(by_id["B-FIRST"]["scheduler_state"], "WAITING_POLICY")

    def test_interrupted_admission_write_recovers_exact_solo_and_owner_can_switch(self):
        source = self.fixture.root / "alpha"
        source.mkdir()
        registry = BossRegistry(self.fixture.root)
        initial = registry.claim("aaaaaaaa-0000-4000-8000-000000000001", source)
        store = self.fixture.store()
        mode = self.activate_solo(store, initial["project_id"], boss_id=initial["boss_id"])
        with patch.object(AdmissionStore, "_write_state", side_effect=OSError("fixture")):
            moved = registry.handoff(initial, "bbbbbbbb-0000-4000-8000-000000000001")
            newest = registry.handoff(moved, "cccccccc-0000-4000-8000-000000000001")
        self.assertEqual(json.loads(store.state_path.read_text())["scheduler_mode"], mode)
        recovered = self.fixture.store().scheduler_mode()
        self.assertEqual((recovered["boss_id"], recovered["revision"]),
                         (newest["boss_id"], mode["revision"] + 2))
        store.set_scheduler_mode("MULTI_BOSS", actor="native_owner")
        self.assertEqual(self.fixture.store().scheduler_mode()["mode"], "MULTI_BOSS")

    def test_changed_checkpoint_requires_new_preparation(self):
        source = self.fixture.root / "alpha"
        source.mkdir()
        registry = BossRegistry(self.fixture.root)
        record = registry.claim("aaaaaaaa-0000-4000-8000-000000000001", source)
        registry.prepare_handoff(record, "R13-04")
        path = Path(record["checkpoint"])
        checkpoint = json.loads(path.read_text())
        checkpoint["next_action"] = "a different checkpoint"
        path.write_text(json.dumps(checkpoint))
        with self.assertRaisesRegex(EventError, "saved checkpoint"):
            registry.claim("bbbbbbbb-0000-4000-8000-000000000001", source, handoff_task="R13-04")
        self.assertEqual(registry.binding(record["thread_id"])["generation"], 1)

    def test_mode_authorization_restart_and_stale_proof_fail_closed(self):
        self.fixture.bind("PROJECT-A")
        self.fixture.register(
            self.fixture.task("A-TASK", "PROJECT-A")
        )
        store = self.fixture.store()
        self.assertEqual(store.scheduler_mode()["mode"], "MULTI_BOSS")

        with self.assertRaisesRegex(AdmissionError, "authenticated Owner"):
            store.set_scheduler_mode(
                "SOLO",
                project_id="PROJECT-A",
                boss_id="boss-one",
                generation=1,
            )
        with self.assertRaisesRegex(AdmissionError, "ACTIVE binding"):
            store.set_scheduler_mode(
                "SOLO",
                project_id="PROJECT-A",
                boss_id="boss-other",
                generation=1,
                actor="native_owner",
            )
        with self.assertRaisesRegex(AdmissionError, "ACTIVE binding"):
            store.set_scheduler_mode(
                "SOLO",
                project_id="PROJECT-A",
                boss_id="boss-one",
                generation=2,
                actor="native_owner",
            )

        activated = self.activate_solo(store, "PROJECT-A")
        self.assertEqual(activated["revision"], 1)
        restarted = self.fixture.store()
        self.assertEqual(
            restarted.scheduler_mode(),
            activated,
        )

        self.fixture.bind("PROJECT-A", boss_id="boss-two", generation=2)
        with self.assertRaisesRegex(AdmissionError, "missing or stale"):
            restarted.scheduler_mode()
        self.assertIsNone(
            restarted.try_acquire(
                "A-TASK",
                keys=self.fixture.keys(),
                owner="scheduler",
                scheduled=True,
            )
        )
        row = next(
            item
            for item in restarted.read_queue(
                keys=self.fixture.keys(),
                resources=self.fixture.resources,
            )["tasks"]
            if item["task_id"] == "A-TASK"
        )
        self.assertEqual(row["scheduler_state"], "WAITING_POLICY")
        self.assertIn("authority proof", ", ".join(row["block_reasons"]))

        restored = restarted.set_scheduler_mode(
            "MULTI_BOSS", actor="native_owner"
        )
        self.assertEqual(restored["mode"], "MULTI_BOSS")

    def test_queue_dedup_restart_and_policy_wait_lose_no_registration(self):
        self.fixture.bind("PROJECT-A")
        self.fixture.bind("PROJECT-B")
        first = self.fixture.task("A-FIRST", "PROJECT-A")
        second = self.fixture.task("A-SECOND", "PROJECT-A")
        other = self.fixture.task("B-FIRST", "PROJECT-B")
        self.fixture.register(first, second, other)
        store = self.fixture.store()
        self.activate_solo(store, "PROJECT-A")

        replacement = dict(first, resource_requirements={
            "cpu": 1, "memory_mb": 600, "disk_mb": 64,
        })
        store.register_task(replacement)
        queue = self.fixture.store().read_queue(
            keys=self.fixture.keys(),
            resources=self.fixture.resources,
        )
        self.assertEqual(len(queue["tasks"]), 3)
        self.assertEqual(
            [item["task_id"] for item in queue["tasks"]],
            ["A-FIRST", "A-SECOND", "B-FIRST"],
        )
        by_id = {item["task_id"]: item for item in queue["tasks"]}
        self.assertEqual(by_id["A-FIRST"]["status"], "ready")
        self.assertEqual(by_id["A-SECOND"]["status"], "ready")
        self.assertEqual(by_id["B-FIRST"]["status"], "blocked")
        self.assertEqual(
            by_id["B-FIRST"]["scheduler_state"], "WAITING_POLICY"
        )
        self.assertIn(
            "SOLO scheduler is bound to PROJECT-A",
            ", ".join(by_id["B-FIRST"]["block_reasons"]),
        )

        self.assertEqual(
            self.fixture.store().scheduler_mode()["project_id"],
            "PROJECT-A",
        )
        selected_a = self.fixture.store().try_acquire(
            keys=self.fixture.keys(), owner="scheduler", scheduled=True
        )
        self.assertEqual(selected_a["project_id"], "PROJECT-A")
        selected_b = self.fixture.store().try_acquire(
            keys=self.fixture.keys(), owner="scheduler", scheduled=True
        )
        self.assertEqual(selected_b["project_id"], "PROJECT-A")
        self.assertIsNone(
            self.fixture.store().try_acquire(
                keys=self.fixture.keys(), owner="scheduler", scheduled=True
            )
        )
        after = self.fixture.store().read_queue()
        self.assertEqual(len(after["tasks"]), 3)
        self.assertEqual(after["workload"]["active_tasks"], 2)
        self.assertEqual(after["workload"]["waiting_tasks"], 1)
        self.assertEqual(after["workload"]["waiting_by_project"], {
            "PROJECT-B": 1,
        })

    def test_live_other_project_commitment_counts_but_publication_stays_active(self):
        self.fixture.bind("PROJECT-A")
        self.fixture.bind("PROJECT-B")
        self.fixture.resources.update({
            "cpu_count": 4,
            "cpu_total": 4,
            "cpu_available": 4,
        })
        holder = self.fixture.task("B-HOLDER", "PROJECT-B", cpu=3)
        next_task = self.fixture.task("A-NEXT", "PROJECT-A", cpu=2)
        self.fixture.register(holder, next_task)
        store = self.fixture.store()
        reservation = store.try_acquire(
            "B-HOLDER", keys=self.fixture.keys(), owner="owner-b"
        )
        self.assertIsNotNone(reservation)
        self.activate_solo(store, "PROJECT-A")

        queue = store.read_queue(
            keys=self.fixture.keys(),
            resources=self.fixture.resources,
        )
        by_id = {item["task_id"]: item for item in queue["tasks"]}
        self.assertEqual(by_id["B-HOLDER"]["status"], "active")
        self.assertEqual(by_id["B-HOLDER"]["scheduler_state"], "RUNNING")
        self.assertIn(
            "insufficient live CPU headroom",
            by_id["A-NEXT"]["block_reasons"],
        )
        self.assertEqual(
            store._resource_accounting(
                store._read_state(), self.fixture.resources
            )["committed"]["cpu"],
            3,
        )

        store.release(
            reservation["reservation_id"],
            owner="owner-b",
            owned_processes_stopped=True,
        )
        acquired = store.try_acquire(
            "A-NEXT", keys=self.fixture.keys(), owner="owner-a"
        )
        self.assertEqual(acquired["task_id"], "A-NEXT")

    def test_same_task_is_not_reserved_twice_under_solo(self):
        self.fixture.bind("PROJECT-A")
        self.fixture.register(
            self.fixture.task("A-FIRST", "PROJECT-A"),
            self.fixture.task("A-SECOND", "PROJECT-A"),
        )
        store = self.fixture.store()
        self.activate_solo(store, "PROJECT-A")
        first = store.try_acquire(
            "A-FIRST", keys=self.fixture.keys(), owner="owner-a"
        )
        self.assertIsNotNone(first)
        self.assertIsNone(
            store.try_acquire(
                "A-FIRST", keys=self.fixture.keys(), owner="owner-a"
            )
        )
        second = store.try_acquire(
            keys=self.fixture.keys(), owner="scheduler", scheduled=True
        )
        self.assertEqual(second["task_id"], "A-SECOND")
        active = [
            item for item in store.read_queue()["reservations"].values()
            if item.get("state") in {"reserved", "launched"}
        ]
        self.assertEqual(
            sorted(item["task_id"] for item in active),
            ["A-FIRST", "A-SECOND"],
        )

    def test_quota_cooldown_and_inactive_registration(self):
        self.fixture.bind("PROJECT-A")
        self.fixture.bind("PROJECT-B")
        self.fixture.register(
            self.fixture.task("B-HOLDER", "PROJECT-B"),
            self.fixture.task("A-TASK", "PROJECT-A"),
        )
        store = self.fixture.store()
        holder = store.try_acquire(
            "B-HOLDER", keys=self.fixture.keys(capacity=1), owner="owner-b"
        )
        self.assertIsNotNone(holder)
        self.activate_solo(store, "PROJECT-A")
        self.assertIsNone(
            store.try_acquire(
                "A-TASK",
                keys=self.fixture.keys(capacity=1),
                owner="scheduler",
                scheduled=True,
            )
        )
        blocked = next(
            item for item in store.read_queue(
                keys=self.fixture.keys(capacity=1),
                resources=self.fixture.resources,
            )["tasks"]
            if item["task_id"] == "A-TASK"
        )
        self.assertIn(
            "no valid key has provider capacity",
            blocked["block_reasons"],
        )

        store.release(
            holder["reservation_id"],
            owner="owner-b",
            owned_processes_stopped=True,
        )
        cooling = self.fixture.keys(
            capacity=1,
            cooldown_until=self.fixture.clock.value + 60,
        )
        self.assertIsNone(
            store.try_acquire(
                "A-TASK",
                keys=cooling,
                owner="scheduler",
                scheduled=True,
            )
        )
        self.fixture.clock.value += 61
        acquired = store.try_acquire(
            "A-TASK",
            keys=self.fixture.keys(capacity=1, cooldown_until=0),
            owner="scheduler",
            scheduled=True,
        )
        self.assertEqual(acquired["task_id"], "A-TASK")

    def test_switching_back_restores_multi_project_fairness_markers(self):
        self.fixture.bind("PROJECT-A")
        self.fixture.bind("PROJECT-B")
        self.fixture.register(
            self.fixture.task("A-ACTIVE", "PROJECT-A", cpu=4),
            self.fixture.task("B-FIRST", "PROJECT-B"),
            self.fixture.task("A-SECOND", "PROJECT-A"),
        )
        store = self.fixture.store()
        self.activate_solo(store, "PROJECT-A")
        first = store.try_acquire(
            "A-ACTIVE", keys=self.fixture.keys(), owner="owner-a"
        )
        self.assertIsNotNone(first)
        state = store._read_state()
        self.assertTrue(state["project_requests"])
        self.assertTrue(state["project_grants"])

        store.set_scheduler_mode("MULTI_BOSS", actor="native_owner")
        state = store._read_state()
        self.assertEqual(state["scheduler_mode"]["mode"], "MULTI_BOSS")
        self.assertEqual(state["project_requests"], {})
        self.assertEqual(state["project_grants"], {})
        queue = store.read_queue(
            keys=self.fixture.keys(),
            resources=self.fixture.resources,
        )
        by_id = {item["task_id"]: item for item in queue["tasks"]}
        self.assertNotEqual(
            by_id["B-FIRST"]["scheduler_state"], "WAITING_POLICY"
        )
        self.assertNotEqual(
            by_id["A-SECOND"]["scheduler_state"], "WAITING_POLICY"
        )

    def test_workload_groups_are_bounded_and_mode_contains_no_secret(self):
        self.fixture.bind("PROJECT-000")
        tasks = []
        for index in range(35):
            project = f"PROJECT-{index:03d}"
            self.fixture.bind(project)
            tasks.append(
                self.fixture.task(f"TASK-{index:03d}", project)
            )
        self.fixture.register(*tasks)
        store = self.fixture.store()
        self.activate_solo(store, "PROJECT-000")
        queue = store.read_queue(
            keys=self.fixture.keys(),
            resources=self.fixture.resources,
        )
        waiting = queue["workload"]["waiting_by_project"]
        self.assertLessEqual(len(waiting), 33)
        self.assertIn("_other_projects", waiting)
        payload = json.dumps({
            "scheduler_mode": queue["scheduler_mode"],
            "workload": queue["workload"],
        })
        self.assertNotIn("public-key", payload)
        self.assertNotIn(str(self.fixture.root), payload)

    def test_scheduler_persists_policy_wait_without_launching_other_project(self):
        self.fixture.bind("PROJECT-A")
        self.fixture.bind("PROJECT-B")
        self.fixture.register(
            self.fixture.task("B-WAITING", "PROJECT-B")
        )
        store = self.fixture.store()
        self.activate_solo(store, "PROJECT-A")

        from devroom_boss import BossRegistry

        class FakeCtl:
            AdmissionStore = staticmethod(lambda root: store)
            TASK_ID_RE = __import__("re").compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
            _admission_keys = staticmethod(lambda root: SoloFixture.keys())

        registry = BossRegistry(self.fixture.root)
        registry.admission_paused = lambda binding: False
        result = scheduler._dispatch_ready(
            FakeCtl, self.fixture.root, registry
        )
        self.assertEqual(result, {"results": [], "skipped": [], "failures": []})
        row = self.fixture.store().read_queue()["tasks"][0]
        self.assertEqual(row["scheduler_state"], "WAITING_POLICY")
        self.assertIn(
            "B-WAITING",
            [item["task_id"] for item in store.read_queue()["tasks"]],
        )


if __name__ == "__main__":
    unittest.main()
