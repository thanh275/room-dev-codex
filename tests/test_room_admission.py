from concurrent.futures import ProcessPoolExecutor
import json
import multiprocessing
import sys
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
from devroom_admission import (  # noqa: E402
    AdmissionError,
    AdmissionStore,
    _darwin_memory_measurement,
    measure_host_resources,
    read_queue,
    register_task,
    register_tasks,
    release,
    resource_snapshot_scope,
    try_acquire,
)
from devroom_resource_snapshot import resource_dashboard  # noqa: E402


RESOURCE_SNAPSHOT = {
    "cpu_count": 16,
    "load_1": 0,
    "cpu_available": 16,
    "memory_total_mb": 16384,
    "memory_available_mb": 12288,
    "memory_pressure": 0.10,
    "disk_free_mb": 100000,
}


class Clock:
    def __init__(self, value=1_800_000_000):
        self.value = value

    def __call__(self):
        return self.value


def _concurrent_acquire(payload):
    root, task_id, start_at = payload
    delay = start_at - time.time()
    if delay > 0:
        time.sleep(delay)
    store = AdmissionStore(
        root,
        clock=lambda: 1_800_000_000,
        resource_provider=lambda: dict(RESOURCE_SNAPSHOT),
    )
    return store.try_acquire(
        task_id,
        keys=[{"id": "key-one", "max_concurrency": 1}],
        owner=f"process-{task_id}",
    )


class AdmissionFixture:
    def __init__(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.clock = Clock()

    def store(self):
        return AdmissionStore(
            self.root,
            clock=self.clock,
            resource_provider=lambda: dict(RESOURCE_SNAPSHOT),
        )

    def task(
        self,
        task_id,
        *,
        dependencies=None,
        project_id="PROJECT",
        cwd=None,
        write_paths=None,
        output_dirs=None,
        shared_resources=None,
        requirements=None,
        provider=None,
    ):
        worktree = Path(cwd) if cwd else self.root / "worktrees" / task_id
        worktree.mkdir(parents=True, exist_ok=True)
        output = self.root / "tasks" / task_id / "output"
        output.mkdir(parents=True, exist_ok=True)
        value = {
            "task_id": task_id,
            "project_id": project_id,
            "attempt": 1,
            "cwd": str(worktree),
            "worktree": str(worktree),
            "dependencies": list(dependencies or []),
            "write_paths": list(
                write_paths if write_paths is not None else [f"src/{task_id}/"]
            ),
            "output_dirs": list(output_dirs or [str(output)]),
            "shared_resources": list(shared_resources or []),
            "resource_requirements": dict(requirements or {}),
        }
        if provider:
            value["provider"] = provider
        return value

    def register(self, *tasks):
        return self.store().register_tasks(list(tasks))

    def close(self):
        self.temp.cleanup()


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.fixture = AdmissionFixture()

    def tearDown(self):
        self.fixture.close()

    def _release(self, reservation, owner=None):
        return self.fixture.store().release(
            reservation["reservation_id"],
            owner=owner or reservation["owner"],
            owned_processes_stopped=True,
        )

    def test_darwin_memory_uses_physical_total_and_distinct_vm_stat_categories(self):
        total_bytes = 128 * 1024**3
        page_size = 16 * 1024
        vm_stat = (
            "Mach Virtual Memory Statistics: (page size of 16384 bytes)\n"
            f"Pages free: {24 * 1024**3 // page_size}.\n"
            f"Pages speculative: {2 * 1024**3 // page_size}.\n"
            f"Pages inactive: {14 * 1024**3 // page_size}.\n"
            f"Pages active: {82 * 1024**3 // page_size}.\n"
            f"Pages wired down: {18 * 1024**3 // page_size}.\n"
            f"Pages occupied by compressor: {4 * 1024**3 // page_size}.\n"
        )
        with mock.patch(
            "devroom_admission.subprocess.check_output",
            side_effect=[str(total_bytes), vm_stat],
        ) as check_output:
            measured = _darwin_memory_measurement()
        self.assertEqual(
            [item.args[0] for item in check_output.call_args_list],
            [["sysctl", "-n", "hw.memsize"], ["vm_stat"]],
        )
        self.assertEqual(measured["memory_total_mb"], 131072.0)
        self.assertEqual(measured["memory_used_mb"], 106496.0)
        self.assertEqual(measured["memory_free_mb"], 24576.0)
        self.assertEqual(measured["memory_speculative_mb"], 2048.0)
        self.assertEqual(measured["memory_inactive_mb"], 14336.0)
        self.assertEqual(measured["memory_reclaimable_mb"], 16384.0)
        self.assertEqual(measured["memory_available_mb"], 40960.0)
        self.assertEqual(measured["memory_active_mb"], 83968.0)
        self.assertEqual(measured["memory_wired_mb"], 18432.0)
        self.assertEqual(measured["memory_compressor_mb"], 4096.0)
        self.assertEqual(measured["memory_nonreclaimable_mb"], 106496.0)
        self.assertEqual(
            measured["memory_measurement"],
            "macos_hw_memsize_vm_stat",
        )

    def test_darwin_memory_falls_back_to_exact_physical_page_total(self):
        vm_stat = (
            "Mach Virtual Memory Statistics: (page size of 16384 bytes)\n"
            "Pages free: 393216.\n"
            "Pages speculative: 131072.\n"
            "Pages inactive: 917504.\n"
        )
        with mock.patch(
            "devroom_admission.subprocess.check_output",
            side_effect=[OSError("denied"), vm_stat],
        ), mock.patch(
            "devroom_admission.os.sysconf",
            side_effect=[16384, 8388608],
        ):
            measured = _darwin_memory_measurement()
        self.assertEqual(measured["memory_total_mb"], 131072.0)
        self.assertEqual(measured["memory_available_mb"], 22528.0)
        self.assertEqual(
            measured["memory_measurement"],
            "macos_phys_pages_vm_stat",
        )

    def test_concurrent_processes_cannot_exceed_one_key_capacity(self):
        tasks = [self.fixture.task(f"TASK-{index}") for index in range(4)]
        self.fixture.register(*tasks)
        start_at = time.time() + 0.4
        payloads = [
            (str(self.fixture.root), task["task_id"], start_at) for task in tasks
        ]
        context = multiprocessing.get_context("spawn")
        with ProcessPoolExecutor(max_workers=4, mp_context=context) as executor:
            reservations = list(executor.map(_concurrent_acquire, payloads))

        winners = [item for item in reservations if item is not None]
        self.assertEqual(len(winners), 1, reservations)
        queue = self.fixture.store().read_queue()
        active = [
            item
            for item in queue["reservations"].values()
            if item["state"] in {"reserved", "launched"}
        ]
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["key_id"], "key-one")

    def test_round_robin_cursor_survives_new_store_instance(self):
        self.fixture.register(
            self.fixture.task("TASK-A"),
            self.fixture.task("TASK-B"),
        )
        keys = ["key-one", "key-two"]
        first = self.fixture.store().try_acquire(
            "TASK-A", keys=keys, owner="owner-a"
        )
        second = AdmissionStore(
            self.fixture.root,
            clock=self.fixture.clock,
            resource_provider=lambda: dict(RESOURCE_SNAPSHOT),
        ).try_acquire("TASK-B", keys=keys, owner="owner-b")

        self.assertEqual(first["key_id"], "key-one")
        self.assertEqual(second["key_id"], "key-two")
        queue = self.fixture.store().read_queue()
        self.assertEqual(queue["key_cursor"], "key-two")

    def test_dependency_queue_skips_blocked_task_and_keeps_independent_work_moving(self):
        self.fixture.register(
            self.fixture.task("TASK-A"),
            self.fixture.task("TASK-B", dependencies=["TASK-A"]),
            self.fixture.task("TASK-C"),
        )
        store = self.fixture.store()
        self.assertIsNone(
            store.try_acquire("TASK-B", keys=["key-one"], owner="owner")
        )

        first = store.try_acquire(keys=["key-one"], owner="owner-a")
        self.assertEqual(first["task_id"], "TASK-A")
        self._release(first, "owner-a")

        independent = store.try_acquire(keys=["key-one"], owner="owner-c")
        self.assertEqual(independent["task_id"], "TASK-C")
        self._release(independent, "owner-c")

        self.assertIsNone(
            store.try_acquire("TASK-B", keys=["key-one"], owner="owner-b")
        )
        store.mark_accepted("TASK-A")
        dependent = store.try_acquire("TASK-B", keys=["key-one"], owner="owner-b")
        self.assertEqual(dependent["task_id"], "TASK-B")

    def test_graph_registration_is_transactional_and_rejects_unknown_or_cycles(self):
        store = self.fixture.store()
        with self.assertRaisesRegex(AdmissionError, "Unknown dependencies"):
            store.register_tasks(
                [
                    self.fixture.task("TASK-A"),
                    self.fixture.task("TASK-B", dependencies=["MISSING"]),
                ]
            )
        self.assertEqual(store.read_queue()["tasks"], [])

        with self.assertRaisesRegex(AdmissionError, "cycle"):
            store.register_tasks(
                [
                    self.fixture.task("TASK-A", dependencies=["TASK-B"]),
                    self.fixture.task("TASK-B", dependencies=["TASK-A"]),
                ]
            )
        self.assertEqual(store.read_queue()["tasks"], [])

    def test_same_cwd_and_absolute_output_scopes_are_exclusive(self):
        shared_cwd = self.fixture.root / "shared-worktree"
        first = self.fixture.task("TASK-A", cwd=shared_cwd)
        second = self.fixture.task("TASK-B", cwd=shared_cwd)
        self.fixture.register(first, second)
        store = self.fixture.store()
        reservation = store.try_acquire("TASK-A", keys=["key-one"], owner="owner")
        self.assertIsNone(
            store.try_acquire("TASK-B", keys=["key-one"], owner="owner")
        )
        self._release(reservation)

        shared_output = self.fixture.root / "shared-output"
        shared_output.mkdir()
        third = self.fixture.task(
            "TASK-C",
            output_dirs=[str(shared_output)],
        )
        fourth = self.fixture.task(
            "TASK-D",
            output_dirs=[str(shared_output)],
        )
        store.register_tasks([third, fourth])
        reservation = store.try_acquire("TASK-C", keys=["key-one"], owner="owner")
        self.assertIsNone(
            store.try_acquire("TASK-D", keys=["key-one"], owner="owner")
        )
        self._release(reservation)

    def test_relative_scope_resolving_through_symlink_cannot_escape_worktree(self):
        worktree = self.fixture.root / "worktrees" / "TASK-SYMLINK"
        work = worktree / "work"
        outside = self.fixture.root / "outside"
        work.mkdir(parents=True)
        outside.mkdir()
        (work / "escape").symlink_to(outside, target_is_directory=True)
        task = self.fixture.task(
            "TASK-SYMLINK",
            cwd=worktree,
            write_paths=["work/escape/src/"],
        )

        with self.assertRaisesRegex(AdmissionError, "escapes the task worktree"):
            self.fixture.store().register_task(task)
        self.assertEqual(self.fixture.store().read_queue()["tasks"], [])

    def test_write_and_output_scopes_intersect_across_scope_kinds(self):
        scope_root = self.fixture.root / "scope-cross-check"
        store = self.fixture.store()
        store.register_tasks(
            [
                self.fixture.task(
                    "TASK-WRITE",
                    write_paths=[str(scope_root / "shared")],
                ),
                self.fixture.task(
                    "TASK-OUTPUT",
                    output_dirs=[str(scope_root / "shared" / "child")],
                ),
            ]
        )
        reservation = store.try_acquire(
            "TASK-WRITE", keys=["key-one"], owner="owner-write"
        )
        self.assertIsNone(
            store.try_acquire("TASK-OUTPUT", keys=["key-one"], owner="owner-output")
        )
        self._release(reservation, "owner-write")

        store.register_tasks(
            [
                self.fixture.task(
                    "TASK-OUTPUT-PARENT",
                    output_dirs=[str(scope_root / "reverse")],
                ),
                self.fixture.task(
                    "TASK-WRITE-CHILD",
                    write_paths=[str(scope_root / "reverse" / "child")],
                ),
            ]
        )
        reservation = store.try_acquire(
            "TASK-OUTPUT-PARENT",
            keys=["key-one"],
            owner="owner-output-parent",
        )
        self.assertIsNone(
            store.try_acquire("TASK-WRITE-CHILD", keys=["key-one"], owner="owner-child")
        )
        self._release(reservation, "owner-output-parent")

        store.register_tasks(
            [
                self.fixture.task(
                    "TASK-SIBLING-WRITE",
                    write_paths=[str(scope_root / "files" / "a.txt")],
                ),
                self.fixture.task(
                    "TASK-SIBLING-OUTPUT",
                    output_dirs=[str(scope_root / "files" / "b.txt")],
                ),
            ]
        )
        first = store.try_acquire(
            "TASK-SIBLING-WRITE", keys=["key-one"], owner="owner-a"
        )
        second = store.try_acquire(
            "TASK-SIBLING-OUTPUT", keys=["key-two"], owner="owner-b"
        )
        self.assertIsNotNone(first)
        self.assertIsNotNone(second)

    def test_accepted_registration_requires_accepted_dependencies_atomically(self):
        store = self.fixture.store()
        store.register_task(self.fixture.task("TASK-PREREQ"))
        with self.assertRaisesRegex(AdmissionError, "unaccepted dependencies"):
            store.register_task(
                self.fixture.task("TASK-BLOCKED", dependencies=["TASK-PREREQ"]),
                accepted=True,
            )
        self.assertEqual(
            [task["task_id"] for task in store.read_queue()["tasks"]],
            ["TASK-PREREQ"],
        )

        accepted = store.register_tasks(
            [
                self.fixture.task("TASK-BATCH-A"),
                self.fixture.task("TASK-BATCH-B", dependencies=["TASK-BATCH-A"]),
            ],
            accepted=True,
        )
        self.assertEqual([task["status"] for task in accepted], ["accepted", "accepted"])

    def test_mark_accepted_refuses_an_active_reservation(self):
        store = self.fixture.store()
        store.register_task(self.fixture.task("TASK-ACTIVE"))
        reservation = store.try_acquire(
            "TASK-ACTIVE", keys=["key-one"], owner="owner"
        )
        with self.assertRaisesRegex(AdmissionError, "active reservation"):
            store.mark_accepted("TASK-ACTIVE")
        self._release(reservation)
        accepted = store.mark_accepted("TASK-ACTIVE")
        self.assertEqual(accepted["status"], "accepted")

    def test_merge_resource_and_shared_resources_are_exclusive_per_target(self):
        self.fixture.register(
            self.fixture.task("TASK-A", shared_resources=["merge:main"]),
            self.fixture.task("TASK-B", shared_resources=["merge:main"]),
            self.fixture.task("TASK-C", shared_resources=["merge:release"]),
        )
        store = self.fixture.store()
        first = store.try_acquire("TASK-A", keys=["key-one"], owner="owner-a")
        self.assertIsNone(
            store.try_acquire("TASK-B", keys=["key-one"], owner="owner-b")
        )
        second = store.try_acquire("TASK-C", keys=["key-two"], owner="owner-c")
        self.assertIsNotNone(second)
        self.assertNotEqual(first["reservation_id"], second["reservation_id"])

    def test_cross_worktree_relative_source_scope_overlap_is_detected(self):
        self.fixture.register(
            self.fixture.task(
                "TASK-A",
                project_id="SAME",
                write_paths=["src/shared/"],
            ),
            self.fixture.task(
                "TASK-B",
                project_id="SAME",
                write_paths=["src/shared/module.py"],
            ),
            self.fixture.task(
                "TASK-C",
                project_id="OTHER",
                write_paths=["src/shared/"],
            ),
        )
        store = self.fixture.store()
        first = store.try_acquire("TASK-A", keys=["key-one"], owner="owner-a")
        self.assertIsNone(
            store.try_acquire("TASK-B", keys=["key-one"], owner="owner-b")
        )
        other_project = store.try_acquire(
            "TASK-C", keys=["key-two"], owner="owner-c"
        )
        self.assertIsNotNone(other_project)
        self.assertEqual(first["write_scopes"][0]["relative"], "src/shared")

    def test_one_key_can_share_within_declared_capacity(self):
        tasks = [self.fixture.task(f"TASK-{index}") for index in range(3)]
        self.fixture.register(*tasks)
        store = self.fixture.store()
        keys = [{"id": "key-one", "max_concurrency": 2}]
        first = store.try_acquire("TASK-0", keys=keys, owner="owner-0")
        second = store.try_acquire("TASK-1", keys=keys, owner="owner-1")
        third = store.try_acquire("TASK-2", keys=keys, owner="owner-2")

        self.assertEqual(first["key_id"], "key-one")
        self.assertEqual(second["key_id"], "key-one")
        self.assertIsNone(third)

    def test_multiple_keys_are_unique_by_default(self):
        tasks = [self.fixture.task(f"TASK-{index}") for index in range(3)]
        self.fixture.register(*tasks)
        store = self.fixture.store()
        keys = ["key-one", "key-two"]
        first = store.try_acquire("TASK-0", keys=keys, owner="owner-0")
        second = store.try_acquire("TASK-1", keys=keys, owner="owner-1")
        third = store.try_acquire("TASK-2", keys=keys, owner="owner-2")

        self.assertEqual({first["key_id"], second["key_id"]}, {"key-one", "key-two"})
        self.assertIsNone(third)

    def test_key_mapping_is_stable_and_missing_mapping_fails_safe(self):
        self.fixture.register(
            self.fixture.task("TASK-A"),
            self.fixture.task("TASK-B"),
        )
        first_store = self.fixture.store()
        first = first_store.try_acquire(
            "TASK-A", keys=["key-one", "key-two"], owner="owner-a"
        )
        self._release(first, "owner-a")
        second = first_store.try_acquire(
            "TASK-B", keys=["key-one", "key-two"], owner="owner-b"
        )
        self.assertEqual(first["key_id"], "key-one")
        self.assertEqual(second["key_id"], "key-two")

        restarted = self.fixture.store()
        resumed = restarted.try_acquire(
            "TASK-A", keys=["key-one", "key-two"], owner="owner-a2"
        )
        self.assertEqual(resumed["key_id"], "key-one")
        self._release(resumed, "owner-a2")

        with self.assertRaisesRegex(AdmissionError, "no longer in inventory"):
            restarted.try_acquire("TASK-A", keys=["key-two"], owner="owner-a3")

    def test_release_gate_and_restart_adoption_preserve_ownership(self):
        self.fixture.register(self.fixture.task("TASK-A"))
        store = self.fixture.store()
        reservation = store.try_acquire("TASK-A", keys=["key-one"], owner="old")
        with self.assertRaisesRegex(AdmissionError, "explicit proof"):
            store.release(
                reservation["reservation_id"],
                owner="old",
                owned_processes_stopped=False,
            )
        queue = store.read_queue()
        self.assertEqual(
            queue["reservations"][reservation["reservation_id"]]["state"],
            "reserved",
        )

        adopted = store.adopt_reservation(
            reservation["reservation_id"],
            owner="new",
            owned_processes=[{"pid": 4242, "fingerprint": "codex-server-exact"}],
        )
        self.assertEqual(adopted["state"], "launched")
        with self.assertRaisesRegex(AdmissionError, "owner does not match"):
            store.release(
                reservation["reservation_id"],
                owner="old",
                owned_processes_stopped=True,
            )
        released = store.release(
            reservation["reservation_id"],
            owner="new",
            owned_processes_stopped=True,
        )
        self.assertEqual(released["state"], "released")

    def test_live_resource_measurements_and_provider_cooldown_gate_admission(self):
        self.fixture.register(
            self.fixture.task(
                "TASK-MEMORY",
                requirements={"cpu": 1, "memory_mb": 4096},
            )
        )
        low_memory = dict(RESOURCE_SNAPSHOT)
        low_memory["memory_available_mb"] = 1024
        low_memory["memory_pressure"] = 0.5
        store = AdmissionStore(
            self.fixture.root,
            clock=self.fixture.clock,
            resource_provider=lambda: low_memory,
        )
        self.assertIsNone(
            store.try_acquire("TASK-MEMORY", keys=["key-one"], owner="owner")
        )

        pressure_task = self.fixture.task(
            "TASK-PRESSURE",
            requirements={"cpu": 1, "max_memory_pressure": 0.2},
        )
        store.register_task(pressure_task)
        self.assertIsNone(
            store.try_acquire("TASK-PRESSURE", keys=["key-one"], owner="owner")
        )

        normal = self.fixture.store()
        cooling = [
            {
                "id": "key-one",
                "cooldown_until": self.fixture.clock.value + 60,
            }
        ]
        self.assertIsNone(
            normal.try_acquire("TASK-MEMORY", keys=cooling, owner="owner")
        )

    def test_host_capacity_is_limited_by_live_cpu_without_fixed_worker_ceiling(self):
        tasks = [
            self.fixture.task(
                f"TASK-{index}",
                requirements={"cpu": 1, "memory_mb": 512},
            )
            for index in range(3)
        ]
        self.fixture.register(*tasks)
        resources = dict(RESOURCE_SNAPSHOT)
        resources.update(
            {
                "cpu_count": 2,
                "cpu_available": 2,
                "load_1": 0,
                "memory_available_mb": 100000,
            }
        )
        store = AdmissionStore(
            self.fixture.root,
            clock=self.fixture.clock,
            resource_provider=lambda: resources,
        )
        keys = [{"id": "key-one"}]
        first = store.try_acquire("TASK-0", keys=keys, owner="owner-0")
        second = store.try_acquire("TASK-1", keys=keys, owner="owner-1")
        third = store.try_acquire("TASK-2", keys=keys, owner="owner-2")
        self.assertIsNotNone(first)
        self.assertIsNotNone(second)
        self.assertIsNone(third)

    def test_measured_headroom_and_commitments_are_not_subtracted_twice(self):
        resources = {
            "cpu_count": 4,
            "cpu_total": 4,
            "cpu_available": 2,
            "memory_total_mb": 8000,
            "memory_available_mb": 2000,
            "disk_total_mb": 10000,
            "disk_free_mb": 5000,
        }
        self.fixture.register(
            self.fixture.task(
                "TASK-ACTIVE",
                requirements={"cpu": 2, "memory_mb": 1500, "disk_mb": 1000},
            ),
            self.fixture.task(
                "TASK-NEXT",
                requirements={"cpu": 2, "memory_mb": 1000, "disk_mb": 1000},
            ),
        )
        store = AdmissionStore(
            self.fixture.root,
            clock=self.fixture.clock,
            resource_provider=lambda: dict(resources),
        )
        first = store.try_acquire(
            "TASK-ACTIVE",
            keys=[{"id": "key-one", "max_concurrency": 2}],
            owner="owner-a",
        )
        second = store.try_acquire(
            "TASK-NEXT",
            keys=[{"id": "key-one", "max_concurrency": 2}],
            owner="owner-b",
        )
        self.assertIsNotNone(first)
        self.assertIsNotNone(second)
        diagnostics = second["resource_accounting"]["dimensions"]["memory_mb"]
        self.assertEqual(diagnostics["observed_headroom"], 2000)
        self.assertEqual(diagnostics["committed"], 1500)
        self.assertEqual(diagnostics["available"], 2000)

    def test_load_one_is_telemetry_not_cpu_utilization(self):
        self.fixture.register(
            self.fixture.task(
                "TASK-CPU-BUDGET",
                requirements={"cpu": 4, "memory_mb": 256, "disk_mb": 64},
            )
        )
        resources = {
            "cpu_count": 4,
            "cpu_total": 4,
            "load_1": 99,
            "memory_total_mb": 8000,
            "memory_available_mb": 4000,
            "disk_total_mb": 10000,
            "disk_free_mb": 5000,
        }
        store = AdmissionStore(
            self.fixture.root,
            clock=self.fixture.clock,
            resource_provider=lambda: dict(resources),
        )
        reservation = store.try_acquire(
            "TASK-CPU-BUDGET", keys=["key-one"], owner="owner"
        )
        self.assertIsNotNone(reservation)
        dimension = reservation["resource_accounting"]["dimensions"]["cpu"]
        self.assertIsNone(dimension["observed_headroom"])
        self.assertEqual(dimension["source"], "load-is-not-utilization")

    def test_unmeasured_required_dimension_fails_closed(self):
        self.fixture.register(
            self.fixture.task(
                "TASK-UNMEASURED",
                requirements={"cpu": 1, "memory_mb": 256, "disk_mb": 64},
            )
        )
        resources = {
            "memory_total_mb": 8000,
            "memory_available_mb": 4000,
            "disk_total_mb": 10000,
            "disk_free_mb": 5000,
        }
        store = AdmissionStore(
            self.fixture.root,
            clock=self.fixture.clock,
            resource_provider=lambda: dict(resources),
        )
        self.assertIsNone(
            store.try_acquire("TASK-UNMEASURED", keys=["key-one"], owner="owner")
        )
        row = store.read_queue(keys=["key-one"], resources=resources)["tasks"][0]
        self.assertIn("live CPU headroom is unmeasured", row["block_reasons"])

    def test_stale_measurements_do_not_authorize_new_work(self):
        self.fixture.register(
            self.fixture.task(
                "TASK-STALE",
                requirements={"cpu": 1, "memory_mb": 256, "disk_mb": 64},
            )
        )
        resources = {
            "measured_at": "1970-01-01T00:00:00Z",
            "cpu_count": 4,
            "cpu_total": 4,
            "cpu_available": 4,
            "memory_total_mb": 8000,
            "memory_available_mb": 8000,
            "disk_total_mb": 10000,
            "disk_free_mb": 10000,
        }
        store = AdmissionStore(
            self.fixture.root,
            clock=self.fixture.clock,
            resource_provider=lambda: dict(resources),
        )
        self.assertIsNone(
            store.try_acquire("TASK-STALE", keys=["key-one"], owner="owner")
        )
        row = store.read_queue(keys=["key-one"], resources=store._resource_snapshot())[
            "tasks"
        ][0]
        self.assertTrue(row["resource_diagnostics"]["measurement_stale"])
        self.assertIn("live CPU headroom is unmeasured", row["block_reasons"])

    def test_memory_pressure_is_distinct_from_low_occupancy(self):
        self.fixture.register(
            self.fixture.task(
                "TASK-PRESSURE",
                requirements={"cpu": 1, "memory_mb": 256, "max_memory_pressure": 0.2},
            )
        )
        resources = {
            **{
                key: value
                for key, value in RESOURCE_SNAPSHOT.items()
                if key != "memory_pressure"
            },
            "memory_available_mb": 7600,
            "memory_used_mb": 400,
            "memory_pressure_state": "critical",
        }
        store = AdmissionStore(
            self.fixture.root,
            clock=self.fixture.clock,
            resource_provider=lambda: dict(resources),
        )
        self.assertIsNone(
            store.try_acquire("TASK-PRESSURE", keys=["key-one"], owner="owner")
        )
        row = store.read_queue(keys=["key-one"], resources=resources)["tasks"][0]
        self.assertIn("live memory pressure exceeds task limit", row["block_reasons"])
        self.assertLess(
            row["resource_diagnostics"]["dimensions"]["memory_mb"]["actual_used"] / 8000,
            0.1,
        )

    def test_admission_respects_demand_target_in_the_cpu_contention_domain(self):
        resources = {
            "cpu_count": 4,
            "cpu_total": 4,
            "cpu_available": 4,
            "memory_total_mb": 8000,
            "memory_available_mb": 8000,
            "disk_total_mb": 100000,
            "disk_free_mb": 100000,
        }
        tasks = [
            self.fixture.task(
                "A-ACTIVE",
                project_id="A",
                requirements={"cpu": 1, "memory_mb": 5600, "disk_mb": 100},
            ),
            self.fixture.task(
                "B-ACTIVE",
                project_id="B",
                requirements={"cpu": 2, "memory_mb": 400, "disk_mb": 100},
            ),
            self.fixture.task(
                "A-NEXT",
                project_id="A",
                requirements={"cpu": 1, "memory_mb": 500, "disk_mb": 100},
            ),
            self.fixture.task(
                "B-NEXT",
                project_id="B",
                requirements={"cpu": 1, "memory_mb": 500, "disk_mb": 100},
            ),
        ]
        self.fixture.register(*tasks)
        store = AdmissionStore(
            self.fixture.root,
            clock=self.fixture.clock,
            resource_provider=lambda: dict(resources),
        )
        keys = [{"id": "key-one", "max_concurrency": 10}]
        self.assertIsNotNone(
            store.try_acquire("A-ACTIVE", keys=keys, owner="owner-a")
        )
        self.assertIsNotNone(
            store.try_acquire("B-ACTIVE", keys=keys, owner="owner-b")
        )
        selected = store.try_acquire(keys=keys, owner="owner-next")
        # B already holds its two-core target. A needs one more core, and
        # B's small RAM demand is fully reflected in the independent RAM target.
        self.assertEqual(selected["task_id"], "A-NEXT")

    def test_continuation_hold_covers_existing_packet_until_verified_plan(self):
        import hashlib

        root = self.fixture.root.resolve()
        project = "lab-project"
        task_id = "PENDING-CONTINUATION"
        checkpoint = root / "PROJECTS" / project / "checkpoint.json"
        checkpoint.parent.mkdir(parents=True)
        config = root / "config" / "room.json"
        config.parent.mkdir()
        config.write_text(json.dumps({"scheduler": {"resource_policy": {
            "continuation_tasks": {task_id: project}
        }}}))
        task = self.fixture.task(task_id, project_id=project)
        self.fixture.register(dict(task, project_checkpoint=str(checkpoint)))
        store = self.fixture.store()
        self.assertIsNone(store.try_acquire(task_id, keys=["key"], owner="boss"))

        plan = checkpoint.with_name("plan.md")
        plan.write_text("reviewed plan", encoding="utf-8")
        marker = {
            "gate_a": "PASS",
            "gate_b": "PASS",
            "plan_reviewed": True,
            "plan_receipt": {
                "path": str(plan.relative_to(root)),
                "sha256": hashlib.sha256(plan.read_bytes()).hexdigest(),
            },
        }
        checkpoint.write_text(json.dumps({"project_id": project, "continuation_v3": marker}))
        plan.write_text("changed since review", encoding="utf-8")
        self.assertIsNone(store.try_acquire(task_id, keys=["key"], owner="boss"))
        plan.write_text("reviewed plan", encoding="utf-8")
        self.assertIsNotNone(store.try_acquire(task_id, keys=["key"], owner="boss"))

    def test_external_shortage_does_not_freeze_room(self):
        resources = {
            "cpu_count": 4,
            "cpu_total": 4,
            "cpu_available": 2,
            "memory_total_mb": 8000,
            "memory_available_mb": 8000,
            "disk_total_mb": 10000,
            "disk_free_mb": 10000,
        }
        self.fixture.register(
            self.fixture.task(
                "OLDER-LARGE",
                project_id="A",
                requirements={"cpu": 3, "memory_mb": 500, "disk_mb": 100},
            ),
            self.fixture.task(
                "NEWER-SMALL",
                project_id="B",
                requirements={"cpu": 1, "memory_mb": 500, "disk_mb": 100},
            ),
        )
        store = AdmissionStore(
            self.fixture.root,
            clock=self.fixture.clock,
            resource_provider=lambda: dict(resources),
        )
        now = self.fixture.clock.value
        with store._locked():
            state = store._read_state()
            state["tasks"]["OLDER-LARGE"]["registered_at"] = time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 500)
            )
            store._write_state(state)
        selected = store.try_acquire(keys=["key-one"], owner="owner-work")
        self.assertEqual(selected["task_id"], "NEWER-SMALL")

    def test_explicit_acquire_defers_to_recent_eligible_project_contender(self):
        resources = {
            "cpu_count": 2,
            "cpu_available": 2,
            "memory_total_mb": 8000,
            "memory_available_mb": 8000,
            "disk_total_mb": 10000,
            "disk_free_mb": 10000,
        }
        self.fixture.register(
            self.fixture.task(
                "ALPHA-FIRST",
                project_id="ALPHA",
                shared_resources=["laboratory"],
                requirements={"cpu": 1, "memory_mb": 500, "disk_mb": 100},
            ),
            self.fixture.task(
                "ALPHA-SECOND",
                project_id="ALPHA",
                shared_resources=["laboratory"],
                requirements={"cpu": 1, "memory_mb": 500, "disk_mb": 100},
            ),
            self.fixture.task(
                "BETA-FIRST",
                project_id="BETA",
                shared_resources=["laboratory"],
                requirements={"cpu": 1, "memory_mb": 500, "disk_mb": 100},
            ),
        )
        store = AdmissionStore(
            self.fixture.root,
            clock=self.fixture.clock,
            resource_provider=lambda: dict(resources),
        )
        keys = ["key-one", "key-two"]
        first = store.try_acquire("ALPHA-FIRST", keys=keys, owner="owner-alpha")
        self.assertIsNotNone(first)
        self.assertIsNone(
            store.try_acquire("BETA-FIRST", keys=keys, owner="owner-beta")
        )
        self._release(first, "owner-alpha")
        store.mark_accepted("ALPHA-FIRST")

        self.assertIsNone(
            store.try_acquire("ALPHA-SECOND", keys=keys, owner="owner-alpha")
        )
        selected = store.try_acquire(
            "BETA-FIRST", keys=keys, owner="owner-beta"
        )
        self.assertEqual(selected["task_id"], "BETA-FIRST")

    def test_scheduled_explicit_acquire_keeps_global_coordinator_choice(self):
        resources = {
            "cpu_count": 2,
            "cpu_available": 2,
            "memory_total_mb": 8000,
            "memory_available_mb": 8000,
            "disk_total_mb": 10000,
            "disk_free_mb": 10000,
        }
        self.fixture.register(
            self.fixture.task(
                "ALPHA-FIRST",
                project_id="ALPHA",
                shared_resources=["laboratory"],
                requirements={"cpu": 1, "memory_mb": 500, "disk_mb": 100},
            ),
            self.fixture.task(
                "ALPHA-SECOND",
                project_id="ALPHA",
                shared_resources=["laboratory"],
                requirements={"cpu": 1, "memory_mb": 500, "disk_mb": 100},
            ),
            self.fixture.task(
                "BETA-FIRST",
                project_id="BETA",
                shared_resources=["laboratory"],
                requirements={"cpu": 1, "memory_mb": 500, "disk_mb": 100},
            ),
        )
        store = AdmissionStore(
            self.fixture.root,
            clock=self.fixture.clock,
            resource_provider=lambda: dict(resources),
        )
        keys = ["key-one", "key-two"]
        first = store.try_acquire("ALPHA-FIRST", keys=keys, owner="owner-alpha")
        self.assertIsNotNone(first)
        self.assertIsNone(
            store.try_acquire("BETA-FIRST", keys=keys, owner="owner-beta")
        )
        self._release(first, "owner-alpha")
        store.mark_accepted("ALPHA-FIRST")

        selected = store.try_acquire(
            "ALPHA-SECOND",
            keys=keys,
            owner="scheduler",
            scheduled=True,
        )
        self.assertEqual(selected["task_id"], "ALPHA-SECOND")

    def test_explicit_acquire_is_work_conserving_when_contender_cannot_fit(self):
        resources = {
            "cpu_count": 2,
            "cpu_available": 2,
            "memory_total_mb": 8000,
            "memory_available_mb": 8000,
            "disk_total_mb": 10000,
            "disk_free_mb": 10000,
        }
        self.fixture.register(
            self.fixture.task(
                "ALPHA-FIRST",
                project_id="ALPHA",
                shared_resources=["laboratory"],
                requirements={"cpu": 1, "memory_mb": 500, "disk_mb": 100},
            ),
            self.fixture.task(
                "ALPHA-SECOND",
                project_id="ALPHA",
                shared_resources=["laboratory"],
                requirements={"cpu": 1, "memory_mb": 500, "disk_mb": 100},
            ),
            self.fixture.task(
                "BETA-TOO-LARGE",
                project_id="BETA",
                shared_resources=["laboratory"],
                requirements={"cpu": 3, "memory_mb": 500, "disk_mb": 100},
            ),
        )
        store = AdmissionStore(
            self.fixture.root,
            clock=self.fixture.clock,
            resource_provider=lambda: dict(resources),
        )
        keys = ["key-one", "key-two"]
        first = store.try_acquire("ALPHA-FIRST", keys=keys, owner="owner-alpha")
        self.assertIsNotNone(first)
        self.assertIsNone(
            store.try_acquire("BETA-TOO-LARGE", keys=keys, owner="owner-beta")
        )
        self._release(first, "owner-alpha")
        store.mark_accepted("ALPHA-FIRST")

        selected = store.try_acquire(
            "ALPHA-SECOND", keys=keys, owner="owner-alpha"
        )
        self.assertEqual(selected["task_id"], "ALPHA-SECOND")

    def test_aged_guard_holds_while_live_commitment_can_be_released(self):
        resources = {
            "cpu_count": 4,
            "cpu_total": 4,
            "cpu_available": 4,
            "memory_total_mb": 8000,
            "memory_available_mb": 8000,
            "disk_total_mb": 10000,
            "disk_free_mb": 10000,
        }
        self.fixture.register(
            self.fixture.task(
                "LIVE-HOLDER",
                project_id="H",
                requirements={"cpu": 2, "memory_mb": 500, "disk_mb": 100},
            ),
            self.fixture.task(
                "AGED-LARGE",
                project_id="A",
                requirements={"cpu": 3, "memory_mb": 500, "disk_mb": 100},
            ),
            self.fixture.task(
                "SMALL-CANDIDATE",
                project_id="B",
                requirements={"cpu": 1, "memory_mb": 500, "disk_mb": 100},
            ),
        )
        store = AdmissionStore(
            self.fixture.root,
            clock=self.fixture.clock,
            resource_provider=lambda: dict(resources),
        )
        keys = [{"id": "key-one", "max_concurrency": 3}]
        holder = store.try_acquire(
            "LIVE-HOLDER", keys=keys, owner="owner-holder"
        )
        with store._locked():
            state = store._read_state()
            state["tasks"]["AGED-LARGE"]["registered_at"] = time.strftime(
                "%Y-%m-%dT%H:%M:%SZ",
                time.gmtime(self.fixture.clock.value - 500),
            )
            store._write_state(state)
        self.assertIsNone(store.try_acquire(keys=keys, owner="owner-candidate"))
        self._release(holder)
        selected = store.try_acquire(keys=keys, owner="owner-aged")
        self.assertEqual(selected["task_id"], "AGED-LARGE")

    def test_aged_guard_ignores_task_waiting_on_api_cooldown(self):
        resources = {
            "cpu_count": 4,
            "cpu_total": 4,
            "cpu_available": 4,
            "memory_total_mb": 8000,
            "memory_available_mb": 8000,
            "disk_total_mb": 10000,
            "disk_free_mb": 10000,
        }
        holder_task = self.fixture.task(
            "API-HOLDER",
            project_id="H",
            requirements={"cpu": 2, "memory_mb": 500, "disk_mb": 100},
        )
        older = self.fixture.task(
            "API-COOLING",
            project_id="A",
            requirements={"cpu": 3, "memory_mb": 500, "disk_mb": 100},
        )
        candidate = self.fixture.task(
            "API-READY",
            project_id="B",
            requirements={"cpu": 1, "memory_mb": 500, "disk_mb": 100},
        )
        self.fixture.register(holder_task, older, candidate)
        store = AdmissionStore(
            self.fixture.root,
            clock=self.fixture.clock,
            resource_provider=lambda: dict(resources),
        )
        keys = [
            {"id": "key-a", "max_concurrency": 2},
            {
                "id": "key-b",
                "max_concurrency": 1,
                "cooldown_until": self.fixture.clock.value + 60,
            },
        ]
        holder = store.try_acquire(
            "API-HOLDER", keys=keys, owner="owner-holder"
        )
        with store._locked():
            state = store._read_state()
            state["tasks"]["API-COOLING"]["registered_at"] = time.strftime(
                "%Y-%m-%dT%H:%M:%SZ",
                time.gmtime(self.fixture.clock.value - 500),
            )
            state["key_mapping"]["A\0API-COOLING"] = {
                "task_id": "API-COOLING",
                "project_id": "A",
                "key_id": "key-b",
            }
            store._write_state(state)
        selected = store.try_acquire(keys=keys, owner="owner-ready")
        self.assertEqual(selected["task_id"], "API-READY")
        self._release(holder)

    def test_resource_dashboard_contract_renders_resource_and_legacy_lab_locks(self):
        task = self.fixture.task(
            "TASK-DASH",
            project_id="PROJECT-DASH",
            requirements={"cpu": 4, "memory_mb": 1024, "disk_mb": 128},
        )
        task.update(
            {
                "lab_request": {
                    "platform": "linux",
                    "arch": "arm64",
                    "capabilities": ["test"],
                    "verified_only": False,
                },
                "lab_environment": "docker-fixture",
            }
        )
        api_holder = self.fixture.task(
            "API-HOLDER",
            project_id="PROJECT-DASH",
            provider="deepseek",
            requirements={"cpu": 1, "memory_mb": 128, "disk_mb": 64},
        )
        empty_guard = self.fixture.task(
            "EMPTY-GUARD",
            project_id="PROJECT-DASH",
            requirements={"cpu": 1, "memory_mb": 256, "disk_mb": 64},
        )
        empty_guard.update(
            {
                "lab_request": task["lab_request"],
                "lab_environment": "docker-fixture",
            }
        )
        empty_runtime = self.fixture.task(
            "EMPTY-RUNTIME",
            project_id="PROJECT-DASH",
            requirements={"cpu": 1, "memory_mb": 256, "disk_mb": 64},
        )
        self.fixture.register(task, api_holder, empty_guard, empty_runtime)
        resources = {
            "cpu_count": 8,
            "cpu_total": 8,
            "cpu_available": 8,
            "memory_total_mb": 8000,
            "memory_available_mb": 2000,
            "memory_used_mb": 6000,
            "memory_free_mb": 512,
            "memory_speculative_mb": 256,
            "memory_inactive_mb": 1232,
            "memory_reclaimable_mb": 1488,
            "memory_pressure_state": "critical",
            "memory_pressure_source": "macos_ordinal_level",
            "disk_total_mb": 10000,
            "disk_free_mb": 5000,
        }
        store = AdmissionStore(
            self.fixture.root,
            clock=self.fixture.clock,
            resource_provider=lambda: dict(resources),
        )
        holder_reservation = store.try_acquire(
            "API-HOLDER",
            keys=[
                {
                    "id": "private-key-id",
                    "provider": "deepseek",
                    "max_concurrency": 1,
                }
            ],
            owner="owner-api",
        )
        self.assertIsNotNone(holder_reservation)
        inventory = {
            "schema_version": 1,
            "environments": [
                {
                    "id": "docker-fixture",
                    "name": "Docker fixture",
                    "kind": "container-runtime",
                    "platform": "linux",
                    "arch": "arm64",
                    "status": "AVAILABLE_VERIFIED",
                    "capabilities": ["test"],
                }
            ],
            "reservations": [
                {
                    "reservation_id": "RSV-DASH",
                    "environment_id": "docker-fixture",
                    "owner": "legacy-owner",
                    "released_at": None,
                }
            ],
        }
        registry_path = self.fixture.root / "runtime/boss/registry.json"
        registry_path.parent.mkdir(parents=True, exist_ok=True)
        registry_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "projects": {
                        "PROJECT-DASH": {
                            "project_id": "PROJECT-DASH",
                            "boss_id": "boss-dashboard",
                            "status": "ACTIVE",
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        runtime_path = (
            self.fixture.root / "tasks/TASK-DASH/runtime.json"
        )
        runtime_path.write_text(
            json.dumps(
                {
                    "status": "QUEUED",
                    "scheduler_state": "WAITING_RESOURCE",
                    "queue_reason": "lab resource docker-fixture is reserved",
                    "admission": {
                        "capacity_guard": {
                            "older_task_id": "OLDER-DASH",
                            "dimensions": {
                                "cpu": {
                                    "requested": 3,
                                    "eligible": 1,
                                    "live_committed": 2,
                                }
                            },
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        empty_guard_runtime = self.fixture.root / "tasks/EMPTY-GUARD/runtime.json"
        empty_guard_runtime.write_text(
            json.dumps(
                {
                    "status": "QUEUED",
                    "scheduler_state": "WAITING_RESOURCE",
                    "queue_reason": "lab resource docker-fixture is reserved",
                    "admission": {"capacity_guard": {}},
                }
            ),
            encoding="utf-8",
        )
        resources["cpu_available"] = 1
        dashboard_before = resource_dashboard(
            self.fixture.root,
            resource_provider=lambda: dict(resources),
            inventory=inventory,
            clock=self.fixture.clock,
        )
        resources["cpu_available"] = 8
        dashboard = resource_dashboard(
            self.fixture.root,
            resource_provider=lambda: dict(resources),
            inventory=inventory,
            clock=self.fixture.clock,
        )
        self.assertEqual(
            set(dashboard),
            {"measured_at", "metrics", "projects", "locks", "summary"},
        )
        before_lines = "\n".join(
            dashboard_before["projects"]["PROJECT-DASH"]["waiting"][0]["lines"]
        )
        self.assertIn("CPU demand", before_lines)
        self.assertIn("Docker fixture", before_lines)
        self.assertIn("legacy-owner", before_lines)
        waiting = dashboard["projects"]["PROJECT-DASH"]["waiting"]
        lines = "\n".join(waiting[0]["lines"])
        self.assertIn("CPU demand", lines)
        self.assertIn("deficit 0.0 lõi", lines)
        self.assertIn("RAM demand", lines)
        self.assertIn("Đĩa demand", lines)
        self.assertIn("macOS ordinal category", lines)
        self.assertNotIn("0.0 ratio", lines)
        self.assertIn("CPU", lines)
        self.assertIn("Docker fixture", lines)
        self.assertIn("BUSY", lines)
        self.assertIn("Scheduler protection", lines)
        self.assertIn("OLDER-DASH", lines)
        empty_waiting = next(
            item for item in waiting if item["task_id"] == "EMPTY-GUARD"
        )
        empty_lines = "\n".join(empty_waiting["lines"])
        self.assertNotIn("Scheduler protection", empty_lines)
        self.assertIn("Docker fixture", empty_lines)
        empty_runtime_entry = next(
            (item for item in waiting if item["task_id"] == "EMPTY-RUNTIME"),
            None,
        )
        if empty_runtime_entry is not None:
            self.assertFalse(any(
                "Runtime state:" in line
                for line in empty_runtime_entry["lines"]
            ))
        self.assertIn(
            "boss-dashboard",
            "\n".join(dashboard["projects"]["PROJECT-DASH"]["allocated"]),
        )
        metric_text = "\n".join(dashboard["metrics"])
        self.assertIn("API slots", metric_text)
        self.assertIn("deepseek=1", metric_text)
        self.assertIn("quota", metric_text)
        self.assertIn("unknown", metric_text)
        self.assertNotIn("private-key-id", json.dumps(dashboard))
        self.assertNotIn(str(self.fixture.root), json.dumps(dashboard))
        self.assertNotIn("<", json.dumps(dashboard))
        summary = dashboard["summary"]
        self.assertEqual(
            summary["usage"]["memory"],
            {
                "used": 6000.0,
                "total": 8000.0,
                "available": 2000.0,
                "free": 512,
                "speculative": 256,
                "inactive": 1232,
                "reclaimable": 1488,
                "active": None,
                "wired": None,
                "compressor": None,
                "nonreclaimable": None,
                "grant_headroom": 2000.0,
                "pressure": "critical",
                "unit": "MiB",
            },
        )
        self.assertEqual(summary["counts"]["waiting"], 3)
        blockers = {
            item["task_id"]: item for item in summary["blockers"]
        }
        self.assertEqual(blockers["TASK-DASH"]["kind"], "lab")
        self.assertEqual(blockers["EMPTY-GUARD"]["kind"], "lab")

    def test_read_queue_reports_blocks_and_live_host_measurement_is_available(self):
        self.fixture.register(
            self.fixture.task("TASK-A"),
            self.fixture.task("TASK-B", dependencies=["TASK-A"]),
        )
        store = self.fixture.store()
        queue = store.read_queue(keys=["key-one"], resources=RESOURCE_SNAPSHOT)
        by_id = {item["task_id"]: item for item in queue["tasks"]}
        self.assertEqual(by_id["TASK-A"]["status"], "ready")
        self.assertEqual(by_id["TASK-B"]["status"], "blocked")
        self.assertIn(
            "dependency TASK-A is not accepted",
            by_id["TASK-B"]["block_reasons"],
        )

        host = measure_host_resources()
        self.assertIn("cpu_count", host)
        self.assertIn("disk_free_mb", host)
        self.assertGreaterEqual(host["cpu_count"], 1)

    def test_resource_dashboard_keeps_stop_pending_separate_from_outstanding_lease(self):
        task = self.fixture.task(
            "S1-V7-IOSTRAGE",
            project_id="STOP-PROJECT",
            provider="deepseek",
            requirements={"cpu": 1, "memory_mb": 256, "disk_mb": 64},
        )
        self.fixture.register(task)
        store = AdmissionStore(
            self.fixture.root,
            clock=self.fixture.clock,
            resource_provider=lambda: dict(RESOURCE_SNAPSHOT),
        )
        reservation = store.try_acquire(
            task["task_id"],
            keys=[
                {
                    "id": "private-stop-key",
                    "provider": "deepseek",
                    "max_concurrency": 1,
                }
            ],
            owner="owner-stop",
        )
        runtime_path = self.fixture.root / "tasks/S1-V7-IOSTRAGE/runtime.json"
        runtime_path.write_text(
            json.dumps(
                {
                    "status": "STOP_PENDING",
                    "release_blocked": "process_exit_not_proven",
                    "reservation_id": reservation["reservation_id"],
                }
            ),
            encoding="utf-8",
        )
        dashboard = resource_dashboard(
            self.fixture.root,
            resource_provider=lambda: dict(RESOURCE_SNAPSHOT),
            clock=self.fixture.clock,
        )
        active = dashboard["projects"]["STOP-PROJECT"]["active"]
        lines = active[0]["lines"]
        self.assertTrue(any("Lifecycle: STOP_PENDING" in line for line in lines))
        self.assertTrue(any(line.startswith("Lease của task:") for line in lines))
        self.assertNotIn("private-stop-key", json.dumps(dashboard))
        queue = store.read_queue()
        self.assertEqual(
            queue["reservations"][reservation["reservation_id"]]["state"],
            "reserved",
        )

    def test_resource_dashboard_ignores_finalized_window_without_lease(self):
        task = self.fixture.task(
            "FINISHED-WINDOW",
            project_id="FINISHED-PROJECT",
            requirements={"cpu": 1},
        )
        self.fixture.register(task)
        store = AdmissionStore(
            self.fixture.root,
            clock=self.fixture.clock,
            resource_provider=lambda: dict(RESOURCE_SNAPSHOT),
        )
        store.mark_accepted(task["task_id"])
        (self.fixture.root / "tasks/FINISHED-WINDOW/runtime.json").write_text(
            json.dumps({"status": "CLOSE_PENDING"}), encoding="utf-8",
        )
        dashboard = resource_dashboard(
            self.fixture.root,
            resource_provider=lambda: dict(RESOURCE_SNAPSHOT),
            clock=self.fixture.clock,
        )
        self.assertEqual(dashboard["projects"]["FINISHED-PROJECT"]["active"], [])
        self.assertEqual(dashboard["summary"]["blockers"], [])
    def test_scheduler_snapshot_scope_reuses_one_measurement(self):
        calls = {"count": 0}

        def provider():
            calls["count"] += 1
            return dict(RESOURCE_SNAPSHOT)

        store = AdmissionStore(
            self.fixture.root,
            clock=self.fixture.clock,
            resource_provider=provider,
        )
        with resource_snapshot_scope(RESOURCE_SNAPSHOT):
            self.assertEqual(store._resource_snapshot()["cpu_count"], 16)
            self.assertEqual(store._resource_snapshot()["cpu_count"], 16)
        self.assertEqual(calls["count"], 0)

    def test_top_level_api_contract_can_register_acquire_and_release(self):
        task = self.fixture.task("TASK-A")
        registered = register_task(self.fixture.root, task)
        self.assertEqual(registered["task_id"], "TASK-A")
        self.assertEqual(read_queue(self.fixture.root)["tasks"][0]["task_id"], "TASK-A")

        store = self.fixture.store()
        reservation = store.try_acquire("TASK-A", keys=["key-one"], owner="owner")
        self.assertEqual(reservation["key_id"], "key-one")
        released = release(
            self.fixture.root,
            reservation["reservation_id"],
            owner="owner",
            owned_processes_stopped=True,
        )
        self.assertEqual(released["state"], "released")
        store.mark_accepted("TASK-A")
        self.assertIsNone(
            try_acquire(
                self.fixture.root,
                "TASK-A",
                keys=["key-one"],
                owner="owner-2",
            )
        )


if __name__ == "__main__":
    unittest.main()
