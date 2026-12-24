from __future__ import annotations

import contextlib
import io
import json
import os
import time
import unittest
from unittest import mock

from test_multiboss_telegram import BotFixture
from test_room_controller import ControllerFixture, bridge_mocks
import devroom as ctl
from devroom_admission import AdmissionStore
from devroom_boss import BossRegistry, write_wait_receipt
from devroom_events import ListenerLease
from devroom_scheduler import _age_guard_rows, _dispatch_failure_notices, dispatch_ready
from devroom_telegram import Gateway


class RoomSchedulerTests(unittest.TestCase):
    def setUp(self):
        fixture = self.fixture = ControllerFixture()
        self.addCleanup(fixture.close)
        self.root = fixture.root.resolve()
        self.registry = BossRegistry(self.root)
        self.now = {"cpu_count": 4, "cpu_available": 4, "memory_total_mb": 8000,
                    "memory_available_mb": 8000, "disk_free_mb": 12000}
        self.enterContext(mock.patch.object(AdmissionStore, "_resource_snapshot",
                                            side_effect=lambda: dict(self.now)))
        self.enterContext(mock.patch.object(ctl, "_admission_keys", return_value=[
            {"id": "fixture-a", "max_concurrency": 10, "provider": "deepseek"},
        ]))
        self.enterContext(mock.patch.object(ctl, "_runtime_credential_binding",
                                            return_value={"key_id": "fixture-a"}))
        self.enterContext(bridge_mocks(self.root))
        for name in ("alpha", "beta", "gamma"):
            (self.root / name).mkdir()
        self.a = self.registry.claim("aaaaaaaa-0000-4000-8000-000000000001", self.root / "alpha")
        self.b = self.registry.claim("bbbbbbbb-0000-4000-8000-000000000002", self.root / "beta")
        self.c = self.registry.claim("cccccccc-0000-4000-8000-000000000003", self.root / "gamma")
        (self.root / "lab-inventory.json").write_text(json.dumps({
            "schema_version": 1, "reservations": [], "environments": [{
                "id": "docker-fixture", "kind": "container-runtime", "name": "Docker fixture",
                "platform": "linux", "arch": "arm64", "status": "AVAILABLE_VERIFIED",
                "capabilities": ["test"],
            }],
        }))

    def task(
        self,
        task_id,
        boss,
        *,
        docker=None,
        deps=(),
        cpu=1,
        memory=500,
        pressure=None,
    ):
        lab = {"platform": "linux", "capabilities": ["test"], "docker": docker} if docker is not None else None
        path = self.fixture.task(task_id, dependencies=list(deps), lab_requirement=lab)
        data = json.loads(path.read_text())
        requirements = {"cpu": cpu, "memory_mb": memory}
        if pressure is not None:
            requirements["max_memory_pressure"] = pressure
        data.update(
            project_id=boss["project_id"],
            project_checkpoint=boss["checkpoint"],
            resource_requirements=requirements,
        )
        ctl.atomic_write_json(path, data)
        return ctl.load_task(path, root=self.root)

    def row(self, task):
        return next(row for row in AdmissionStore(self.root).read_queue()["tasks"]
                    if row["task_id"] == task.task_id)

    def release(self, task):
        store = AdmissionStore(self.root)
        state = store.read_queue()
        reservation = state["reservations"][self.row(task)["reservation_ids"][0]]
        store.release(reservation["reservation_id"], owner=reservation["owner"], owned_processes_stopped=True)

    def age_task(self, task, seconds):
        store = AdmissionStore(self.root)
        with store._locked():
            state = store._read_state()
            state["tasks"][task.task_id]["registered_at"] = time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - seconds)
            )
            store._write_state(state)

    def schedule(self):
        return dispatch_ready(ctl, self.root)

    def assert_status(self, task, status):
        self.assertEqual(ctl.load_runtime(task)["status"], status)

    def test_dispatch_failure_notices_group_same_project_and_stage(self):
        def failure(boss, task, stage):
            return {"project_id": boss["project_id"], "task_id": task,
                    "attempt": 1, "stage": stage}

        errors = [
            failure(self.a, "R9-A", "TERMINAL_ATTACH"),
            failure(self.a, "R9-B", "TERMINAL_ATTACH"),
            failure(self.a, "R9-C", "PACKET_VALIDATION"),
            failure(self.b, "OTHER", "TERMINAL_ATTACH"),
        ]
        _dispatch_failure_notices(self.registry, errors)
        _dispatch_failure_notices(self.registry, list(reversed(errors)))
        def notices(boss):
            paths = self.registry.notices(boss["project_id"]).glob("*.json")
            return [item for path in paths if (item := json.loads(path.read_text()))["type"] == "BLOCKED"]

        project_notices = notices(self.a)
        self.assertEqual(len(project_notices), 2)
        grouped = next(item for item in project_notices if "R9-A" in item["summary"])
        self.assertIn("Kết nối Terminal/TUI", grouped["summary"])
        self.assertIn("R9-A #1, R9-B #1", grouped["summary"])
        self.assertNotIn("OTHER", grouped["summary"])
        self.assertTrue(grouped["remaining"])
        self.assertEqual(len(notices(self.b)), 1)

    def test_shared_docker_two_projects_and_engine_maintenance(self):
        first = self.task("DOCKER-A", self.a, docker={})
        second = self.task("DOCKER-B", self.b, docker={})
        maintenance = self.task("ENGINE", self.c, docker={"mode": "exclusive"})
        ctl._register_admission_tasks([first, second, maintenance])
        self.schedule()
        self.assert_status(first, "ACK")
        self.assert_status(second, "ACK")
        self.assert_status(maintenance, "QUEUED")
        namespaces = {ctl.load_runtime(t)["lab_selection"]["selected"]["docker_isolation"]["namespace"]
                      for t in (first, second)}
        self.assertEqual(len(namespaces), 2)
        self.release(first)
        self.schedule()
        self.assert_status(maintenance, "QUEUED")
        self.release(second)
        self.schedule()
        self.assert_status(maintenance, "ACK")

    def test_shared_engine_port_and_volume_conflicts(self):
        for field, value in (("ports", 42424), ("volumes", "test-db")):
            with self.subTest(field=field):
                first = self.task(f"FIRST-{field}", self.a, docker={field: [value]})
                waiting = self.task(f"SECOND-{field}", self.b, docker={field: [value]})
                ctl._register_admission_tasks([first])
                self.schedule()
                ctl._register_admission_tasks([waiting])
                self.schedule()
                self.assert_status(waiting, "QUEUED")
                self.assertEqual(ctl.load_runtime(waiting)["scheduler_state"], "WAITING_RESOURCE")
                self.release(first)
                self.schedule()
                self.assert_status(waiting, "ACK")
                self.release(waiting)

    def test_legacy_active_docker_is_preserved(self):
        old = self.task("LEGACY", self.a)
        first = self.task("NEW", self.b, docker={})
        store = AdmissionStore(self.root)
        store.register_task(dict(ctl._admission_task_record(old),
                                 shared_resources=["lab:environment:docker-fixture"]))
        active = store.try_acquire(old.task_id, keys=["fixture-a"], owner="original-owner")
        ctl._register_admission_tasks([first])
        self.schedule()
        self.assert_status(first, "QUEUED")
        self.assertEqual(store.read_queue()["reservations"][active["reservation_id"]], active)
        self.release(old)
        self.schedule()
        self.assert_status(first, "ACK")

    def test_queue_restart_dependency_and_two_boss_delivery(self):
        first = self.task("CPU-RAM-A", self.a, cpu=3, memory=4000)
        second = self.task("CPU-RAM-B", self.b, cpu=3, memory=4000)
        after = self.task("DEPENDENT", self.a, deps=(first.task_id,))
        ctl._register_admission_tasks([first, second, after])
        self.now.update(cpu_available=2, memory_available_mb=3000)
        self.schedule()
        for task in (first, second):
            runtime = ctl.load_runtime(task)
            self.assertEqual(runtime["scheduler_state"], "WAITING_RESOURCE")
            self.assertIn("CPU", runtime["queue_reason"])
            self.assertIn("memory", runtime["queue_reason"])
        self.assertEqual(ctl.load_runtime(after)["scheduler_state"], "WAITING_DEPENDENCY")
        self.now.update(cpu_available=4, memory_available_mb=8000)
        self.schedule()
        self.assert_status(first, "ACK")
        self.assert_status(second, "QUEUED")
        self.release(first)
        AdmissionStore(self.root).mark_accepted(first.task_id)
        with mock.patch.object(ctl, "turn_start", wraps=ctl.turn_start) as start_turn:
            # New coordinator state reads the same durable ledger after a restart.
            self.schedule()
            self.schedule()
            self.assertEqual(start_turn.call_count, 2)
        for boss, task in [(self.a, after), (self.b, second)]:
            event, status = ctl.watch_room(root=self.root, timeout=0.1, task_ids=[task.task_id],
                                           registry=BossRegistry(self.root), boss=boss)
            self.assertEqual(status, "EVENT")
            self.assertEqual((event["type"], event["task_id"]), ("TASK_STARTED", task.task_id))

    def test_older_large_request_is_not_starved_by_small_jobs(self):
        older = self.task("OLDER", self.a, cpu=3, memory=500)
        running = self.task("RUNNING", self.b, cpu=2, memory=500)
        newer = self.task("NEWER", self.c, cpu=2, memory=500)
        ctl._register_admission_tasks([running])
        self.schedule()
        ctl._register_admission_tasks([older, newer])
        with mock.patch("devroom_scheduler.policy", return_value={"fair_wait_seconds": 0}):
            self.schedule()
            self.assert_status(older, "QUEUED")
            self.assert_status(newer, "QUEUED")
            self.assertIn("chờ lâu hơn", ctl.load_runtime(newer)["queue_reason"])
            self.release(running)
            self.schedule()
            self.assert_status(older, "ACK")
            self.assert_status(newer, "QUEUED")

    def test_scheduler_sums_project_commitments_and_reranks_after_grants(self):
        self.now.update(
            cpu_count=16,
            cpu_total=16,
            cpu_available=16,
            memory_total_mb=16000,
            memory_available_mb=16000,
        )
        a1 = self.task("A-ONE", self.a, cpu=3)
        a2 = self.task("A-TWO", self.a, cpu=3)
        b0 = self.task("B-HOLDER", self.b, cpu=4)
        ctl._register_admission_tasks([a1, a2, b0])
        self.schedule()
        for task in (a1, a2, b0):
            self.assert_status(task, "ACK")

        a_next = self.task("A-NEXT", self.a, cpu=1)
        b_next = self.task("B-NEXT", self.b, cpu=1)
        ctl._register_admission_tasks([a_next, b_next])
        self.schedule()
        state = AdmissionStore(self.root).read_queue()
        active = {}
        for reservation in state["reservations"].values():
            if reservation.get("state") in {"reserved", "launched"}:
                active[reservation["task_id"]] = reservation
        self.assertIn(a_next.task_id, active)
        self.assertIn(b_next.task_id, active)
        self.assertLess(
            active[b_next.task_id]["sequence"],
            active[a_next.task_id]["sequence"],
        )

    def test_aged_live_commitment_protection_survives_old_guard_window(self):
        holder = self.task("LIVE-HOLDER", self.a, cpu=2)
        aged = self.task("AGED-LARGE", self.b, cpu=3)
        candidate = self.task("SMALL-CANDIDATE", self.c, cpu=1)
        ctl._register_admission_tasks([holder])
        self.schedule()
        self.assert_status(holder, "ACK")
        ctl._register_admission_tasks([aged, candidate])
        self.age_task(aged, 500)
        self.schedule()
        self.assertEqual(
            ctl.load_runtime(candidate)["scheduler_state"],
            "WAITING_RESOURCE",
        )
        guard = ctl.load_runtime(candidate)["admission"]["capacity_guard"]
        self.assertEqual(guard["older_task_id"], aged.task_id)
        self.assertIn(aged.task_id, ctl.load_runtime(candidate)["queue_reason"])
        self.release(holder)
        self.schedule()
        self.assert_status(aged, "ACK")

    def test_terminal_aged_attempt_does_not_protect_headroom(self):
        holder = self.task("TERMINAL-HOLDER", self.a, cpu=2)
        terminal = self.task("TERMINAL-AGED", self.b, cpu=3)
        candidate = self.task("TERMINAL-CANDIDATE", self.c, cpu=1)
        refreshed = self.task("TERMINAL-REFRESHED", self.b, cpu=1)
        ctl._register_admission_tasks([holder])
        self.schedule()
        self.assert_status(holder, "ACK")

        ctl._register_admission_tasks([terminal, candidate, refreshed])
        self.age_task(terminal, 500)
        ctl.atomic_write_json(ctl.runtime_path(terminal), {
            "schema_version": 1,
            "task_id": terminal.task_id,
            "attempt": terminal.attempt,
            "worker_id": terminal.worker_id,
            "status": "CLOSE_PENDING",
            "completion_status": "STOPPED",
        })

        self.schedule()

        self.assert_status(candidate, "ACK")
        self.assert_status(refreshed, "ACK")
        self.assertEqual(self.row(terminal)["reservation_ids"], [])
        terminal_runtime = ctl.load_runtime(terminal)
        self.assertEqual(terminal_runtime["status"], "CLOSE_PENDING")
        self.assertEqual(terminal_runtime["completion_status"], "STOPPED")

    def test_age_guard_rejects_unsupported_task_id_before_path_reads(self):
        row = {"task_id": "../UNSUPPORTED"}
        with mock.patch("devroom_scheduler._task_paths") as task_paths, \
                mock.patch("devroom_scheduler._read_json") as read_json:
            guard_rows, runtimes = _age_guard_rows(
                self.root,
                [row],
                ctl.TASK_ID_RE,
            )

        self.assertEqual(guard_rows, [])
        self.assertEqual(runtimes, {})
        task_paths.assert_not_called()
        read_json.assert_not_called()

    def test_aged_external_pressure_does_not_hold_unrelated_headroom(self):
        external = self.task("EXTERNAL-PRESSURE", self.a, cpu=1, pressure=0.2)
        candidate = self.task("PRESSURE-UNRELATED", self.b, cpu=1)
        self.now.update(memory_pressure=0.5, memory_pressure_state="warning")
        ctl._register_admission_tasks([external, candidate])
        self.age_task(external, 500)
        self.schedule()
        self.assert_status(external, "QUEUED")
        self.assert_status(candidate, "ACK")

    def test_project_turn_is_fair_when_a_second_project_is_queued(self):
        active = self.task("A-ACTIVE", self.a, cpu=4)
        a2 = self.task("A-NEXT", self.a, cpu=4)
        b1 = self.task("B-FIRST", self.b, cpu=4)
        ctl._register_admission_tasks([active])
        self.schedule()
        ctl._register_admission_tasks([a2, b1])
        self.schedule()
        self.release(active)
        self.schedule()
        self.assert_status(a2, "QUEUED")
        self.assert_status(b1, "ACK")
        self.release(b1)
        self.schedule()
        self.assert_status(a2, "ACK")

    def test_missing_lab_is_blocked_and_routes_only_to_own_boss(self):
        task = self.task("LAB-BLOCKED", self.a, docker={})
        (self.root / "lab-inventory.json").unlink()
        ctl._register_admission_tasks([task])
        self.schedule()
        self.assertEqual(ctl.load_runtime(task)["scheduler_state"], "BLOCKED")
        event, _ = ctl.watch_room(root=self.root, timeout=0.1, task_ids=[task.task_id],
                                  registry=self.registry, boss=self.a)
        self.assertEqual((event["type"], event["task_id"]), ("ADMISSION_BLOCKED", task.task_id))
        self.assertEqual(ctl.acknowledge_event(event["event_id"], "REVIEWED", root=self.root)
                         ["delivery"]["state"], "acknowledged")

    def test_owner_pause_survives_release_and_restart(self):
        task = self.task("PAUSED", self.a)
        ctl._register_admission_tasks([task])
        self.registry.enqueue_owner(self.a, update_key="telegram-pause", text="Tạm dừng", intent="pause")
        self.schedule()
        self.assertFalse(ctl.runtime_path(task).exists())
        with mock.patch.object(ctl, "ROOT", self.root), mock.patch.dict(os.environ, {
            "CODEX_HOME": str(self.root / "config/codex/boss"), "CODEX_THREAD_ID": self.a["thread_id"],
        }), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(ctl.main(["boss", "state", "PAUSED"]), 0)
            self.schedule()
            self.assertFalse(ctl.runtime_path(task).exists())
            self.assertEqual(ctl.main(["boss", "state", "ACTIVE"]), 0)
        self.schedule()
        self.assert_status(task, "ACK")

    def test_legacy_wait_keeps_its_own_project_during_cutover(self):
        older = self.task("LEGACY-WAIT", self.a)
        new = self.task("NEW-SCHEDULER", self.b)
        ctl._register_admission_tasks([older, new])
        inbox = self.registry.inbox(self.a["project_id"])
        with ListenerLease(inbox):
            receipt = write_wait_receipt(inbox, self.a)
            self.schedule()
            self.assertFalse(ctl.runtime_path(older).exists())
            self.assert_status(new, "ACK")
        receipt.unlink()
        self.schedule()
        self.assert_status(older, "ACK")

    def test_telegram_wait_and_started_are_sent_once(self):
        task = self.task("TELEGRAM-QUEUE", self.a, cpu=4)
        ctl._register_admission_tasks([task])
        gateway = Gateway(self.root)
        self.addCleanup(gateway.db.close)
        with gateway.db:
            gateway.set("owner", {"epoch": "test-epoch", "user": 1, "chat": 1})
        self.now["cpu_available"] = 1
        self.schedule()
        self.schedule()
        bot = BotFixture()
        gateway.sync_notifications()
        gateway.flush(bot)
        text = "\n".join(payload["text"] for method, payload, _ in bot.sent
                         if method == "sendMessage")
        self.assertEqual(text.count("Đang chờ tài nguyên"), 1)
        self.assertIn("CPU", text)
        self.assertIn("Bạn không cần thao tác", text)
        self.assertNotIn("Đã tạm dừng", text)
        self.now["cpu_available"] = 4
        self.schedule()
        self.schedule()
        gateway.sync_notifications()
        gateway.flush(bot)
        text = "\n".join(payload["text"] for method, payload, _ in bot.sent
                         if method == "sendMessage")
        self.assertEqual(text.count("Worker đã bắt đầu thực hiện task."), 1)
        self.assertEqual(text.count("Đang chờ tài nguyên"), 1)

    def test_resource_notice_reports_each_dimension_holder_and_sanitized_scope(self):
        holder = self.task("HOLDER", self.a, docker={"ports": [42424]}, cpu=1, memory=500)
        waiting = self.task(
            "WAITING",
            self.b,
            docker={"ports": [42424]},
            cpu=2,
            memory=4000,
        )
        ctl._register_admission_tasks([holder])
        self.schedule()
        self.assert_status(holder, "ACK")

        self.now.update(cpu_available=1, memory_available_mb=2500)
        ctl._register_admission_tasks([waiting])
        self.schedule()
        self.schedule()
        runtime = ctl.load_runtime(waiting)
        self.assertEqual(runtime["scheduler_state"], "WAITING_RESOURCE")

        gateway = Gateway(self.root)
        self.addCleanup(gateway.db.close)
        with gateway.db:
            gateway.set("owner", {"epoch": "test-epoch", "user": 1, "chat": 1})
        bot = BotFixture()
        gateway.sync_notifications()
        gateway.flush(bot)
        text = "\n".join(
            payload["text"]
            for method, payload, _ in bot.sent
            if method == "sendMessage"
        )
        self.assertIn("CPU: requested=2.0", text)
        self.assertIn("RAM: requested=4000.0", text)
        self.assertIn("deficit=", text)
        self.assertIn("holder=HOLDER/", text)
        self.assertIn("scope=host:port:42424", text)
        self.assertIn("port 42424", text)
        self.assertEqual(text.count("Đang chờ tài nguyên"), 1)
