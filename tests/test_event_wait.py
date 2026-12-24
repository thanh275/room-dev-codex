import contextlib
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import devroom as dr
from devroom_events import EventError, EventInbox, ListenerLease


class EventFixture:
    def __init__(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.task_id = "EVENT-TASK"
        self.task_dir = self.root / "tasks" / self.task_id
        self.evidence_dir = self.task_dir / "evidence"
        self.evidence_dir.mkdir(parents=True)
        self.source_dir = self.root / "src"
        self.source_dir.mkdir()
        self.answer_file = self.task_dir / "answer.md"
        self.answer_file.write_text("Use option B and continue.\n", encoding="utf-8")
        self.task_data = {
            "schema_version": 1,
            "task_id": self.task_id,
            "attempt": 1,
            "project_id": "DEV_ROOM_SELF",
            "role": "builder",
            "objective": "Implement event behavior",
            "cwd": str(self.root),
            "read_paths": ["src/"],
            "write_paths": ["src/", f"tasks/{self.task_id}/"],
            "do_not_read": ["key.txt", "**/auth.json"],
            "dependencies": [],
            "tools": {"cli": [], "mcp": [], "skills": []},
            "acceptance": [
                {
                    "id": "CHECK-1",
                    "requirement": "focused check",
                    "command_argv": ["python3", "-m", "unittest"],
                    "cwd": str(self.root),
                }
            ],
            "worker": {"model": "deepseek-flash", "credential_slot": 1},
            "result_path": str(self.task_dir / "result.json"),
            "report_limit": "short",
            "next_action": "BOSS reviews",
            "output_dirs": [str(self.task_dir)],
        }
        self.task_path = self.task_dir / "task.json"
        dr.atomic_write_json(self.task_path, self.task_data)
        self.runtime_path = dr.runtime_path(self.task())
        dr.atomic_write_json(
            self.runtime_path,
            {
                "schema_version": 1,
                "task_id": self.task_id,
                "attempt": 1,
                "worker_id": "event-task",
                "pid": 101,
                "pid_fingerprint": "server-command",
                "tui_pid": 102,
                "tui_pid_fingerprint": "tui-command",
                "tty": "ttys001",
                "thread_id": "thread-event",
                "turn_id": "turn-question",
                "status": "ACK",
                "result_baseline": {"exists": False},
            },
        )

    def task(self):
        return dr.load_task(self.task_path, root=self.root)

    def runtime(self):
        return dr.load_runtime(self.task())

    def write_result(self, status="NEEDS_INPUT"):
        evidence = self.evidence_dir / "focused.log"
        evidence.write_text("focused check passed\n", encoding="utf-8")
        result = {
            "schema_version": 1,
            "task_id": self.task_id,
            "attempt": 1,
            "status": status,
            "summary": "Question prepared",
            "changed_files": [],
            "commit": None,
            "tests": [],
            "tools_used": ["python"],
            "remaining_issues": [],
            "next_action": "BOSS answers",
        }
        if status == "NEEDS_INPUT":
            result.update(
                {
                    "question_id": "question-1",
                    "question": "Which supported option should be used?",
                    "options": ["A", "B"],
                    "recommendation": "B",
                    "checkpoint": "Implementation is paused before the final change.",
                }
            )
        elif status == "READY_FOR_REVIEW":
            changed = self.source_dir / "ready.py"
            changed.write_text("VALUE = 1\n", encoding="utf-8")
            result.update(
                {
                    "changed_files": [str(changed)],
                    "tests": [
                        {
                            "check_id": "CHECK-1",
                            "command_argv": ["python3", "-m", "unittest"],
                            "exit_code": 0,
                            "status": "PASS",
                            "evidence_path": str(evidence),
                        }
                    ],
                }
            )
        dr.atomic_write_json(self.task().result_path, result)
        return result

    def event(self, status="NEEDS_INPUT"):
        task = self.task()
        runtime = self.runtime()
        turn = {"id": runtime["turn_id"], "status": "completed"}
        return dr._result_event(dr._event_inbox(self.root), task, runtime, turn)

    def close(self):
        self.temp.cleanup()


class EventWaitTests(unittest.TestCase):
    def setUp(self):
        self.fixture = EventFixture()

    def tearDown(self):
        self.fixture.close()

    def test_durable_inbox_redelivers_unacked_event_and_preserves_one_logical_id(self):
        self.fixture.write_result()
        inbox = EventInbox(self.fixture.root)
        event = self.fixture.event()

        first, created_first = inbox.enqueue(event)
        second, created_second = inbox.enqueue(dict(event))
        delivered = inbox.mark_delivered(first["event_id"])

        self.assertTrue(created_first)
        self.assertFalse(created_second)
        self.assertEqual(first["event_id"], second["event_id"])
        self.assertEqual(delivered["delivery"]["state"], "delivered")
        self.assertEqual(len(inbox.pending()), 1)
        self.assertEqual(inbox.pending()[0]["event_id"], event["event_id"])

        acknowledged = inbox.acknowledge(event["event_id"], "REVIEWED")
        self.assertEqual(acknowledged["delivery"]["state"], "acknowledged")
        self.assertEqual(inbox.pending(), [])

        replacement = self.fixture.write_result("READY_FOR_REVIEW")
        replacement_event = self.fixture.event("READY_FOR_REVIEW")
        self.assertNotEqual(replacement_event["event_id"], event["event_id"])
        self.assertEqual(replacement["status"], "READY_FOR_REVIEW")

    def test_snapshot_reconciles_completion_that_arrives_before_listener(self):
        self.fixture.write_result("READY_FOR_REVIEW")
        task = self.fixture.task()
        runtime = self.fixture.runtime()

        with (
            mock.patch.object(dr, "thread_resume", return_value={}) as resume_mock,
            mock.patch.object(
                dr,
                "thread_turns_list",
                return_value={
                    "data": [
                        {
                            "id": runtime["turn_id"],
                            "status": "completed",
                            "items": [],
                            "itemsView": "notLoaded",
                        }
                    ]
                },
            ) as snapshot_mock,
        ):
            events = dr._snapshot_task(
                object(),
                EventInbox(self.fixture.root),
                task,
                runtime,
            )

        resume_mock.assert_called_once()
        self.assertTrue(resume_mock.call_args.kwargs["exclude_turns"])
        self.assertEqual(snapshot_mock.call_args.kwargs["limit"], 10)
        self.assertEqual(snapshot_mock.call_args.kwargs["items_view"], "notLoaded")
        self.assertEqual(snapshot_mock.call_args.kwargs["sort_direction"], "desc")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["type"], "READY_FOR_REVIEW")

    def test_rpc_keeps_interleaved_notifications_in_order(self):
        notification = {
            "method": "turn/completed",
            "params": {"threadId": "thread-event", "turn": {"id": "turn-question"}},
        }

        class Socket:
            def __init__(self):
                self.messages = [notification, {"id": 9, "result": {"ok": True}}]
                self.sent = []

            def send(self, value):
                self.sent.append(json.loads(value))

            def recv(self, timeout=None):
                return json.dumps(self.messages.pop(0))

        deferred = []
        ws = Socket()
        result = dr.rpc(ws, 9, "thread/read", {"threadId": "thread-event"}, deferred=deferred)

        self.assertEqual(result, {"ok": True})
        self.assertEqual(deferred, [notification])
        self.assertEqual(ws.sent[0]["id"], 9)

    def test_interleaved_completion_uses_source_ids_and_rejects_mismatch(self):
        task = self.fixture.task()
        runtime = self.fixture.runtime()
        inbox = EventInbox(self.fixture.root)
        matching = {
            "method": "turn/completed",
            "params": {
                "threadId": runtime["thread_id"],
                "turn": {
                    "id": runtime["turn_id"],
                    "status": "completed",
                    "items": [],
                },
            },
        }

        turn, incidents = dr._process_interleaved_messages(
            inbox,
            task,
            runtime,
            [matching],
        )
        self.assertEqual(turn["id"], runtime["turn_id"])
        self.assertEqual(incidents, [])

        mismatched = {
            "method": "turn/completed",
            "params": {
                "threadId": "other-thread",
                "turn": {"id": "other-turn", "status": "completed", "items": []},
            },
        }
        turn, incidents = dr._process_interleaved_messages(
            inbox,
            task,
            runtime,
            [mismatched],
        )
        self.assertIsNone(turn)
        self.assertEqual(incidents, [])
        rejections = json.loads(
            (self.fixture.root / "tasks/runtime/rejections.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertTrue(
            any(
                item.get("reason") == "stale_or_mismatched_interleaved_completion"
                for item in rejections.values()
            )
        )

    def test_unsupported_native_request_is_answered_and_deduped_without_raw_params(self):
        task = self.fixture.task()
        runtime = self.fixture.runtime()
        inbox = EventInbox(self.fixture.root)
        message = {
            "id": "native-request-1",
            "method": "item/tool/requestUserInput",
            "params": {"raw": "must-not-be-copied"},
        }

        class Socket:
            def __init__(self):
                self.sent = []

            def send(self, value):
                self.sent.append(json.loads(value))

        ws = Socket()
        changed_first, event_first = dr._handle_room_message(
            ws,
            inbox,
            task,
            runtime,
            message,
        )
        changed_second, event_second = dr._handle_room_message(
            ws,
            inbox,
            task,
            runtime,
            message,
        )

        self.assertTrue(changed_first)
        self.assertTrue(changed_second)
        self.assertEqual(event_first["event_id"], event_second["event_id"])
        self.assertEqual(len(inbox.pending()), 1)
        self.assertEqual(ws.sent[0]["id"], "native-request-1")
        self.assertIn("error", ws.sent[0])
        self.assertNotIn("must-not-be-copied", json.dumps(event_first))

    def test_incident_is_emitted_once_until_recovery_or_new_status(self):
        task = self.fixture.task()
        runtime = self.fixture.runtime()
        inbox = EventInbox(self.fixture.root)
        with mock.patch.object(dr, "process_is_owned", return_value=False):
            first = dr._health_event(inbox, task, runtime)
            second = dr._health_event(inbox, task, runtime)

        self.assertEqual(first["event_id"], second["event_id"])
        self.assertEqual(first["type"], "RUNTIME_PROBLEM")
        self.assertEqual(len(inbox.pending()), 1)

        inbox.acknowledge(first["event_id"], "RESUME_PENDING")
        with mock.patch.object(dr, "process_is_owned", return_value=False):
            self.assertIsNone(dr._health_event(inbox, task, runtime))

    def test_distinct_incidents_use_distinct_ids_and_repeat_after_recovery(self):
        task = self.fixture.task()
        runtime = self.fixture.runtime()
        inbox = EventInbox(self.fixture.root)

        with mock.patch.object(dr, "process_is_owned", return_value=False):
            server = dr._health_event(inbox, task, runtime)
        with (
            mock.patch.object(dr, "process_is_owned", return_value=True),
            mock.patch.object(dr, "verify_tui_exact", return_value=False),
        ):
            tui = dr._health_event(inbox, task, runtime)

        self.assertNotEqual(server["event_id"], tui["event_id"])
        self.assertEqual(len(inbox.pending()), 1)
        self.assertEqual(
            inbox.get(server["event_id"])["delivery"]["retire_reason"],
            "incident_recovered",
        )

        inbox.resolve_incidents(f"tui:{task.task_id}:")
        with mock.patch.object(dr, "process_is_owned", return_value=False):
            repeated = dr._health_event(inbox, task, runtime)
        self.assertNotEqual(repeated["event_id"], server["event_id"])
        self.assertIn(":g2", repeated["identity_key"])

    def test_stale_pending_event_is_retired_while_scope_and_newer_event_survive(self):
        self.fixture.write_result()
        inbox = EventInbox(self.fixture.root)
        stale, _ = inbox.enqueue(self.fixture.event())

        changed = self.fixture.write_result()
        changed["question_id"] = "question-two"
        dr.atomic_write_json(self.fixture.task().result_path, changed)
        newer, _ = inbox.enqueue(self.fixture.event())
        self.assertNotEqual(stale["event_id"], newer["event_id"])

        self.assertEqual(
            dr._reconcile_pending_events(
                inbox,
                self.fixture.root,
                ["OTHER-TASK"],
            ),
            [],
        )
        self.assertEqual(inbox.get(stale["event_id"])["delivery"]["state"], "pending")

        valid = dr._reconcile_pending_events(inbox, self.fixture.root)
        self.assertEqual([event["event_id"] for event in valid], [newer["event_id"]])
        retired = inbox.get(stale["event_id"])
        self.assertEqual(retired["delivery"]["state"], "retired")
        self.assertTrue(retired["delivery"]["non_action"])
        self.assertEqual(
            retired["delivery"]["retire_reason"],
            "needs_input_result_superseded",
        )

    def test_pending_answer_recovery_is_preserved_across_new_attempt(self):
        self.fixture.write_result()
        inbox = EventInbox(self.fixture.root)
        event, _ = inbox.enqueue(self.fixture.event())
        inbox.save_answer(event["event_id"], self.fixture.answer_file.read_text(encoding="utf-8"))
        inbox.record_decision(event["event_id"], "ANSWERED")
        task = self.fixture.task()
        new_task = dr._suspend_previous_attempt(
            task,
            self.fixture.answer_file,
            source={
                "event_id": event["event_id"],
                "question_id": "question-1",
                "base_attempt": 1,
            },
        )
        runtime = self.fixture.runtime()
        dr._record_followup_runtime(
            runtime,
            new_task,
            event,
            state="TURN_SEND_PENDING",
        )
        dr.save_runtime(new_task, runtime)

        valid = dr._reconcile_pending_events(inbox, self.fixture.root)

        self.assertEqual([item["event_id"] for item in valid], [event["event_id"]])
        self.assertEqual(
            inbox.get(event["event_id"])["delivery"]["state"],
            "pending",
        )

    def test_recovery_repairs_runtime_after_task_packet_commit_crash(self):
        self.fixture.write_result()
        inbox = EventInbox(self.fixture.root)
        event, _ = inbox.enqueue(self.fixture.event())
        inbox.save_answer(event["event_id"], self.fixture.answer_file.read_text(encoding="utf-8"))
        inbox.record_decision(event["event_id"], "ANSWERED")

        old_task = self.fixture.task()
        new_task = dr._suspend_previous_attempt(
            old_task,
            self.fixture.answer_file,
            source={
                "event_id": event["event_id"],
                "question_id": "question-1",
                "base_attempt": 1,
            },
        )
        before = dr.load_runtime(new_task)
        self.assertEqual(before["attempt"], 1)
        self.assertNotIn("event_followup", before)

        class Socket:
            def send(self, _value):
                return None

        @contextlib.contextmanager
        def connected(_task, _runtime):
            yield Socket()

        with (
            mock.patch.object(dr, "materialize_worker_home", return_value=self.fixture.root),
            mock.patch.object(
                dr,
                "_ensure_session",
                side_effect=lambda _task, _home, current: dict(current),
            ),
            mock.patch.object(dr, "_connect_session", connected),
            mock.patch.object(dr, "thread_resume", return_value={}),
            mock.patch.object(
                dr,
                "thread_turns_list",
                return_value={
                    "data": [
                        {
                            "id": "turn-question",
                            "status": "completed",
                            "items": [],
                            "itemsView": "full",
                        }
                    ]
                },
            ),
            mock.patch.object(
                dr,
                "turn_start",
                return_value={"id": "turn-answer"},
            ) as turn_start_mock,
        ):
            recovered = dr._apply_needs_input_answer(
                event["event_id"],
                root=self.fixture.root,
            )

        self.assertEqual(turn_start_mock.call_count, 1)
        self.assertEqual(recovered["attempt"], 2)
        self.assertEqual(recovered["previous_attempt"], 1)
        self.assertEqual(recovered["turn_id"], "turn-answer")
        self.assertEqual(recovered["result_baseline"], {"exists": False})
        self.assertEqual(recovered["event_followup"]["state"], "ACK")
        self.assertEqual(
            inbox.get(event["event_id"])["delivery"]["state"],
            "acknowledged",
        )

    def test_recovery_reuses_promoted_archive_before_task_packet_commit(self):
        self.fixture.write_result()
        inbox = EventInbox(self.fixture.root)
        event, _ = inbox.enqueue(self.fixture.event())
        inbox.save_answer(event["event_id"], self.fixture.answer_file.read_text(encoding="utf-8"))
        inbox.record_decision(event["event_id"], "ANSWERED")
        old_task = self.fixture.task()
        real_atomic_write = dr.atomic_write_json
        ensure_calls = {"count": 0}

        def fail_task_commit(path, value, *args, **kwargs):
            if Path(path) == old_task.path:
                raise OSError("simulated stop before task packet commit")
            return real_atomic_write(path, value, *args, **kwargs)

        def ensure_with_checkpoint(current_task, _home, runtime):
            ensure_calls["count"] += 1
            updated_runtime = dict(runtime)
            if ensure_calls["count"] >= 2:
                updated_runtime.update(
                    {
                        "status": "TUI_PRESENT",
                        "socket_client": "/retry/refreshed.sock",
                        "pid": 999,
                    }
                )
                dr.save_runtime(current_task, updated_runtime)
            return updated_runtime

        with (
            mock.patch.object(dr, "materialize_worker_home", return_value=self.fixture.root),
            mock.patch.object(dr, "_ensure_session", side_effect=ensure_with_checkpoint),
            mock.patch.object(dr, "_thread_status", return_value={"state": "completed"}),
            mock.patch.object(dr, "atomic_write_json", side_effect=fail_task_commit),
        ):
            with self.assertRaisesRegex(OSError, "simulated stop"):
                dr._apply_needs_input_answer(event["event_id"], root=self.fixture.root)

        archive = old_task.task_dir / "attempts" / "1"
        self.assertEqual(self.fixture.task().attempt, 1)
        self.assertTrue(self.fixture.task().result_path.is_file())
        self.assertTrue((archive / "task.json").is_file())
        self.assertTrue((archive / "result.json").is_file())
        archived_runtime_hash = dr.sha256_file(archive / "runtime.json")
        self.assertEqual(
            dr.sha256_file(archive / "result.json"),
            dr.sha256_file(self.fixture.task().result_path),
        )

        class Socket:
            def send(self, _value):
                return None

        @contextlib.contextmanager
        def connected(_task, _runtime):
            yield Socket()

        with (
            mock.patch.object(dr, "materialize_worker_home", return_value=self.fixture.root),
            mock.patch.object(dr, "_ensure_session", side_effect=ensure_with_checkpoint),
            mock.patch.object(dr, "_thread_status", return_value={"state": "completed"}),
            mock.patch.object(dr, "_connect_session", connected),
            mock.patch.object(dr, "thread_resume", return_value={}),
            mock.patch.object(
                dr,
                "thread_turns_list",
                return_value={
                    "data": [
                        {
                            "id": "turn-question",
                            "status": "completed",
                            "items": [],
                            "itemsView": "full",
                        }
                    ]
                },
            ),
            mock.patch.object(
                dr,
                "turn_start",
                return_value={"id": "turn-answer"},
            ) as turn_start_mock,
        ):
            recovered = dr._apply_needs_input_answer(
                event["event_id"],
                root=self.fixture.root,
            )

        self.assertEqual(turn_start_mock.call_count, 1)
        self.assertEqual(recovered["attempt"], 2)
        self.assertFalse(self.fixture.task().result_path.exists())
        self.assertTrue((archive / "result.json").is_file())
        self.assertEqual(dr.sha256_file(archive / "runtime.json"), archived_runtime_hash)
        self.assertEqual(
            inbox.get(event["event_id"])["delivery"]["state"],
            "acknowledged",
        )

    def test_archive_retry_rejects_mismatched_immutable_thread_identity(self):
        self.fixture.write_result()
        task = self.fixture.task()
        real_atomic_write = dr.atomic_write_json

        def fail_task_commit(path, value, *args, **kwargs):
            if Path(path) == task.path:
                raise OSError("simulated stop before task packet commit")
            return real_atomic_write(path, value, *args, **kwargs)

        with mock.patch.object(dr, "atomic_write_json", side_effect=fail_task_commit):
            with self.assertRaisesRegex(OSError, "simulated stop"):
                dr._suspend_previous_attempt(task, self.fixture.answer_file)

        archive_runtime = task.task_dir / "attempts" / "1" / "runtime.json"
        archived = dr.read_json(archive_runtime)
        archived["thread_id"] = "wrong-thread"
        dr.atomic_write_json(archive_runtime, archived)

        with self.assertRaisesRegex(dr.RoomError, "does not match the base packet"):
            dr._suspend_previous_attempt(task, self.fixture.answer_file)

        self.assertEqual(self.fixture.task().attempt, 1)
        self.assertTrue(self.fixture.task().result_path.is_file())

    def test_needs_input_ack_is_lifecycle_bound_and_cancel_is_distinct(self):
        self.fixture.write_result()
        inbox = EventInbox(self.fixture.root)
        event, _ = inbox.enqueue(self.fixture.event())
        inbox.save_answer(event["event_id"], self.fixture.answer_file.read_text(encoding="utf-8"))
        inbox.record_decision(event["event_id"], "ANSWERED")

        with self.assertRaisesRegex(dr.RoomError, "ACK is owned by answer"):
            dr.acknowledge_event(
                event["event_id"],
                "REVIEWED",
                root=self.fixture.root,
            )

        cancelled = dr.cancel_needs_input(
            event["event_id"],
            "Owner changed scope",
            root=self.fixture.root,
        )
        cancellation = inbox.get(event["event_id"])
        self.assertEqual(cancelled["delivery"]["state"], "retired")
        self.assertEqual(cancellation["delivery"]["retire_reason"], "explicit_boss_cancellation")
        self.assertEqual(inbox.decision(event["event_id"])["decision"], "ANSWERED")
        cancellation_record = json.loads(
            (
                self.fixture.root
                / "tasks/runtime/cancellations"
                / f"{event['event_id']}.json"
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(cancellation_record["decision"], "CANCELLED_BY_BOSS")
        self.assertEqual(inbox.pending(), [])

    def test_cancelled_event_rejects_answer_before_persisting_decision(self):
        self.fixture.write_result()
        inbox = EventInbox(self.fixture.root)
        event, _ = inbox.enqueue(self.fixture.event())
        dr.cancel_needs_input(
            event["event_id"],
            "Cancelled before answer",
            root=self.fixture.root,
        )

        with mock.patch.object(dr, "turn_start") as turn_start_mock:
            with self.assertRaisesRegex(dr.RoomError, "Retired or cancelled"):
                dr.answer_needs_input(
                    event["event_id"],
                    self.fixture.answer_file,
                    root=self.fixture.root,
                )

        turn_start_mock.assert_not_called()
        self.assertFalse(inbox.answer_path(event["event_id"]).exists())
        self.assertEqual(inbox.decision(event["event_id"]), {})
        self.assertEqual(self.fixture.task().attempt, 1)

    def test_attempt_mismatch_incident_stays_actionable_until_reconciled(self):
        task_data = dict(self.fixture.task_data)
        task_data["attempt"] = 2
        dr.atomic_write_json(self.fixture.task_path, task_data)
        task = self.fixture.task()
        runtime = self.fixture.runtime()
        self.assertEqual(runtime["attempt"], 1)
        inbox = EventInbox(self.fixture.root)

        incident = dr._health_event(inbox, task, runtime)
        valid = dr._reconcile_pending_events(inbox, self.fixture.root)

        self.assertEqual([event["event_id"] for event in valid], [incident["event_id"]])
        self.assertEqual(
            inbox.get(incident["event_id"])["delivery"]["state"],
            "pending",
        )

        runtime["attempt"] = 2
        dr.atomic_write_json(self.fixture.runtime_path, runtime)
        self.assertEqual(
            dr._reconcile_pending_events(inbox, self.fixture.root),
            [],
        )
        retired = inbox.get(incident["event_id"])
        self.assertEqual(retired["delivery"]["state"], "retired")
        self.assertEqual(retired["delivery"]["retire_reason"], "incident_recovered")

    def test_wait_expired_is_distinct_from_action_events(self):
        with mock.patch.object(dr, "_active_task_ids", return_value=[]):
            event, state = dr.watch_room(timeout=0.01, root=self.fixture.root)
        self.assertIsNone(event)
        self.assertEqual(state, "WAIT_EXPIRED")

    def test_real_connection_closed_becomes_runtime_problem(self):
        task = self.fixture.task()
        runtime = self.fixture.runtime()
        stop = threading.Event()
        wake = threading.Event()
        inbox = EventInbox(self.fixture.root)
        with (
            mock.patch.object(dr, "task_context", return_value=task),
            mock.patch.object(dr, "load_runtime", return_value=runtime),
            mock.patch.object(dr, "_health_event", return_value=None),
            mock.patch.object(dr, "process_is_owned", return_value=True),
            mock.patch.object(dr, "verify_tui_exact", return_value=True),
            mock.patch.object(
                dr,
                "_connect_session",
                side_effect=dr.ConnectionClosed(None, None),
            ),
        ):
            dr._watch_task_stream(
                task.task_id,
                self.fixture.root,
                inbox,
                stop,
                wake,
            )

        self.assertTrue(wake.is_set())
        events = inbox.pending()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["type"], "RUNTIME_PROBLEM")
        self.assertIn("connection:", events[0]["identity_key"])

    def test_room_watch_uses_concurrent_task_streams_and_one_room_lock(self):
        inbox = EventInbox(self.fixture.root)
        barrier = threading.Barrier(2)
        seen = []
        seen_lock = threading.Lock()

        def fake_stream(task_id, root, event_inbox, stop, wake):
            with seen_lock:
                seen.append(task_id)
            barrier.wait(timeout=2)
            if task_id == self.fixture.task_id:
                runtime = self.fixture.runtime()
                event = event_inbox.make_event(
                    "READY_FOR_REVIEW",
                    task_id=self.fixture.task_id,
                    attempt=1,
                    worker_id="event-task",
                    thread_id=runtime["thread_id"],
                    turn_id=runtime["turn_id"],
                    summary="A is ready",
                )
                event_inbox.enqueue(event)
                wake.set()

        with (
            mock.patch.object(
                dr,
                "_active_task_ids",
                return_value=[self.fixture.task_id, "TASK-B"],
            ),
            mock.patch.object(dr, "_watch_task_stream", side_effect=fake_stream),
        ):
            event, state = dr.watch_room(timeout=2, root=self.fixture.root)

        self.assertEqual(state, "EVENT")
        self.assertEqual(event["task_id"], self.fixture.task_id)
        self.assertEqual(sorted(seen), sorted([self.fixture.task_id, "TASK-B"]))
        inbox.acknowledge(event["event_id"], "REVIEWED")

        inbox = EventInbox(self.fixture.root)
        with ListenerLease(inbox):
            with self.assertRaisesRegex(EventError, "already owns"):
                dr.watch_room(timeout=0.1, root=self.fixture.root)
        with ListenerLease(inbox):
            pass

    def test_answer_followup_retry_after_send_crash_does_not_create_second_turn(self):
        self.fixture.write_result()
        inbox = EventInbox(self.fixture.root)
        event, _ = inbox.enqueue(self.fixture.event())
        inbox.save_answer(event["event_id"], self.fixture.answer_file.read_text(encoding="utf-8"))
        inbox.record_decision(event["event_id"], "ANSWERED")

        class Socket:
            def send(self, _value):
                return None

        @contextlib.contextmanager
        def connected(_task, _runtime):
            yield Socket()

        expected_client_id = dr._event_client_user_message_id(event, 2)
        base_snapshot = {
            "data": [
                {
                    "id": "turn-question",
                    "status": "completed",
                    "items": [],
                    "itemsView": "full",
                }
            ]
        }
        resumed_snapshot = {
            "data": [
                {
                    "id": "turn-answer",
                    "status": "inProgress",
                    "items": [
                        {
                            "id": "message-answer",
                            "type": "userMessage",
                            "clientId": expected_client_id,
                            "content": [{"type": "text", "text": "correlated"}],
                        }
                    ],
                    "itemsView": "full",
                },
                {
                    "id": "turn-question",
                    "status": "completed",
                    "items": [],
                    "itemsView": "full",
                },
            ]
        }
        read_mock = mock.Mock(side_effect=[base_snapshot, resumed_snapshot])
        turn_start_mock = mock.Mock(return_value={"id": "turn-answer"})
        real_save_runtime = dr.save_runtime
        save_count = {"value": 0, "raised": False}

        def save_and_crash(task, runtime):
            save_count["value"] += 1
            if runtime.get("status") == "ACK" and not save_count["raised"]:
                save_count["raised"] = True
                raise RuntimeError("simulated crash after turn/start before ACK")
            real_save_runtime(task, runtime)

        common_patches = (
            mock.patch.object(dr, "materialize_worker_home", return_value=self.fixture.root),
            mock.patch.object(
                dr,
                "_ensure_session",
                side_effect=lambda _task, _home, runtime: dict(runtime),
            ),
            mock.patch.object(
                dr,
                "_thread_status",
                return_value={"state": "completed"},
            ),
            mock.patch.object(dr, "_connect_session", connected),
            mock.patch.object(dr, "thread_resume", return_value={}),
            mock.patch.object(dr, "thread_turns_list", read_mock),
            mock.patch.object(dr, "turn_start", turn_start_mock),
        )
        with (
            common_patches[0],
            common_patches[1],
            common_patches[2],
            common_patches[3],
            common_patches[4],
            common_patches[5],
            common_patches[6],
            mock.patch.object(dr, "save_runtime", side_effect=save_and_crash),
        ):
            with self.assertRaisesRegex(RuntimeError, "simulated crash"):
                dr._apply_needs_input_answer(event["event_id"], root=self.fixture.root)
            recovered = dr._apply_needs_input_answer(event["event_id"], root=self.fixture.root)

        self.assertEqual(turn_start_mock.call_count, 1)
        self.assertEqual(recovered["attempt"], 2)
        self.assertEqual(recovered["thread_id"], "thread-event")
        self.assertEqual(recovered["turn_id"], "turn-answer")
        self.assertEqual(
            turn_start_mock.call_args.kwargs["client_user_message_id"],
            expected_client_id,
        )
        self.assertEqual(
            inbox.get(event["event_id"])["delivery"]["state"],
            "acknowledged",
        )

    def test_reanswer_of_acked_event_is_current_runtime_noop(self):
        self.fixture.write_result()
        inbox = EventInbox(self.fixture.root)
        event, _ = inbox.enqueue(self.fixture.event())
        inbox.acknowledge(event["event_id"], "ANSWERED_AND_FOLLOWED_UP")

        task_data = dict(self.fixture.task_data)
        task_data["attempt"] = 2
        dr.atomic_write_json(self.fixture.task_path, task_data)
        runtime = self.fixture.runtime()
        runtime.update(
            {
                "attempt": 2,
                "turn_id": "turn-later",
                "status": "ACK",
            }
        )
        dr.atomic_write_json(self.fixture.runtime_path, runtime)

        with mock.patch.object(dr, "materialize_worker_home") as materialize_mock:
            current = dr.answer_needs_input(
                event["event_id"],
                self.fixture.root / "missing-answer-file.md",
                root=self.fixture.root,
            )

        self.assertEqual(current["attempt"], 2)
        self.assertEqual(current["turn_id"], "turn-later")
        materialize_mock.assert_not_called()

    def test_recovery_rejects_unrelated_successor_turn(self):
        self.fixture.write_result()
        inbox = EventInbox(self.fixture.root)
        event, _ = inbox.enqueue(self.fixture.event())
        inbox.save_answer(event["event_id"], self.fixture.answer_file.read_text(encoding="utf-8"))
        inbox.record_decision(event["event_id"], "ANSWERED")

        task = self.fixture.task()
        new_task = dr._suspend_previous_attempt(
            task,
            self.fixture.answer_file,
            source={
                "event_id": event["event_id"],
                "question_id": "question-1",
                "base_attempt": 1,
            },
        )
        runtime = self.fixture.runtime()
        dr._record_followup_runtime(
            runtime,
            new_task,
            event,
            state="TURN_SEND_PENDING",
        )
        dr.save_runtime(new_task, runtime)

        class Socket:
            def send(self, _value):
                return None

        @contextlib.contextmanager
        def connected(_task, _runtime):
            yield Socket()

        manual_snapshot = {
            "data": [
                {
                    "id": "turn-manual",
                    "status": "completed",
                    "items": [
                        {
                            "id": "manual-message",
                            "type": "userMessage",
                            "clientId": None,
                            "content": [{"type": "text", "text": "manual input"}],
                        }
                    ],
                    "itemsView": "full",
                },
                {
                    "id": "turn-question",
                    "status": "completed",
                    "items": [],
                    "itemsView": "full",
                },
            ]
        }
        with (
            mock.patch.object(dr, "materialize_worker_home", return_value=self.fixture.root),
            mock.patch.object(
                dr,
                "_ensure_session",
                side_effect=lambda _task, _home, current: dict(current),
            ),
            mock.patch.object(dr, "_connect_session", connected),
            mock.patch.object(dr, "thread_resume", return_value={}),
            mock.patch.object(dr, "thread_turns_list", return_value=manual_snapshot),
            mock.patch.object(dr, "turn_start") as turn_start_mock,
        ):
            with self.assertRaisesRegex(dr.RoomError, "unrelated successor"):
                dr._apply_needs_input_answer(event["event_id"], root=self.fixture.root)

        turn_start_mock.assert_not_called()
        self.assertEqual(dr.load_runtime(new_task)["turn_id"], "turn-question")

    def test_stale_question_event_is_rejected_without_sending_followup(self):
        self.fixture.write_result()
        inbox = EventInbox(self.fixture.root)
        event, _ = inbox.enqueue(self.fixture.event())
        inbox.save_answer(event["event_id"], self.fixture.answer_file.read_text(encoding="utf-8"))
        result = self.fixture.write_result()
        result["question_id"] = "question-new"
        dr.atomic_write_json(self.fixture.task().result_path, result)

        with (
            mock.patch.object(dr, "materialize_worker_home", return_value=self.fixture.root),
            mock.patch.object(
                dr,
                "_ensure_session",
                side_effect=lambda _task, _home, runtime: dict(runtime),
            ),
            mock.patch.object(dr, "_thread_status", return_value={"state": "completed"}),
            mock.patch.object(dr, "turn_start") as turn_start_mock,
        ):
            with self.assertRaisesRegex(dr.RoomError, "stale or no longer matches"):
                dr._apply_needs_input_answer(event["event_id"], root=self.fixture.root)

        turn_start_mock.assert_not_called()
        self.assertEqual(self.fixture.task().attempt, 1)
        self.assertNotEqual(
            inbox.get(event["event_id"])["delivery"]["state"],
            "acknowledged",
        )

    def test_needs_input_validates_but_cannot_be_accepted(self):
        self.fixture.write_result("NEEDS_INPUT")
        task = self.fixture.task()
        validation = dr.validate_result(task, {"exists": False})
        self.assertEqual(validation["state"], "NEEDS_INPUT", validation["errors"])

        runtime = self.fixture.runtime()
        with (
            mock.patch.object(dr, "task_context", side_effect=[task, task]),
            mock.patch.object(dr, "load_runtime", return_value=runtime),
            mock.patch.object(dr, "_thread_status", return_value={"state": "completed"}),
        ):
            with self.assertRaisesRegex(dr.RoomError, "Cannot accept result"):
                dr.accept_task(task.task_id)

    def test_blocked_and_failed_results_cannot_self_accept(self):
        task = self.fixture.task()
        runtime = self.fixture.runtime()
        for status in ("BLOCKED", "FAILED"):
            with self.subTest(status=status):
                self.fixture.write_result(status)
                with (
                    mock.patch.object(dr, "task_context", side_effect=[task, task]),
                    mock.patch.object(dr, "load_runtime", return_value=runtime),
                    mock.patch.object(
                        dr,
                        "_thread_status",
                        return_value={"state": "completed"},
                    ),
                ):
                    with self.assertRaisesRegex(dr.RoomError, "Cannot accept result"):
                        dr.accept_task(task.task_id)

    def test_answer_reestablishes_tui_before_sending_new_work(self):
        self.fixture.write_result()
        inbox = EventInbox(self.fixture.root)
        event, _ = inbox.enqueue(self.fixture.event())
        inbox.save_answer(event["event_id"], self.fixture.answer_file.read_text(encoding="utf-8"))

        calls = []

        def ensure(_task, _home, runtime):
            calls.append("ensure")
            return dict(runtime)

        with (
            mock.patch.object(dr, "materialize_worker_home", return_value=self.fixture.root),
            mock.patch.object(dr, "_ensure_session", side_effect=ensure),
            mock.patch.object(dr, "_thread_status", return_value={"state": "completed"}),
            mock.patch.object(dr, "_connect_session") as connect_mock,
        ):
            connect_context = mock.MagicMock()
            connect_mock.return_value = connect_context
            connect_context.__enter__.return_value = mock.Mock()
            with (
                mock.patch.object(dr, "thread_resume", return_value={}),
                mock.patch.object(
                    dr,
                    "thread_turns_list",
                    return_value={
                        "data": [
                            {
                                "id": "turn-question",
                                "status": "completed",
                                "items": [],
                                "itemsView": "full",
                            }
                        ]
                    },
                ),
                mock.patch.object(
                    dr,
                    "turn_start",
                    side_effect=lambda *_args, **_kwargs: calls.append("turn_start")
                    or {"id": "turn-answer"},
                ),
            ):
                dr._apply_needs_input_answer(event["event_id"], root=self.fixture.root)

        self.assertGreaterEqual(calls.count("ensure"), 2)
        self.assertLess(calls.index("ensure"), calls.index("turn_start"))


if __name__ == "__main__":
    unittest.main()
