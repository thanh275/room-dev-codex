import contextlib
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock


EVIDENCE_DIR = Path(__file__).resolve().parent
ROOM_ROOT = EVIDENCE_DIR.parent
sys.path.insert(0, str(EVIDENCE_DIR))
sys.path.insert(1, str(ROOM_ROOT / "scripts"))

import devroom as controller
import devroom_lifecycle as lifecycle


class LifecycleProofFixture:
    def __init__(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.task_id = "GATE-A-LIFECYCLE"
        self.attempt = 1
        self.task_dir = self.root / "tasks" / self.task_id
        self.evidence_dir = self.task_dir / "evidence"
        self.evidence_dir.mkdir(parents=True)
        self.evidence_path = self.evidence_dir / "focused.log"
        self.evidence_path.write_text("focused acceptance proof\n", encoding="utf-8")
        self.result_path = self.task_dir / "result.json"
        self.result = {
            "schema_version": 1,
            "task_id": self.task_id,
            "attempt": self.attempt,
            "status": "NEEDS_INPUT",
            "summary": "Owner decision required before continuing",
            "question_id": "question-1",
            "question": "Continue with the next change?",
            "options": ["yes", "no"],
            "recommendation": "yes",
            "checkpoint": "wait-owner-checkpoint.json",
            "changed_files": [],
            "commit": None,
            "tests": [
                {
                    "check_id": "LAB-LEASE-LIFECYCLE",
                    "command_argv": ["python"],
                    "exit_code": 0,
                    "status": "PASS",
                    "evidence_path": str(self.evidence_path),
                }
            ],
            "tools_used": ["python"],
            "remaining_issues": [],
            "next_action": "Answer the durable Owner question",
        }
        self.result_path.write_text(
            json.dumps(self.result, indent=2) + "\n",
            encoding="utf-8",
        )
        self.result_sha256 = hashlib.sha256(self.result_path.read_bytes()).hexdigest()
        self.checkpoint = lifecycle.make_checkpoint(
            task_id=self.task_id,
            attempt=self.attempt,
            status="WAIT_OWNER",
            result_status="NEEDS_INPUT",
            result_path=str(self.result_path),
            result_sha256=self.result_sha256,
            evidence=[
                {
                    "path": str(self.evidence_path),
                    "sha256": hashlib.sha256(self.evidence_path.read_bytes()).hexdigest(),
                }
            ],
            session={"thread_id": "thread-1", "turn_id": "turn-1"},
            terminal={
                "window_id": 41,
                "tty": "ttys041",
                "title": self.task_id,
                "tui": {"pid": 4242, "fingerprint": "server-start-4242"},
                "allowed_tty_processes": [],
            },
            next_work=True,
            reservation_id="reservation-1",
            evidence_root=self.task_dir,
        )
        self.checkpoint_path = self.task_dir / "wait-owner-checkpoint.json"
        self.durability = lifecycle.write_checkpoint_atomic(
            self.checkpoint_path,
            self.checkpoint,
            root=self.root,
        )
        self.event = {
            "schema_version": 1,
            "event_id": "event-needs-input-1",
            "type": "NEEDS_INPUT",
            "task_id": self.task_id,
            "attempt": self.attempt,
            "thread_id": "thread-1",
            "turn_id": "turn-1",
            "result_sha256": self.result_sha256,
            "question": {
                "question_id": "question-1",
                "question": "Continue with the next change?",
                "options": ["yes", "no"],
                "recommendation": "yes",
                "checkpoint": "wait-owner-checkpoint.json",
            },
            "delivery": {"state": "pending"},
        }
        self.reservation = {
            "schema_version": 1,
            "reservation_id": "reservation-1",
            "state": "launched",
            "task_id": self.task_id,
            "project_id": "project-1",
            "attempt": self.attempt,
            "owner": "owner-1",
            "owned_processes": [
                {"pid": 4242, "fingerprint": "server-start-4242"},
                {"pid": 4243, "fingerprint": "tui-start-4243"},
            ],
        }
        self.process_exit = {
            "probe_complete": True,
            "stopped": True,
            "processes": [
                {
                    "process": "server",
                    "recorded_pid": 4242,
                    "recorded_fingerprint": "server-start-4242",
                    "owned": False,
                    "exited": True,
                    "state": "EXITED",
                    "probe_complete": True,
                },
                {
                    "process": "tui",
                    "recorded_pid": 4243,
                    "recorded_fingerprint": "tui-start-4243",
                    "owned": False,
                    "exited": True,
                    "state": "EXITED",
                    "probe_complete": True,
                },
            ],
        }
        self.cleanup = {
            "schema_version": 1,
            "task_id": self.task_id,
            "plan_id": "explicit-empty-proof",
            "declaration": "explicit-empty",
            "proven": True,
            "applied": True,
            "results": [],
        }

    def decision(self, **updates):
        arguments = {
            "task_id": self.task_id,
            "attempt": self.attempt,
            "owner_event": self.event,
            "checkpoint": self.checkpoint,
            "reservation": self.reservation,
            "process_exit": self.process_exit,
            "recorded_identities": self.reservation["owned_processes"],
            "cleanup_receipt": self.cleanup,
            "mandatory_exposures": [],
        }
        arguments.update(updates)
        return lifecycle.wait_owner_release_decision(**arguments)

    def close(self):
        self.temp.cleanup()


class WaitOwnerReleaseDecisionTests(unittest.TestCase):
    def setUp(self):
        self.fixture = LifecycleProofFixture()

    def tearDown(self):
        self.fixture.close()

    def test_r16_exact_stopped_host_owner_wait_is_releasable(self):
        decision = self.fixture.decision()
        self.assertTrue(decision["allowed"], decision["blockers"])
        self.assertEqual(decision["proof"]["event_id"], "event-needs-input-1")
        self.assertEqual(
            decision["proof"]["checkpoint_id"],
            self.fixture.checkpoint["checkpoint_id"],
        )

    def test_r15_live_unknown_or_identity_mismatch_stays_quarantined(self):
        live = json.loads(json.dumps(self.fixture.process_exit))
        live["stopped"] = False
        unknown = json.loads(json.dumps(self.fixture.process_exit))
        unknown["processes"][1]["state"] = "UNKNOWN"
        wrong_identity = json.loads(json.dumps(self.fixture.process_exit))
        wrong_identity["processes"][1]["recorded_fingerprint"] = "other-start-4243"
        for receipt, blocker in (
            (live, "recorded_process_still_live_or_unknown"),
            (unknown, "process_exit_not_proven_for_recorded_identity"),
            (wrong_identity, "recorded_process_exit_identity_mismatch"),
        ):
            with self.subTest(blocker=blocker):
                decision = self.fixture.decision(process_exit=receipt)
                self.assertFalse(decision["allowed"])
                self.assertIn(blocker, decision["blockers"])

    def test_r16_owner_event_and_checkpoint_identity_are_mandatory(self):
        acknowledged = json.loads(json.dumps(self.fixture.event))
        acknowledged["delivery"]["state"] = "acknowledged"
        wrong_session = dict(self.fixture.checkpoint)
        wrong_session["session"] = {"thread_id": "other-thread", "turn_id": "turn-1"}
        without_id = dict(wrong_session)
        without_id.pop("checkpoint_id")
        wrong_session["checkpoint_id"] = lifecycle.sha256_bytes(
            lifecycle.canonical_json_bytes(without_id)
        )
        for updates, blocker in (
            ({"owner_event": acknowledged}, "owner_event_identity_or_checkpoint_missing"),
            ({"checkpoint": wrong_session}, "owner_checkpoint_does_not_match_event"),
        ):
            with self.subTest(blocker=blocker):
                decision = self.fixture.decision(**updates)
                self.assertFalse(decision["allowed"])
                self.assertIn(blocker, decision["blockers"])

    def test_artifact_digest_and_reservation_identity_regressions_fail_closed(self):
        self.fixture.evidence_path.write_text("tampered\n", encoding="utf-8")
        tampered = self.fixture.decision()
        self.assertFalse(tampered["allowed"])
        self.assertIn("owner_checkpoint_not_durable_or_invalid", tampered["blockers"])

        self.fixture.evidence_path.write_text(
            "focused acceptance proof\n",
            encoding="utf-8",
        )
        wrong_attempt = dict(self.fixture.reservation)
        wrong_attempt["attempt"] = 2
        decision = self.fixture.decision(reservation=wrong_attempt)
        self.assertFalse(decision["allowed"])
        self.assertIn("reservation_identity_does_not_match", decision["blockers"])

    def test_no_additional_release_for_active_mandatory_exposure(self):
        for exposure in ("guest_worker", "vm_job", "native_ios", "runtime:active_service"):
            with self.subTest(exposure=exposure):
                decision = self.fixture.decision(mandatory_exposures=[exposure])
                self.assertFalse(decision["allowed"])
                self.assertIn(
                    "mandatory_exposure_still_active:" + exposure,
                    decision["blockers"],
                )


class ControllerReleaseIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.task = SimpleNamespace(
            task_id="GATE-A-LIFECYCLE",
            attempt=1,
            root=Path("/tmp/gate-a-room"),
            task_dir=Path("/tmp/gate-a-room/tasks/GATE-A-LIFECYCLE"),
            result_path=Path("/tmp/gate-a-room/tasks/GATE-A-LIFECYCLE/result.json"),
            data={"cleanup": [], "shared_resources": []},
        )
        self.runtime = {
            "task_id": self.task.task_id,
            "attempt": 1,
            "status": "ACK",
            "reservation_id": "reservation-1",
            "reservation_owner": "owner-1",
            "thread_id": "thread-1",
            "turn_id": "turn-1",
        }
        self.event = {
            "event_id": "event-needs-input-1",
            "type": "NEEDS_INPUT",
            "task_id": self.task.task_id,
            "attempt": 1,
            "thread_id": "thread-1",
            "turn_id": "turn-1",
            "question": {"question_id": "question-1"},
        }
        self.reservation = {
            "reservation_id": "reservation-1",
            "state": "launched",
            "task_id": self.task.task_id,
            "attempt": 1,
            "owned_processes": [{"pid": 4242, "fingerprint": "server-start"}],
        }
        self.process_exit = {
            "probe_complete": True,
            "stopped": True,
            "processes": [
                {
                    "recorded_pid": 4242,
                    "recorded_fingerprint": "server-start",
                    "owned": False,
                    "exited": True,
                    "state": "EXITED",
                    "probe_complete": True,
                }
            ],
        }
        self.cleanup = {
            "schema_version": 1,
            "task_id": self.task.task_id,
            "plan_id": "explicit-empty-proof",
            "declaration": "explicit-empty",
            "proven": True,
            "applied": True,
            "results": [],
        }

    def _release(self, *, stopped=True, exposures=None):
        runtime = dict(self.runtime)
        store = mock.Mock()
        store.release.return_value = {
            **self.reservation,
            "state": "released",
            "released_at": "2026-12-11T00:00:00Z",
        }
        process_exit = dict(self.process_exit)
        process_exit["stopped"] = stopped
        with (
            mock.patch.object(controller, "attempt_lock", return_value=contextlib.nullcontext()),
            mock.patch.object(controller, "task_context", return_value=self.task),
            mock.patch.object(controller, "load_runtime", return_value=runtime),
            mock.patch.object(controller, "save_runtime"),
            mock.patch.object(controller, "validate_result", return_value={
                "state": "NEEDS_INPUT",
                "result": {"status": "NEEDS_INPUT", "tests": []},
            }),
            mock.patch.object(controller, "_event_question_matches", return_value=True),
            mock.patch.object(controller, "_reservation_record", return_value=self.reservation),
            mock.patch.object(controller, "_process_exit_receipt", return_value=process_exit),
            mock.patch.object(
                controller,
                "_wait_owner_mandatory_exposures",
                return_value=list(exposures or []),
            ),
            mock.patch.object(controller, "_apply_task_cleanup") as cleanup,
            mock.patch.object(controller, "_docker_resource_residue", return_value=[]),
            mock.patch.object(
                controller,
                "_write_wait_owner_checkpoint",
                return_value=(
                    {"checkpoint_id": "checkpoint-1"},
                    {"path": "/tmp/checkpoint", "durable": True},
                ),
            ),
            mock.patch.object(
                controller.lifecycle,
                "wait_owner_release_decision",
                return_value={"allowed": True, "reason": "proven", "blockers": []},
            ),
            mock.patch.object(controller, "AdmissionStore", return_value=store),
            mock.patch.object(controller, "_record_request_end"),
            mock.patch.object(controller, "_stop_runtime_processes") as signal,
        ):
            if exposures:
                cleanup.side_effect = lambda task, current: current.__setitem__(
                    "cleanup_receipt", self.cleanup
                )
            else:
                cleanup.side_effect = lambda task, current: current.__setitem__(
                    "cleanup_receipt", self.cleanup
                )
            result = controller._release_proven_wait_owner_reservation(
                self.task,
                runtime,
                self.event,
            )
            signal.assert_not_called()
        return result, store, runtime

    def test_r13_r16_stopped_empty_cleanup_releases_through_existing_store(self):
        result, store, runtime = self._release()
        self.assertEqual(result["state"], "RELEASED")
        self.assertEqual(runtime["status"], controller.WAIT_OWNER_RELEASED_STATUS)
        store.release.assert_called_once_with(
            "reservation-1",
            owner="owner-1",
            owned_processes_stopped=True,
        )

    def test_r15_live_process_and_exposure_never_call_release_or_signal(self):
        live, store, _ = self._release(stopped=False)
        self.assertEqual(live["state"], "QUARANTINED")
        store.release.assert_not_called()

        exposed, store, _ = self._release(exposures=["runtime:active_service"])
        self.assertEqual(exposed["state"], "QUARANTINED")
        store.release.assert_not_called()


class ReleasedAnswerContinuityTests(unittest.TestCase):
    def test_answer_is_acknowledged_only_after_new_dispatch_uses_it(self):
        task = SimpleNamespace(
            task_id="GATE-A-LIFECYCLE",
            root=Path("/tmp/room"),
            attempt=2,
        )
        runtime = {
            "thread_id": "thread-new",
            "turn_id": "turn-new",
            "reservation_id": "reservation-new",
            "wait_owner_continuation": {
                "state": "DISPATCH_REQUIRED",
                "event_id": "event-needs-input-1",
                "question_id": "question-1",
                "base_attempt": 1,
                "attempt": 2,
            },
        }
        inbox = mock.Mock()
        inbox.get.return_value = {
            "event_id": "event-needs-input-1",
            "type": "NEEDS_INPUT",
            "task_id": task.task_id,
            "attempt": 1,
            "question": {"question_id": "question-1"},
        }
        inbox.answer_path.return_value = Path("/tmp/durable-answer.md")
        inbox.answer_path.return_value.write_text("yes\n", encoding="utf-8")
        self.addCleanup(inbox.answer_path.return_value.unlink)
        inbox.decision.return_value = {"decision": "ANSWERED"}
        with mock.patch.object(controller, "_event_inbox", return_value=inbox):
            controller._complete_wait_owner_continuation(task, runtime)
        inbox.acknowledge.assert_called_once()
        self.assertEqual(
            runtime["wait_owner_continuation"]["state"],
            "DISPATCHED",
        )
        self.assertEqual(
            runtime["wait_owner_continuation"]["dispatch_reservation_id"],
            "reservation-new",
        )


if __name__ == "__main__":
    unittest.main()
