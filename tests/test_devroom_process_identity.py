from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import devroom
from devroom_lifecycle import process_ownership_state
from devroom_process_identity import birth_matches, fingerprint_matches
import devroom_telegram


class ProcessIdentityTests(unittest.TestCase):
    old = "Sat 12 Dec 21:10:51 2026"
    current = "Sat Dec 12 21:10:51 2026"
    cmd = "/bin/tool worker · launch"

    def test_mixed_locale_is_same_process_and_preserves_unicode_argv(self):
        recorded = f"{self.old}   {self.cmd}"
        observed = f"{self.current} {self.cmd}"
        self.assertTrue(fingerprint_matches(recorded, observed))
        state = process_ownership_state(
            {"pid": 42, "fingerprint": recorded}, {"pid": 42, "fingerprint": observed}
        )
        self.assertEqual(state["state"], "OWNED")
        self.assertFalse(state["exited"])

    def test_different_argv_with_same_birth_and_missing_locale_are_not_exit(self):
        recorded = {"pid": 42, "fingerprint": f"{self.old} {self.cmd}"}
        for observed in (f"{self.current} /bin/other", "sam 12 déc 21:10:51 2026 /bin/other"):
            with self.subTest(observed=observed):
                result = process_ownership_state(recorded, {"pid": 42, "fingerprint": observed})
                self.assertEqual(result["state"], "UNKNOWN")
                self.assertFalse(result["exited"])

    def test_different_birth_is_pid_reused(self):
        observed = self.current.replace("21:10:51", "21:10:52")
        self.assertFalse(birth_matches(self.old, observed))
        state = process_ownership_state(
            {"pid": 42, "fingerprint": f"{self.old} {self.cmd}"},
            {"pid": 42, "fingerprint": f"{observed} {self.cmd}"},
        )
        self.assertEqual(state["state"], "PID_REUSED")

    def test_receiver_accepts_legacy_birth_but_still_requires_exact_command(self):
        receipt = {"pid": 42, "birth": self.old}
        source = devroom_telegram.SOURCE
        with (
            patch.object(devroom_telegram, "process_birth", return_value=self.current),
            patch.object(devroom_telegram.subprocess, "run") as run,
        ):
            run.return_value = SimpleNamespace(returncode=0, stdout=f"/bin/python {source} run")
            self.assertTrue(devroom_telegram.receiver_matches(receipt))
            run.return_value.stdout = f"/bin/python {source} supervise"
            self.assertFalse(devroom_telegram.receiver_matches(receipt))

    def test_closed_tui_reconciles_completed_exact_turn_for_review(self):
        event = {"type": "READY_FOR_REVIEW"}
        turn = {"id": "turn-1", "status": "completed"}
        task = SimpleNamespace(task_id="TASK", attempt=1)
        runtime = {"attempt": 1, "turn_id": "turn-1", "pid": 42, "pid_fingerprint": self.current}
        inbox = Mock()
        inbox.enqueue.return_value = event, True
        with (
            patch.object(devroom, "validate_result", return_value={"state": "VALID"}),
            patch.object(devroom, "verify_tui_exact", return_value=False),
            patch.object(devroom, "process_is_owned", return_value=True),
            patch.object(devroom, "_thread_status", return_value={"turn": turn, "state": "completed"}),
            patch.object(devroom, "_result_event", return_value=event) as result_event,
        ):
            self.assertEqual(devroom._health_event(inbox, task, runtime), event)
            result_event.assert_called_once_with(inbox, task, runtime, turn)
            inbox.enqueue.assert_called_once_with(event)
