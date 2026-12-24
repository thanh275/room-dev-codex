import unittest

import devroom_pm_app_server as pm
import devroom_vm_windows_login as win


class GuestActivationFollowupTests(unittest.TestCase):
    def test_windows_runner_must_pin_the_controller_task(self):
        old = b"$script:ProviderTasks = @{\n    'openai-login' = 'DEMO-WINDOWS-GROUP-LAUNCH'\n}\n"
        with self.assertRaisesRegex(win.WindowsLoginError, "WINDOWS_LOGIN_RUNNER_TASK_PIN"):
            win.validate_group_runner_task(old, win.LIVE_GROUP_TASK_ID)
        win.validate_group_runner_task(old, win.GROUP_LAUNCH_TASK_ID)
        repaired = old.replace(win.GROUP_LAUNCH_TASK_ID.encode(), win.LIVE_GROUP_TASK_ID.encode())
        win.validate_group_runner_task(repaired, win.LIVE_GROUP_TASK_ID)

    def test_assistant_items_preserve_only_scoped_deduplicated_counts(self):
        metrics = pm.ProtocolMetrics()
        item = {"type": "agentMessage", "id": "test-message", "text": "Private example"}
        for method, thread, turn in (
            ("item/started", "thread", "turn"),
            ("item/completed", "other", "turn"),
            ("item/completed", "thread", "other"),
            ("item/completed", "thread", "turn"),
            ("item/completed", "thread", "turn"),
        ):
            pm._observe_turn_event(
                {"method": method, "params": {"threadId": thread, "turnId": turn, "item": item}},
                thread_id="thread", turn_id="turn", metrics=metrics, seen_tools=set(),
            )
        self.assertEqual(len(metrics.agent_message_ids), 1)
        self.assertEqual(metrics.tool_calls, 0)
        self.assertNotIn("Private example", repr(metrics))
