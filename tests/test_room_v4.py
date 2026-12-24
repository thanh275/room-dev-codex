"""Offline checks of room-level behavior without touching a live Scheduler."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import devroom_scheduler as scheduler
import devroom_scheduler_control as control
import launch_boss as boss


class LaunchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.room = Path(tmp.name).resolve()
        self.paths = boss.room_paths(self.room)
        for name, kwargs in (
            ("find_code", {"return_value": "code"}),
            ("prepare", {"return_value": self.paths}),
            ("child_environment", {"return_value": {}}),
            ("open_workspace", {"return_value": self.room / "test.code-workspace"}),
            ("ensure_extension", {}),
        ):
            setattr(self, name, self.enterContext(mock.patch.object(boss, name, **kwargs)))
        self.which = self.enterContext(mock.patch.object(boss.shutil, "which", return_value="codex"))
        self.start = self.enterContext(mock.patch.object(scheduler, "start"))
        self.popen = self.enterContext(mock.patch.object(boss.subprocess, "Popen"))
        self.exec = self.enterContext(mock.patch.object(boss.os, "execvpe"))
        self.enterContext(mock.patch.object(boss.os, "chdir"))
        self.enterContext(redirect_stdout(StringIO()))
        self.enterContext(redirect_stderr(StringIO()))

    def test_missing_app_never_starts_scheduler(self):
        self.find_code.return_value = None
        self.which.return_value = None
        for name in ("cli", "vscode"):
            with self.subTest(name=name):
                self.assertEqual(boss.main([name]), 2)
                self.start.assert_not_called()
                self.prepare.assert_not_called()
        self.popen.assert_not_called()
        self.exec.assert_not_called()

    def test_dry_checks_never_start(self):
        for args in (["check"], ["prepare"], ["vscode", "--dry-run"], ["cli", "--dry-run"]):
            self.assertEqual(boss.main(args), 0)
        self.start.assert_not_called()
        self.popen.assert_not_called()

    def test_extension_failure_never_starts(self):
        self.ensure_extension.side_effect = boss.LaunchError("unavailable")
        self.assertEqual(boss.main(["vscode"]), 2)
        self.start.assert_not_called()

    def test_login_failure_never_starts(self):
        with (
            mock.patch.object(boss.subprocess, "run", return_value=mock.Mock(returncode=1)),
            mock.patch.object(boss.subprocess, "call", return_value=1),
        ):
            self.assertEqual(boss.main(["cli"]), 2)
        self.start.assert_not_called()

    def test_vscode_ready(self):
        self.assertEqual(boss.main(["vscode"]), 0)
        self.start.assert_called_once_with(self.room)
        self.popen.assert_called_once()

    def test_cli_ready(self):
        with mock.patch.object(boss.subprocess, "run", return_value=mock.Mock(returncode=0)):
            self.assertEqual(boss.main(["cli"]), 0)
        self.start.assert_called_once_with(self.room)
        self.exec.assert_called_once()


class SchedulerMenuTests(unittest.TestCase):
    def setUp(self):
        import devroom_scheduler_menu as menu

        self.menu = menu
        self.selection = dict(
            scheduler_mode="SOLO",
            solo_target_current=True,
            solo_project="alpha",
            solo_boss="boss-current",
            generation=3,
            revision=4,
        )

    def test_confirmation_requires_current_exact_selection(self):
        self.assertTrue(self.menu.confirmed(self.selection, self.selection, "SOLO", "alpha"))
        for key, changes in {
            "solo_target_current": [False, None, 1, "true"],
            "solo_project": ["beta", None],
            "solo_boss": [None, "boss-new", ""],
            "generation": [4, None, True],
            "revision": [3, None, False],
            "scheduler_mode": ["MULTI_BOSS", None],
        }.items():
            for change in changes:
                other = dict(self.selection)
                if change is None:
                    other.pop(key)
                else:
                    other[key] = change
                with self.subTest(key=key, change=change):
                    self.assertFalse(self.menu.confirmed(self.selection, other, "SOLO", "alpha"))
                    self.assertFalse(self.menu.confirmed(other, self.selection, "SOLO", "alpha"))
        for bogus in (None, [], "SOLO alpha", {"other": self.selection}):
            self.assertFalse(self.menu.confirmed(self.selection, bogus, "SOLO", "alpha"))

    def test_multi_does_not_inherit_a_solo_project(self):
        row = dict(
            scheduler_mode="MULTI_BOSS",
            solo_project=None,
            solo_boss=None,
            generation=None,
            revision=8,
            solo_target_current=True,
        )
        self.assertTrue(self.menu.confirmed(row, row, "MULTI_BOSS", None))
        self.assertFalse(self.menu.confirmed(row, dict(row, solo_project="alpha"), "MULTI_BOSS", None))

    def test_workload_counts_follow_controller(self):
        for state in control.LAUNCH_STATES:
            for reservation in ("reserved", "launched"):
                record = dict(project_id="alpha", runtime_state=state, state=reservation)
                labels, mismatch = self.menu.workload_marks({"active_workloads": [record], "running": 1})
                self.assertIn(state, str(labels["alpha"]))
                self.assertFalse(mismatch)
        rows = [
            dict(project_id="alpha", state="reserved", runtime_state=None),
            dict(project_id="beta", state="launched", runtime_state="STOPPED"),
        ]
        labels, mismatch = self.menu.workload_marks({"active_workloads": rows, "running": 0})
        self.assertTrue(all("giữ chỗ" in str(labels[x]) for x in ("alpha", "beta")))
        self.assertFalse(mismatch)
        self.assertTrue(self.menu.workload_marks({"active_workloads": rows, "running": 1})[1])

    def test_invalid_data_cannot_claim_running(self):
        for bad in (
            None,
            "invalid",
            {"active_workloads": {}},
            {"active_workloads": [None], "running": 0},
            {"active_workloads": [{"project_id": "x", "state": "RUNNING"}], "running": 1},
            {
                "active_workloads": [{"project_id": "x", "state": "reserved", "runtime_state": []}],
                "running": 1,
            },
        ):
            self.assertEqual(self.menu.workload_marks(bad), ({}, True))

    def test_stale_readback_never_prints_success(self):
        for snapshot in [
            dict(self.selection, solo_target_current=False),
            None,
            dict(self.selection, generation=4),
        ]:
            output = StringIO()
            with (
                redirect_stdout(output),
                mock.patch.object(output, "isatty", return_value=True),
                mock.patch.object(self.menu.sys.stdin, "isatty", return_value=True),
                mock.patch.object(self.menu, "set_local_mode", return_value=self.selection),
                mock.patch.object(self.menu, "show_status", return_value=snapshot),
            ):
                self.menu.change("SOLO", "alpha")
            self.assertNotIn("THÀNH CÔNG", output.getvalue())

    def test_readback_must_match_the_revision_saved_by_the_owner(self):
        saved = dict(mode="SOLO", project_id="alpha", boss_id="boss-current", generation=3, revision=4)
        with (
            mock.patch.object(control, "BossRegistry") as registry,
            mock.patch.object(control, "AdmissionStore") as store,
            mock.patch.object(control, "status") as readback,
        ):
            registry.return_value.snapshot.return_value = {"alpha": dict(saved, status="ACTIVE")}
            store.return_value.set_scheduler_mode.return_value = saved
            readback.return_value = self.selection
            self.assertEqual(
                control.set_mode(ROOT, "SOLO", "alpha", actor="local_owner"), self.selection
            )
            for field, value in (("revision", 5), ("generation", 4),
                                 ("solo_boss", "replacement"), ("solo_target_current", False)):
                with self.subTest(field=field), self.assertRaises(control.AdmissionError):
                    readback.return_value = {**self.selection, field: value}
                    control.set_mode(ROOT, "SOLO", "alpha", actor="local_owner")

    def test_an_active_scheduler_is_not_started_twice(self):
        with (
            mock.patch.object(scheduler, "BossRegistry"),
            mock.patch.object(scheduler, "enabled", return_value=True),
            mock.patch.object(scheduler, "running", return_value=True),
            mock.patch.object(scheduler.subprocess, "Popen") as create,
        ):
            scheduler.start(ROOT)
            create.assert_not_called()

    def test_non_interactive_changes_denied(self):
        with (
            mock.patch.object(self.menu.sys.stdin, "isatty", return_value=False),
            mock.patch.object(self.menu, "set_local_mode") as setter,
            redirect_stdout(StringIO()),
        ):
            self.menu.change("SOLO", "alpha")
            setter.assert_not_called()


if __name__ == "__main__":
    unittest.main()
