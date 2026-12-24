import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import devroom as controller
import devroom_lifecycle as lifecycle
import devroom_scheduler


class LifecycleFixture:
    def __init__(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.task_id = "ROOM-LIFECYCLE"
        self.task_dir = self.root / "tasks" / self.task_id
        self.task_dir.mkdir(parents=True)
        self.evidence_path = self.task_dir / "focused-tests.log"
        self.evidence_path.write_text("focused tests: PASS\n", encoding="utf-8")
        self.result_path = self.task_dir / "result.json"
        self.result_path.write_text('{"status": "READY_FOR_REVIEW"}\n', encoding="utf-8")
        self.checkpoint_path = self.task_dir / "checkpoint.json"
        self.terminal = {
            "window_id": 41,
            "tty": "ttys007",
            "title": "PHONG DEV CODEX - ROOM-LIFECYCLE - attempt 1",
            "tui": {"pid": 100, "fingerprint": "tui-start"},
            "allowed_tty_processes": [
                {"pid": 90, "fingerprint": "login-shell-start"}
            ],
        }

    def checkpoint(
        self,
        *,
        status="ACCEPTED",
        next_work=False,
        with_evidence=True,
        thread_id="thread-v3",
        turn_id="turn-v3",
        result_status="READY_FOR_REVIEW",
        result_path=None,
        result_sha256=None,
    ):
        selected_result = Path(result_path) if result_path else self.result_path
        if result_sha256 is None:
            result_sha256 = (
                lifecycle.sha256_file(selected_result)
                if selected_result.is_file()
                else "0" * 64
            )
        evidence = []
        if with_evidence:
            evidence.append(
                {
                    "path": str(self.evidence_path),
                    "sha256": lifecycle.sha256_file(self.evidence_path),
                }
            )
        return lifecycle.make_checkpoint(
            task_id=self.task_id,
            attempt=1,
            status=status,
            result_status=result_status,
            result_path=str(selected_result),
            result_sha256=result_sha256,
            evidence=evidence,
            session={"thread_id": thread_id, "turn_id": turn_id},
            terminal=self.terminal,
            next_work=next_work,
            reservation_id="reservation-v3",
            evidence_root=self.task_dir,
            created_at="2026-12-09T00:00:00Z",
        )

    def durable(self, checkpoint):
        return lifecycle.write_checkpoint_atomic(
            self.checkpoint_path,
            checkpoint,
            root=self.root,
        )

    def terminal_observation(self, **updates):
        value = {
            "state": "PRESENT",
            "window_id": self.terminal["window_id"],
            "tty": self.terminal["tty"],
            "title": self.terminal["title"],
            "busy": False,
        }
        value.update(updates)
        return value

    def close(self):
        self.temp.cleanup()


class ProcessAndCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.fixture = LifecycleFixture()

    def tearDown(self):
        self.fixture.close()

    def test_pid_reuse_means_recorded_process_exited(self):
        state = lifecycle.process_ownership_state(
            {"pid": 100, "fingerprint": "tui-start"},
            {"pid": 100, "fingerprint": "unrelated-reused-pid"},
        )
        self.assertEqual(state["state"], "PID_REUSED")
        self.assertTrue(state["exited"])
        self.assertFalse(state["owned"])

    def test_incomplete_process_probe_is_never_treated_as_exit(self):
        state = lifecycle.process_ownership_state(
            {"pid": 100, "fingerprint": "tui-start"},
            None,
            probe_complete=False,
        )
        self.assertEqual(state["state"], "UNKNOWN")
        self.assertFalse(state["exited"])

    def test_accepted_without_next_work_requires_evidence_and_session(self):
        with self.assertRaisesRegex(lifecycle.LifecycleError, "requires evidence"):
            self.fixture.checkpoint(with_evidence=False)
        with self.assertRaisesRegex(lifecycle.LifecycleError, "thread_id"):
            self.fixture.checkpoint(thread_id=" ")

        checkpoint = self.fixture.checkpoint()
        self.assertEqual(checkpoint["session"]["thread_id"], "thread-v3")
        self.assertEqual(checkpoint["evidence"][0]["sha256"], lifecycle.sha256_file(
            self.fixture.evidence_path
        ))

    def test_accepted_without_next_work_requires_existing_result_and_exact_digest(self):
        missing = self.fixture.task_dir / "missing-result.json"
        with self.assertRaisesRegex(lifecycle.LifecycleError, "does not exist"):
            self.fixture.checkpoint(result_path=missing)
        with self.assertRaisesRegex(lifecycle.LifecycleError, "sha256"):
            self.fixture.checkpoint(result_sha256="a" * 64)
        with self.assertRaisesRegex(lifecycle.LifecycleError, "READY_FOR_REVIEW"):
            self.fixture.checkpoint(result_status="BLOCKED")

    def test_checkpoint_is_atomic_idempotent_and_tamper_evident(self):
        checkpoint = self.fixture.checkpoint()
        first = self.fixture.durable(checkpoint)
        second = self.fixture.durable(checkpoint)
        self.assertEqual(first["sha256"], second["sha256"])
        self.assertTrue(
            lifecycle.checkpoint_is_durable(checkpoint, first)
        )

        stored = json.loads(self.fixture.checkpoint_path.read_text(encoding="utf-8"))
        stored["status"] = "REWORK"
        self.fixture.checkpoint_path.write_text(
            json.dumps(stored),
            encoding="utf-8",
        )
        self.assertFalse(lifecycle.checkpoint_is_durable(checkpoint, first))

        changed_checkpoint = self.fixture.checkpoint(status="BLOCKED")
        changed_checkpoint["checkpoint_id"] = checkpoint["checkpoint_id"]
        with self.assertRaisesRegex(lifecycle.LifecycleError, "checkpoint_id"):
            lifecycle.validate_checkpoint(changed_checkpoint)


class TerminalLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.fixture = LifecycleFixture()
        self.checkpoint = self.fixture.checkpoint()
        self.durability = self.fixture.durable(self.checkpoint)
        self.shell = self.fixture.terminal["allowed_tty_processes"][0]

    def tearDown(self):
        self.fixture.close()

    def decision(self, **updates):
        arguments = {
            "durability": self.durability,
            "current_tui": None,
            "tty_processes": [{**self.shell, "tty": self.fixture.terminal["tty"]}],
            "terminal_observation": self.fixture.terminal_observation(),
        }
        arguments.update(updates)
        return lifecycle.plan_exact_tab_close(self.checkpoint, **arguments)

    def test_terminal_survives_every_non_accepted_branch(self):
        for status in sorted(lifecycle.TERMINAL_PRESERVATION_STATUSES):
            with self.subTest(status=status):
                checkpoint = self.fixture.checkpoint(status=status)
                durable = self.fixture.durable(checkpoint)
                decision = lifecycle.plan_exact_tab_close(
                    checkpoint,
                    durability=durable,
                    current_tui=None,
                    tty_processes=[],
                    terminal_observation=self.fixture.terminal_observation(),
                )
                self.assertEqual(decision["action"], "PRESERVE")
                self.assertFalse(decision["ready"])

    def test_accepted_with_next_work_preserves_terminal(self):
        checkpoint = self.fixture.checkpoint(next_work=True)
        durable = self.fixture.durable(checkpoint)
        decision = lifecycle.plan_exact_tab_close(
            checkpoint,
            durability=durable,
            current_tui=None,
            tty_processes=[],
            terminal_observation=self.fixture.terminal_observation(),
        )
        self.assertEqual(decision["action"], "PRESERVE")

    def test_tampered_or_missing_result_blocks_close_approval(self):
        original = self.fixture.result_path.read_bytes()
        self.fixture.result_path.write_text(
            '{"status": "TAMPERED"}\n',
            encoding="utf-8",
        )
        with self.assertRaisesRegex(lifecycle.LifecycleError, "sha256"):
            self.decision()

        self.fixture.result_path.write_bytes(original)
        self.fixture.result_path.unlink()
        with self.assertRaisesRegex(lifecycle.LifecycleError, "does not exist"):
            self.decision()

    def test_live_owned_pid_suppresses_close(self):
        decision = self.decision(
            current_tui={"pid": 100, "fingerprint": "tui-start"}
        )
        self.assertEqual(decision["action"], "SUPPRESS")
        self.assertIn("still live", decision["reason"])

    def test_pid_reuse_is_exit_but_unrelated_tty_process_suppresses(self):
        decision = self.decision(
            current_tui={"pid": 100, "fingerprint": "unrelated-reused-pid"},
            tty_processes=[
                {**self.shell, "tty": self.fixture.terminal["tty"]},
                {
                    "pid": 555,
                    "fingerprint": "new-command",
                    "tty": self.fixture.terminal["tty"],
                },
            ],
        )
        self.assertEqual(decision["action"], "SUPPRESS")
        self.assertEqual(decision["process"]["state"], "PID_REUSED")
        self.assertIn("unrelated process 555", decision["reason"])

    def test_wrong_tty_title_or_busy_state_suppresses_close(self):
        cases = {
            "wrong tty": self.fixture.terminal_observation(tty="ttys008"),
            "wrong title": self.fixture.terminal_observation(title="someone else"),
            "busy": self.fixture.terminal_observation(busy=True),
        }
        for name, observation in cases.items():
            with self.subTest(case=name):
                decision = self.decision(terminal_observation=observation)
                self.assertEqual(decision["action"], "SUPPRESS")
                self.assertFalse(decision["ready"])

    def test_wrong_tty_process_observation_suppresses_close(self):
        decision = self.decision(
            tty_processes=[{**self.shell, "tty": "ttys008"}]
        )
        self.assertEqual(decision["action"], "SUPPRESS")
        self.assertIn("wrong TTY", decision["reason"])

    def test_exact_exit_and_identity_make_close_ready(self):
        decision = self.decision(
            current_tui={"pid": 100, "fingerprint": "unrelated-reused-pid"}
        )
        self.assertEqual(decision["action"], "CLOSE")
        self.assertTrue(decision["ready"])
        argv = lifecycle.exact_tab_close_argv(
            REPO_ROOT / "scripts/devroom_close_terminal.applescript",
            self.checkpoint,
        )
        self.assertEqual(argv[2:5], ["41", "ttys007", self.fixture.terminal["title"]])
        self.assertEqual(argv[5], self.checkpoint["checkpoint_id"])

    def test_native_rewritten_title_closes_only_with_strong_original_identity(self):
        second_shell = {"pid": 91, "fingerprint": "second-login-shell-start"}
        self.fixture.terminal["allowed_tty_processes"].append(second_shell)
        checkpoint = self.fixture.checkpoint()
        durability = self.fixture.durable(checkpoint)
        rewritten = "Thực hiện task ROOM-LIFECYCLE "
        observation = self.fixture.terminal_observation(title=rewritten)
        tty_processes = [
            {**self.shell, "tty": self.fixture.terminal["tty"]},
            {**second_shell, "tty": self.fixture.terminal["tty"]},
        ]
        decision = lifecycle.plan_exact_tab_close(
            checkpoint,
            durability=durability,
            current_tui=None,
            tty_processes=tty_processes,
            tty_probe_complete=True,
            terminal_observation=observation,
            owned_processes_stopped=True,
        )
        self.assertEqual(decision["action"], "CLOSE")
        self.assertEqual(decision["title_association"], "task-tag-boundary")
        self.assertEqual(decision["original_title"], self.fixture.terminal["title"])
        argv = lifecycle.exact_tab_close_argv(
            REPO_ROOT / "scripts/devroom_close_terminal.applescript",
            checkpoint,
            expected_title=decision["title"],
        )
        self.assertEqual(argv[4], rewritten)
        self.assertEqual(checkpoint["terminal"]["title"], self.fixture.terminal["title"])

    def test_unique_tty_window_correction_uses_original_checkpoint_token(self):
        checkpoint = self.fixture.checkpoint()
        durability = self.fixture.durable(checkpoint)
        corrected_window_id = 40
        observation = self.fixture.terminal_observation(
            window_id=corrected_window_id,
            title="Thực hiện task ROOM-LIFECYCLE ",
        )
        correction = {
            "reason": "unique_tty_window_scan",
            "candidate_count": 1,
            "corrected_window_id": corrected_window_id,
            "original_tty": self.fixture.terminal["tty"],
            "observed_tty": self.fixture.terminal["tty"],
            "owned_processes_stopped": True,
        }
        decision = lifecycle.plan_exact_tab_close(
            checkpoint,
            durability=durability,
            current_tui=None,
            tty_processes=[{**self.shell, "tty": self.fixture.terminal["tty"]}],
            tty_probe_complete=True,
            terminal_observation=observation,
            owned_processes_stopped=True,
            corrected_window_id=corrected_window_id,
            window_id_correction=correction,
        )
        self.assertEqual(decision["action"], "CLOSE")
        self.assertEqual(decision["window_id"], corrected_window_id)
        argv = lifecycle.exact_tab_close_argv(
            REPO_ROOT / "scripts/devroom_close_terminal.applescript",
            checkpoint,
            expected_title=decision["title"],
            expected_window_id=corrected_window_id,
        )
        self.assertEqual(argv[2], str(corrected_window_id))
        self.assertEqual(argv[5], checkpoint["checkpoint_id"])
        rejected = lifecycle.plan_exact_tab_close(
            checkpoint,
            durability=durability,
            current_tui=None,
            tty_processes=[{**self.shell, "tty": self.fixture.terminal["tty"]}],
            terminal_observation=observation,
            corrected_window_id=corrected_window_id,
            window_id_correction={**correction, "candidate_count": 2},
        )
        self.assertEqual(rejected["action"], "SUPPRESS")
        self.assertIn("window ID", rejected["reason"])

    def test_rewritten_title_rejects_empty_wrong_moved_shell_and_unrelated_processes(self):
        second_shell = {"pid": 91, "fingerprint": "second-login-shell-start"}
        self.fixture.terminal["allowed_tty_processes"].append(second_shell)
        checkpoint = self.fixture.checkpoint()
        durability = self.fixture.durable(checkpoint)
        original_shells = [
            {**self.shell, "tty": self.fixture.terminal["tty"]},
            {**second_shell, "tty": self.fixture.terminal["tty"]},
        ]
        cases = [
            (
                "empty",
                {"durability": durability, "current_tui": None,
                 "tty_processes": original_shells,
                 "terminal_observation": self.fixture.terminal_observation(title="")},
            ),
            (
                "wrong",
                {"durability": durability, "current_tui": None,
                 "tty_processes": original_shells,
                 "terminal_observation": self.fixture.terminal_observation(
                     title="Thực hiện task OTHER-TASK "
                 )},
            ),
            (
                "moved",
                {"durability": durability, "current_tui": None,
                 "tty_processes": original_shells,
                 "terminal_observation": self.fixture.terminal_observation(
                     title="Thực hiện task ROOM-LIFECYCLE ",
                     tty="ttys099",
                 )},
            ),
            (
                "changed shell",
                {"durability": durability, "current_tui": None,
                 "tty_processes": [original_shells[0],
                                   {**original_shells[1], "fingerprint": "changed"}],
                 "terminal_observation": self.fixture.terminal_observation(
                     title="Thực hiện task ROOM-LIFECYCLE "
                 )},
            ),
            (
                "new unrelated",
                {"durability": durability, "current_tui": None,
                 "tty_processes": original_shells + [
                     {"pid": 777, "fingerprint": "new", "tty": self.fixture.terminal["tty"]}
                 ],
                 "terminal_observation": self.fixture.terminal_observation(
                     title="Thực hiện task ROOM-LIFECYCLE "
                 )},
            ),
            (
                "owned not stopped",
                {"durability": durability, "current_tui": None,
                 "tty_processes": original_shells,
                 "terminal_observation": self.fixture.terminal_observation(
                     title="Thực hiện task ROOM-LIFECYCLE "
                 ),
                 "owned_processes_stopped": False},
            ),
        ]
        for name, arguments in cases:
            with self.subTest(case=name):
                decision = lifecycle.plan_exact_tab_close(checkpoint, **arguments)
                self.assertEqual(decision["action"], "SUPPRESS")
                self.assertFalse(decision["ready"])

    def test_recorded_close_receipt_makes_absent_tab_idempotent(self):
        closed = lifecycle.checkpoint_with_terminal_result(
            self.checkpoint,
            state="CLOSED",
            reason="exact tab closed",
        )
        durability = self.fixture.durable(closed)
        decision = lifecycle.plan_exact_tab_close(
            closed,
            durability=durability,
            current_tui=None,
            tty_processes=[],
            terminal_observation={"state": "ABSENT"},
        )
        self.assertEqual(decision["action"], "ALREADY_CLOSED")
        self.assertFalse(decision["ready"])

    def test_close_wrapper_is_dry_run_by_default(self):
        calls = []

        def runner(*args, **kwargs):
            calls.append((args, kwargs))
            raise AssertionError("dry run must not execute osascript")

        result = lifecycle.run_exact_tab_close(
            REPO_ROOT / "scripts/devroom_close_terminal.applescript",
            self.checkpoint,
            durability=self.durability,
            current_tui=None,
            tty_processes=[{**self.shell, "tty": self.fixture.terminal["tty"]}],
            terminal_observation=self.fixture.terminal_observation(),
            runner=runner,
        )
        self.assertTrue(result["ready"])
        self.assertFalse(result["executed"])
        self.assertEqual(calls, [])

    def test_single_tab_window_close_path_and_multi_tab_guard(self):
        source = REPO_ROOT / "scripts/devroom_close_terminal.applescript"
        text = source.read_text(encoding="utf-8")
        self.assertIn("count of tabs of targetWindow", text)
        self.assertIn("shared-window-multiple-tabs", text)
        self.assertIn("close targetWindow", text)
        self.assertIn("close-not-verified", text)
        self.assertNotIn("close targetTab", text)

        argv = lifecycle.exact_tab_close_argv(source, self.checkpoint)
        completed = subprocess.CompletedProcess(
            argv,
            0,
            stdout=(
                "CLOSED|window=41|tty=ttys007|token="
                + self.checkpoint["checkpoint_id"]
                + "\n"
            ),
            stderr="",
        )
        result = lifecycle.run_exact_tab_close(
            source,
            self.checkpoint,
            durability=self.durability,
            current_tui=None,
            tty_processes=[{**self.shell, "tty": self.fixture.terminal["tty"]}],
            terminal_observation=self.fixture.terminal_observation(),
            apply=True,
            runner=lambda *args, **kwargs: completed,
        )
        self.assertEqual(result["state"], "CLOSED")
        self.assertTrue(result["executed"])
        self.assertIn(
            f"token={self.checkpoint['checkpoint_id']}",
            result["raw"],
        )

    def test_apple_script_compiles_without_closing_a_real_tab(self):
        source = REPO_ROOT / "scripts/devroom_close_terminal.applescript"
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "close.scpt"
            completed = subprocess.run(
                ["/usr/bin/osacompile", "-o", str(output), str(source)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(
                completed.returncode,
                0,
                completed.stderr,
            )
            self.assertTrue(output.is_file())
        text = source.read_text(encoding="utf-8")
        self.assertIn("window id expectedWindowID", text)
        self.assertIn("tty of targetTab", text)
        self.assertIn("«property titl» of targetTab", text)
        self.assertIn("busy of targetTab", text)


class CleanupAndReservationTests(unittest.TestCase):
    def setUp(self):
        self.fixture = LifecycleFixture()

    def tearDown(self):
        self.fixture.close()

    def test_cleanup_is_explicit_task_owned_and_root_bounded(self):
        owned = self.fixture.task_dir / "tmp" / "owned.log"
        owned.parent.mkdir()
        owned.write_text("owned\n", encoding="utf-8")
        foreign = self.fixture.root / "tasks" / "OTHER" / "tmp.log"
        foreign.parent.mkdir(parents=True)
        foreign.write_text("other\n", encoding="utf-8")
        outside = Path(self.fixture.temp.name).parent / "outside-v3.log"

        plan = lifecycle.plan_owned_cleanup(
            self.fixture.root,
            self.fixture.task_id,
            [
                {
                    "path": str(owned),
                    "owner_task_id": self.fixture.task_id,
                    "artifact_id": "focused-log",
                },
                {
                    "path": str(foreign),
                    "owner_task_id": "OTHER",
                    "artifact_id": "other-log",
                },
                {
                    "path": str(outside),
                    "owner_task_id": self.fixture.task_id,
                    "artifact_id": "outside-log",
                },
                {
                    "path": str(self.fixture.root),
                    "owner_task_id": self.fixture.task_id,
                    "artifact_id": "root",
                    "recursive": True,
                },
            ],
        )
        self.assertEqual(len(plan["allowed"]), 1)
        self.assertEqual(len(plan["rejected"]), 3)
        refused = lifecycle.execute_cleanup_plan(plan, apply=True)
        self.assertFalse(refused["proven"])
        self.assertTrue(owned.exists())

    def test_cleanup_apply_is_idempotent_and_proves_absence(self):
        owned = self.fixture.task_dir / "tmp" / "owned.log"
        owned.parent.mkdir()
        owned.write_text("owned\n", encoding="utf-8")
        plan = lifecycle.plan_owned_cleanup(
            self.fixture.root,
            self.fixture.task_id,
            [
                {
                    "path": str(owned),
                    "owner_task_id": self.fixture.task_id,
                    "artifact_id": "focused-log",
                }
            ],
        )
        dry_run = lifecycle.execute_cleanup_plan(plan)
        self.assertFalse(dry_run["proven"])
        self.assertTrue(owned.exists())

        first = lifecycle.execute_cleanup_plan(plan, apply=True)
        second = lifecycle.execute_cleanup_plan(plan, apply=True)
        self.assertTrue(first["proven"])
        self.assertTrue(second["proven"])
        self.assertFalse(owned.exists())
        self.assertEqual(second["results"][0]["state"], "ALREADY_ABSENT")

    def test_tampered_cleanup_plan_is_rejected_before_any_delete(self):
        owned = self.fixture.task_dir / "tmp" / "owned.log"
        owned.parent.mkdir()
        owned.write_text("owned\n", encoding="utf-8")
        plan = lifecycle.plan_owned_cleanup(
            self.fixture.root,
            self.fixture.task_id,
            [
                {
                    "path": str(owned),
                    "owner_task_id": self.fixture.task_id,
                    "artifact_id": "focused-log",
                }
            ],
        )
        plan["root"] = str(self.fixture.root.parent)
        with self.assertRaises(lifecycle.LifecycleError):
            lifecycle.execute_cleanup_plan(plan, apply=True)
        self.assertTrue(owned.exists())

    def test_recursive_cleanup_requires_recursive_flag(self):
        owned_dir = self.fixture.task_dir / "tmp"
        owned_dir.mkdir()
        (owned_dir / "nested.log").write_text("nested\n", encoding="utf-8")
        plan = lifecycle.plan_owned_cleanup(
            self.fixture.root,
            self.fixture.task_id,
            [
                {
                    "path": str(owned_dir),
                    "owner_task_id": self.fixture.task_id,
                    "artifact_id": "tmp-dir",
                }
            ],
        )
        receipt = lifecycle.execute_cleanup_plan(plan, apply=True)
        self.assertFalse(receipt["proven"])
        self.assertEqual(receipt["results"][0]["state"], "FAILED")
        self.assertTrue(owned_dir.exists())

    def test_recursive_leaf_symlink_is_removed_without_touching_shared_target(self):
        shared = self.fixture.root / "shared"
        shared.mkdir()
        marker = shared / "marker.txt"
        marker.write_text("shared\n", encoding="utf-8")
        link = self.fixture.task_dir / "link"
        link.symlink_to(shared, target_is_directory=True)

        plan = lifecycle.plan_owned_cleanup(
            self.fixture.root,
            self.fixture.task_id,
            [
                {
                    "path": str(link),
                    "owner_task_id": self.fixture.task_id,
                    "artifact_id": "owned-link",
                    "recursive": True,
                }
            ],
        )
        self.assertEqual(
            plan["allowed"][0]["path"],
            str(link.parent.resolve(strict=False) / link.name),
        )
        self.assertEqual(plan["allowed"][0]["leaf"]["kind"], "SYMLINK")
        receipt = lifecycle.execute_cleanup_plan(plan, apply=True)
        self.assertTrue(receipt["proven"])
        self.assertFalse(link.is_symlink())
        self.assertTrue(marker.is_file())
        self.assertEqual(marker.read_text(encoding="utf-8"), "shared\n")

    def test_cleanup_rejects_symlink_ancestor_that_escapes_task_scope(self):
        shared = self.fixture.root / "shared"
        shared.mkdir()
        (shared / "keep.txt").write_text("keep\n", encoding="utf-8")
        escape = self.fixture.task_dir / "escape"
        escape.symlink_to(shared, target_is_directory=True)

        plan = lifecycle.plan_owned_cleanup(
            self.fixture.root,
            self.fixture.task_id,
            [
                {
                    "path": str(escape / "keep.txt"),
                    "owner_task_id": self.fixture.task_id,
                    "artifact_id": "escaped-target",
                }
            ],
        )
        self.assertEqual(plan["allowed"], [])
        self.assertEqual(len(plan["rejected"]), 1)
        self.assertIn("symlink ancestor", plan["rejected"][0]["reason"])
        self.assertTrue((shared / "keep.txt").is_file())

    def test_post_plan_path_replacement_is_not_deleted(self):
        shared = self.fixture.root / "shared"
        shared.mkdir()
        marker = shared / "marker.txt"
        marker.write_text("shared\n", encoding="utf-8")
        owned = self.fixture.task_dir / "replace-me"
        owned.write_text("owned\n", encoding="utf-8")
        plan = lifecycle.plan_owned_cleanup(
            self.fixture.root,
            self.fixture.task_id,
            [
                {
                    "path": str(owned),
                    "owner_task_id": self.fixture.task_id,
                    "artifact_id": "replaced-path",
                    "recursive": True,
                }
            ],
        )
        owned.unlink()
        owned.symlink_to(shared, target_is_directory=True)

        receipt = lifecycle.execute_cleanup_plan(plan, apply=True)
        self.assertFalse(receipt["proven"])
        self.assertEqual(receipt["results"][0]["state"], "REPLACED")
        self.assertTrue(owned.is_symlink())
        self.assertTrue(marker.is_file())

    def test_post_plan_ancestor_symlink_replacement_is_not_followed(self):
        shared = self.fixture.root / "shared"
        shared.mkdir()
        marker = shared / "marker.txt"
        marker.write_text("shared\n", encoding="utf-8")
        parent = self.fixture.task_dir / "planned-parent"
        parent.mkdir()
        owned = parent / "owned.log"
        owned.write_text("owned\n", encoding="utf-8")
        plan = lifecycle.plan_owned_cleanup(
            self.fixture.root,
            self.fixture.task_id,
            [
                {
                    "path": str(owned),
                    "owner_task_id": self.fixture.task_id,
                    "artifact_id": "replaced-ancestor",
                }
            ],
        )
        owned.unlink()
        parent.rmdir()
        parent.symlink_to(shared, target_is_directory=True)

        receipt = lifecycle.execute_cleanup_plan(plan, apply=True)
        self.assertFalse(receipt["proven"])
        self.assertEqual(receipt["results"][0]["state"], "REPLACED")
        self.assertIn("symlink ancestor", receipt["results"][0]["reason"])
        self.assertTrue(marker.is_file())

    def test_reservation_survives_until_stopped_closed_and_proven_cleanup(self):
        owned = self.fixture.task_dir / "reservation-cleanup.log"
        owned.write_text("owned\n", encoding="utf-8")
        plan = lifecycle.plan_owned_cleanup(
            self.fixture.root,
            self.fixture.task_id,
            [
                {
                    "path": str(owned),
                    "owner_task_id": self.fixture.task_id,
                    "artifact_id": "reservation-cleanup",
                }
            ],
        )
        cleanup = lifecycle.execute_cleanup_plan(plan, apply=True)
        self.assertTrue(cleanup["proven"])
        self.assertFalse(
            lifecycle.reservation_release_allowed(
                task_id=self.fixture.task_id,
                status="ACCEPTED",
                terminal_closed=True,
                cleanup_receipt=cleanup,
            )
        )
        self.assertFalse(
            lifecycle.reservation_release_allowed(
                task_id=self.fixture.task_id,
                status="STOPPED",
                terminal_closed=False,
                cleanup_receipt=cleanup,
            )
        )
        self.assertFalse(
            lifecycle.reservation_release_allowed(
                task_id=self.fixture.task_id,
                status="STOPPED",
                terminal_closed=True,
                cleanup_receipt=None,
            )
        )
        self.assertFalse(
            lifecycle.reservation_release_allowed(
                task_id=self.fixture.task_id,
                status="STOPPED",
                terminal_closed=True,
                cleanup_receipt={
                    "schema_version": 1,
                    "task_id": self.fixture.task_id,
                    "proven": True,
                    "applied": True,
                },
            )
        )
        self.assertTrue(
            lifecycle.reservation_release_allowed(
                task_id=self.fixture.task_id,
                status="STOPPED",
                terminal_closed=True,
                cleanup_receipt=cleanup,
            )
        )


class ContextPolicyTests(unittest.TestCase):
    def setUp(self):
        self.catalog = json.loads(
            (REPO_ROOT / "config/model-catalog/deepseek.json").read_text(
                encoding="utf-8"
            )
        )

    def test_policy_uses_effective_catalog_percent_and_official_provider_limits(self):
        policy = lifecycle.resolve_context_policy(
            "deepseek-flash",
            self.catalog,
        )
        self.assertEqual(policy["effective_context_window"], 996_147)
        self.assertEqual(policy["effective_max_output_tokens"], 384_000)
        context_sources = {
            item["source"]: item for item in policy["sources"]["context"]
        }
        self.assertTrue(
            context_sources["catalog.effective_context_window"]["selected"]
        )
        self.assertEqual(context_sources["provider_api.context_window"]["value"], 1_000_000)
        self.assertEqual(context_sources["catalog.context_window"]["value"], 1_048_576)
        self.assertFalse(policy["proxy"])
        self.assertTrue(policy["native_only"])

    def test_override_and_cli_limits_reduce_effective_values(self):
        policy = lifecycle.resolve_context_policy(
            "deepseek-flash",
            self.catalog,
            overrides={"context_window": 950_000, "max_output_tokens": 300_000},
            cli_limits={"context_window": 900_000, "max_output_tokens": 320_000},
        )
        self.assertEqual(policy["effective_context_window"], 900_000)
        self.assertEqual(policy["effective_max_output_tokens"], 300_000)
        selected = {
            item["source"]
            for item in policy["sources"]["context"]
            if item["selected"]
        }
        self.assertEqual(selected, {"cli_effective.context_window"})

    def test_thresholds_use_ceiling_on_the_selected_effective_window(self):
        policy = lifecycle.resolve_context_policy(
            "deepseek-flash",
            self.catalog,
            cli_limits={"context_window": 1000},
        )
        self.assertEqual(policy["thresholds"]["compact"]["tokens"], 700)
        self.assertEqual(policy["thresholds"]["handoff"]["tokens"], 800)

        compact = lifecycle.classify_context_usage(
            policy,
            {
                "used_tokens": 700,
                "kind": "native_exact",
                "source": "native-session-telemetry",
                "measured_at": "2026-12-09T00:00:00Z",
            },
        )
        handoff = lifecycle.classify_context_usage(
            policy,
            {
                "used_tokens": 800,
                "kind": "estimate",
                "source": "character-count-rough",
                "measured_at": "2026-12-09T00:00:00Z",
            },
        )
        self.assertEqual(compact["state"], "COMPACT")
        self.assertEqual(compact["telemetry"]["label"], "EXACT")
        self.assertEqual(handoff["state"], "HANDOFF")
        self.assertEqual(handoff["telemetry"]["label"], "ESTIMATE")
        self.assertEqual(handoff["telemetry"]["token_report_label"], "ESTIMATE ONLY")

    def test_missing_telemetry_reports_no_token_usage(self):
        policy = lifecycle.resolve_context_policy("deepseek-v4-pro", self.catalog)
        result = lifecycle.classify_context_usage(policy, None)
        self.assertEqual(result["state"], "UNKNOWN")
        self.assertEqual(result["action"], "NO_USAGE_REPORT")
        self.assertNotIn("used_tokens", result)

    def test_new_session_handoff_starts_only_at_80_percent(self):
        fixture = LifecycleFixture()
        self.addCleanup(fixture.close)
        checkpoint = fixture.checkpoint(status="REWORK", next_work=True)
        durability = fixture.durable(checkpoint)
        policy = lifecycle.resolve_context_policy(
            "deepseek-flash",
            self.catalog,
            cli_limits={"context_window": 1000},
        )
        below = lifecycle.classify_context_usage(
            policy,
            {"used_tokens": 799, "kind": "estimate"},
        )
        at_threshold = lifecycle.classify_context_usage(
            policy,
            {"used_tokens": 800, "kind": "estimate"},
        )
        self.assertIsNone(
            lifecycle.new_session_handoff(
                checkpoint,
                below,
                durability=durability,
            )
        )
        handoff = lifecycle.new_session_handoff(
            checkpoint,
            at_threshold,
            durability=durability,
        )
        self.assertIsNotNone(handoff)
        self.assertTrue(handoff["start_new_native_session"])
        self.assertTrue(handoff["native_only"])
        self.assertFalse(handoff["proxy"])
        self.assertEqual(handoff["source_session"]["thread_id"], "thread-v3")
        self.assertTrue(handoff["checkpoint_durability"]["durable"])

    def test_handoff_refuses_an_unproven_checkpoint(self):
        fixture = LifecycleFixture()
        self.addCleanup(fixture.close)
        checkpoint = fixture.checkpoint(status="REWORK", next_work=True)
        policy = lifecycle.resolve_context_policy(
            "deepseek-flash",
            self.catalog,
            cli_limits={"context_window": 1000},
        )
        usage = lifecycle.classify_context_usage(
            policy,
            {"used_tokens": 800, "kind": "estimate"},
        )
        with self.assertRaisesRegex(lifecycle.LifecycleError, "durable checkpoint"):
            lifecycle.new_session_handoff(
                checkpoint,
                usage,
                durability=None,
            )


class StatusProjectionTests(unittest.TestCase):
    def setUp(self):
        self.fixture = LifecycleFixture()

    def tearDown(self):
        self.fixture.close()

    def _status(
        self,
        runtime,
        *,
        admission=None,
        validation_state="MISSING",
        accepted=None,
        server=False,
        tui=False,
        thread_state="SERVER_LOST",
    ):
        task = SimpleNamespace(
            task_id=self.fixture.task_id,
            attempt=1,
            root=self.fixture.root,
            task_dir=self.fixture.task_dir,
            result_path=self.fixture.result_path,
            output_dirs=[self.fixture.task_dir],
        )
        validation = {
            "state": validation_state,
            "errors": [],
            "signature": {"exists": validation_state != "MISSING"},
        }
        admission = admission or {
            "state": "UNAVAILABLE",
            "task": None,
            "reservation": None,
        }
        patches = [
            mock.patch.object(controller, "task_context", return_value=task),
            mock.patch.object(controller, "load_runtime", return_value=runtime),
            mock.patch.object(
                controller,
                "_status_admission_receipt",
                return_value=admission,
            ),
            mock.patch.object(
                controller,
                "validate_result",
                return_value=validation,
            ),
            mock.patch.object(
                controller,
                "_matching_acceptance_receipt",
                return_value=accepted,
            ),
            mock.patch.object(controller, "process_is_owned", return_value=server),
            mock.patch.object(controller, "verify_tui_exact", return_value=tui),
            mock.patch.object(
                controller,
                "_thread_status",
                return_value={"state": thread_state},
            ),
        ]
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)
        return controller.status_summary(self.fixture.task_id)

    def test_never_launched_queue_does_not_probe_live_lifecycle(self):
        line, snapshot = self._status(
            {
                "task_id": self.fixture.task_id,
                "attempt": 1,
                "status": "QUEUED",
                "checkpoint_at": "2026-12-10T00:00:00Z",
            },
            admission={
                "state": "AVAILABLE",
                "task": {
                    "task_id": self.fixture.task_id,
                    "attempt": 1,
                    "status": "ready",
                    "scheduler_state": "QUEUED",
                    "accepted": False,
                },
                "reservation": None,
            },
        )
        self.assertIn("status=QUEUED", line)
        self.assertIn("turn=NOT_STARTED", line)
        self.assertIn("server=NOT_LAUNCHED", line)
        self.assertIn("tui=NOT_LAUNCHED", line)
        self.assertIn("receipt=", line)
        self.assertTrue(snapshot["queued_only"])
        controller.process_is_owned.assert_not_called()
        controller.verify_tui_exact.assert_not_called()
        controller._thread_status.assert_not_called()

    def test_durable_terminal_states_do_not_degrade_to_server_lost(self):
        cases = [
            ("STOPPED", None, None, "STOPPED"),
            ("CLOSE_PENDING", None, None, "CLOSE_PENDING"),
            (
                "ACCEPTED_CHECKPOINTED",
                {"state": "released"},
                {
                    "decision": "ACCEPTED",
                    "attempt": 1,
                    "accepted_at": "2026-12-10T00:00:00Z",
                    "result_sha256": "a" * 64,
                },
                "ACCEPTED",
            ),
            (
                "STALE_QUEUE_ROW",
                {"state": "released"},
                None,
                "RELEASED",
            ),
        ]
        for runtime_status, reservation, accepted, expected in cases:
            with self.subTest(status=expected):
                admission = {
                    "state": "AVAILABLE",
                    "task": {"attempt": 1, "accepted": expected == "ACCEPTED"},
                    "reservation": reservation,
                }
                line, snapshot = self._status(
                    {
                        "task_id": self.fixture.task_id,
                        "attempt": 1,
                        "status": runtime_status,
                    },
                    admission=admission,
                    validation_state="VALID" if accepted else "MISSING",
                    accepted=accepted,
                )
                self.assertEqual(snapshot["state"], expected)
                self.assertIn(f"status={expected}", line)
                self.assertIn("server=NOT_RUNNING", line)
                self.assertIn("tui=NOT_RUNNING", line)
                self.assertNotIn("SERVER_LOST", line)

    def test_continuation_keeps_checkpoint_owner_and_surfaces_missing_server(self):
        line, snapshot = self._status(
            {
                "task_id": self.fixture.task_id,
                "attempt": 1,
                "status": controller.CONTINUATION_ACTIVE_STATUS,
                "reservation_id": "reservation-v3",
            },
            admission={
                "state": "AVAILABLE",
                "task": {"attempt": 1, "accepted": False},
                "reservation": {
                    "reservation_id": "reservation-v3",
                    "attempt": 1,
                    "state": "launched",
                },
            },
        )
        self.assertEqual(snapshot["state"], controller.CONTINUATION_ACTIVE_STATUS)
        self.assertIn("status=CONTINUATION_ACTIVE", line)
        self.assertIn("server=LOST", line)
        self.assertEqual(snapshot["receipt"]["reservation"]["reservation_id"], "reservation-v3")

    def test_launched_identity_without_owned_process_is_real_lost(self):
        line, snapshot = self._status(
            {
                "task_id": self.fixture.task_id,
                "attempt": 1,
                "status": "TUI_PRESENT",
                "pid": 4242,
                "pid_fingerprint": "fixture",
                "thread_id": "thread-v3",
                "turn_id": "turn-v3",
            }
        )
        self.assertEqual(snapshot["state"], "SERVER_LOST")
        self.assertIn("status=SERVER_LOST", line)
        self.assertIn("server=LOST", line)
        controller.process_is_owned.assert_called_once()
        controller._thread_status.assert_not_called()


class ReceiptLedgerTests(unittest.TestCase):
    def setUp(self):
        self.fixture = LifecycleFixture()

    def tearDown(self):
        self.fixture.close()

    def test_receipt_ledger_is_redacted_idempotent_and_append_only(self):
        receipt = {
            "request": {
                "window_id": 41,
                "tty": "ttys007",
                "close_token": "nonce-1",
            },
            "authorization": "Bearer fixture-secret",
            "nested": {"api_key": "fixture-key", "safe": "value"},
        }
        first = lifecycle.write_immutable_receipt(
            self.fixture.root,
            self.fixture.task_id,
            1,
            "terminal-close",
            "close-attempt-1",
            receipt,
        )
        original = Path(first["path"]).read_bytes()
        with mock.patch.object(
            lifecycle,
            "_utc_now",
            return_value="2026-12-10T00:00:01Z",
        ):
            second = lifecycle.write_immutable_receipt(
                self.fixture.root,
                self.fixture.task_id,
                1,
                "terminal-close",
                "close-attempt-1",
                receipt,
            )
        self.assertTrue(first["created"])
        self.assertFalse(second["created"])
        self.assertEqual(first["sha256"], second["sha256"])
        stored = original.decode("utf-8")
        self.assertIn("[REDACTED]", stored)
        self.assertNotIn("fixture-secret", stored)
        self.assertNotIn("fixture-key", stored)

        with self.assertRaisesRegex(lifecycle.LifecycleError, "collision"):
            lifecycle.write_immutable_receipt(
                self.fixture.root,
                self.fixture.task_id,
                1,
                "terminal-close",
                "close-attempt-1",
                {**receipt, "extra": "different receipt"},
            )
        self.assertEqual(Path(first["path"]).read_bytes(), original)

    def test_close_runner_records_request_and_result_without_overwrite(self):
        task = SimpleNamespace(
            task_id=self.fixture.task_id,
            attempt=1,
            root=self.fixture.root,
        )
        runtime = {
            "task_id": self.fixture.task_id,
            "attempt": 1,
            "status": "CLOSE_PENDING",
        }
        argv = [
            str(REPO_ROOT / "scripts/devroom_close_terminal.applescript"),
            "fixture",
            "41",
            "ttys007",
            "task title",
            "checkpoint-token",
            "worker_tab",
        ]
        completed = subprocess.CompletedProcess(
            argv,
            0,
            stdout="CLOSED|window=41|tty=ttys007|token=checkpoint-token\n",
            stderr="",
        )
        with (
            mock.patch.object(controller, "save_runtime"),
            mock.patch.object(controller.subprocess, "run", return_value=completed),
        ):
            returned = controller._run_terminal_close(
                task,
                runtime,
                argv,
                text=True,
            )
        self.assertIs(returned, completed)
        entries = runtime["terminal_close_attempts"][0]["receipt_ledger"]
        self.assertEqual([entry["stage"] for entry in entries], ["requested", "result"])
        self.assertTrue(all(Path(entry["path"]).is_file() for entry in entries))
        self.assertEqual(len({entry["path"] for entry in entries}), 2)

    def test_receipt_ledger_rejects_symlink_escape(self):
        outside = self.fixture.root / "outside-receipts"
        outside.mkdir()
        (self.fixture.task_dir / "receipts").symlink_to(
            outside,
            target_is_directory=True,
        )
        with self.assertRaisesRegex(lifecycle.LifecycleError, "symlink"):
            lifecycle.write_immutable_receipt(
                self.fixture.root,
                self.fixture.task_id,
                1,
                "terminal-close",
                "escape-attempt",
                {"state": "REQUESTED"},
            )
        self.assertEqual(list(outside.iterdir()), [])


class WatchContinuationTests(unittest.TestCase):
    def test_watch_expiry_is_a_wait_boundary_not_worker_failure(self):
        fixture = LifecycleFixture()
        self.addCleanup(fixture.close)
        with (
            mock.patch.object(devroom_scheduler, "enabled", return_value=False),
            mock.patch.object(devroom_scheduler, "running", return_value=False),
            mock.patch.object(devroom_scheduler, "start"),
            mock.patch.object(controller, "drain_admission", return_value={}),
        ):
            event, state = controller.watch_room(
                timeout=0.02,
                task_ids=[],
                root=fixture.root,
            )
        self.assertIsNone(event)
        self.assertEqual(state, "WAIT_EXPIRED")


if __name__ == "__main__":
    unittest.main()
