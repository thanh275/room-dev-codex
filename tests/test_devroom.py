import importlib.util
import contextlib
import errno
import json
import os
import pty
import select
import signal
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import devroom as dr


class Fixture:
    def __init__(self, task_id="TASK-ONE", temp_dir=None):
        self.temp = tempfile.TemporaryDirectory(dir=temp_dir)
        self.root = Path(self.temp.name)
        (self.root / "config").mkdir()
        (self.root / "config/room.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "workers": {
                        "runtime": "native_codex_cli",
                        "provider": "deepseek",
                        "wire_api": "responses",
                        "base_url": "https://api.deepseek.com/",
                    },
                }
            ),
            encoding="utf-8",
        )
        self.task_id = task_id
        self.task_dir = self.root / "tasks" / self.task_id
        self.task_dir.mkdir(parents=True)
        self.evidence_dir = self.task_dir / "evidence"
        self.evidence_dir.mkdir()
        self.source_dir = self.root / "src"
        self.source_dir.mkdir()
        self.instruction = self.root / "instruction.md"
        self.instruction.write_text("Fix the focused issue and rerun tests.\n", encoding="utf-8")
        self.task_data = {
            "schema_version": 1,
            "task_id": self.task_id,
            "attempt": 1,
            "project_id": "PROJECT",
            "role": "builder",
            "objective": "Implement the requested change",
            "cwd": str(self.root),
            "read_paths": ["src/"],
            "write_paths": ["src/", f"tasks/{self.task_id}/"],
            "do_not_read": ["key.txt", "**/auth.json"],
            "dependencies": [],
            "tools": {"cli": [], "mcp": [], "skills": []},
            "acceptance": [
                {
                    "id": "CHECK-1",
                    "requirement": "focused test",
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
        self.write_task()

    def write_task(self, value=None):
        dr.atomic_write_json(self.task_path, value or self.task_data)

    def load_task(self):
        return dr.load_task(self.task_path, root=self.root)

    def close(self):
        self.temp.cleanup()


class DevroomTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture()

    def tearDown(self):
        self.fixture.close()

    def _valid_result(self):
        evidence = self.fixture.evidence_dir / "tests.log"
        evidence.write_text("1 test, OK\n", encoding="utf-8")
        changed = self.fixture.source_dir / "feature.py"
        changed.write_text("VALUE = 1\n", encoding="utf-8")
        return {
            "schema_version": 1,
            "task_id": self.fixture.task_id,
            "attempt": 1,
            "status": "READY_FOR_REVIEW",
            "summary": "Implemented and tested",
            "changed_files": [str(changed)],
            "commit": None,
            "tests": [
                {
                    "check_id": "CHECK-1",
                    "command_argv": ["python3", "-m", "unittest"],
                    "exit_code": 0,
                    "evidence_path": str(evidence),
                    "status": "PASS",
                }
            ],
            "tools_used": ["python"],
            "remaining_issues": [],
            "next_action": "BOSS reviews",
        }

    def test_load_task_and_output_probe(self):
        task = self.fixture.load_task()
        self.assertEqual(task.task_id, "TASK-ONE")
        self.assertEqual(task.attempt, 1)
        self.assertEqual(task.worker_id, "task-one")
        dr.verify_output_dirs(task)
        self.assertFalse(list(task.task_dir.glob(".devroom-write-probe.*")))

    def test_task_directory_must_match_task_id(self):
        other_dir = self.fixture.root / "tasks" / "OTHER"
        other_dir.mkdir()
        task_data = dict(self.fixture.task_data)
        other_path = other_dir / "task.json"
        dr.atomic_write_json(other_path, task_data)
        with self.assertRaisesRegex(dr.RoomError, "directory name"):
            dr.load_task(other_path, root=self.fixture.root)

    def test_result_requires_current_attempt_scope_and_evidence(self):
        task = self.fixture.load_task()
        result = self._valid_result()
        dr.atomic_write_json(task.result_path, result)
        validation = dr.validate_result(task, {"exists": False})
        self.assertEqual(validation["state"], "VALID", validation["errors"])

        result["attempt"] = 2
        result["changed_files"] = [str(self.fixture.root / "outside.py")]
        result["tests"][0]["exit_code"] = 1
        dr.atomic_write_json(task.result_path, result)
        validation = dr.validate_result(task, {"exists": False})
        self.assertEqual(validation["state"], "INVALID")
        errors = "\n".join(validation["errors"])
        self.assertIn("attempt mismatch", errors)
        self.assertIn("outside task scope", errors)
        self.assertIn("did not pass", errors)

    def test_stale_result_identity_is_rejected(self):
        task = self.fixture.load_task()
        dr.atomic_write_json(task.result_path, self._valid_result())
        baseline = dr.result_signature(task.result_path)
        validation = dr.validate_result(task, baseline)
        self.assertEqual(validation["state"], "STALE")

    def test_followup_archives_previous_task_result_and_evidence(self):
        task = self.fixture.load_task()
        dr.atomic_write_json(task.result_path, self._valid_result())
        dr.atomic_write_json(
            dr.runtime_path(task),
            {
                "schema_version": 1,
                "task_id": task.task_id,
                "attempt": 1,
                "thread_id": "thread-1",
                "turn_id": "turn-1",
                "status": "completed",
            },
        )
        (task.task_dir / "work-probe.txt").write_text("probe\n", encoding="utf-8")

        updated = dr._suspend_previous_attempt(task, self.fixture.instruction)

        archive = task.task_dir / "attempts" / "1"
        self.assertTrue((archive / "task.json").is_file())
        self.assertTrue((archive / "result.json").is_file())
        self.assertTrue((archive / "evidence/tests.log").is_file())
        self.assertTrue((archive / "work-probe.txt").is_file())
        self.assertTrue((archive / "runtime.json").is_file())
        self.assertFalse(task.result_path.exists())
        self.assertEqual(updated.attempt, 2)
        self.assertEqual(updated.data["task_id"], task.task_id)
        instruction_rel = updated.data["followup"]["instruction_path"]
        self.assertTrue((task.task_dir / instruction_rel).is_file())
        self.assertIn(instruction_rel, updated.data["read_paths"])

    def test_clean_environment_never_inherits_secret_variables(self):
        worker_home = self.fixture.root / "worker-home"
        env = dr.clean_environment(
            worker_home,
            {
                "PATH": "/usr/bin:/bin",
                "DEEPSEEK_API_KEY": "must-not-propagate",
                "OPENAI_API_KEY": "must-not-propagate",
                "CODEX_ACCESS_TOKEN": "must-not-propagate",
                "SAFE_VALUE": "kept",
            },
        )
        for name in ("DEEPSEEK_API_KEY", "OPENAI_API_KEY", "CODEX_ACCESS_TOKEN"):
            self.assertNotIn(name, env)
        self.assertEqual(env["CODEX_HOME"], str(worker_home))
        self.assertEqual(env["SAFE_VALUE"], "kept")

    def test_process_ownership_requires_exact_fingerprint(self):
        with mock.patch.object(dr, "_process_fingerprint", return_value="stable-command"):
            self.assertTrue(dr.process_is_owned(42, "stable-command"))
            self.assertFalse(dr.process_is_owned(42, "different-command"))
            self.assertFalse(dr.process_is_owned(None, "stable-command"))

    def test_tui_launch_restores_title_after_sigterm_without_masking_exit(self):
        task = self.fixture.load_task()
        fake_codex = self.fixture.root / "codex"
        fake_codex.write_text("#!/bin/sh\nkill -TERM $$\n", encoding="utf-8")
        fake_codex.chmod(0o755)
        title = "PHONG DEV CODEX · TASK-ONE · attempt 1 · task-one"
        with mock.patch.object(dr, "codex_binary", return_value=str(fake_codex)):
            command = dr.tui_launch_command(
                task,
                self.fixture.root / "worker-home",
                self.fixture.root / "server.sock",
                "thread-exact",
                title,
            )
            completed = subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=5,
                check=False,
            )
        self.assertEqual(completed.returncode, 143)
        self.assertEqual(completed.stdout, f"\x1b]0;{title}\x07")

    def test_tui_restores_terminal_before_returning_to_shell(self):
        child = """
import os, sys, tty
tty.setraw(0)
os.write(1, b'\\x1b[?1003h\\x1b[?1006h\\x1b[?2004h\\x1b[?25lREADY\\n')
if sys.argv[1] in ('exit', 'error', 'quit'):
    expected = b'\\x03' if sys.argv[1] == 'quit' else b'x'
    assert os.read(0, 1) == expected
    if sys.argv[1] == 'quit':
        assert os.read(0, 1) == expected
    sys.exit(3 if sys.argv[1] == 'error' else 0)
os.read(0, 1)
"""
        shell = """
import select, subprocess, sys, termios
before = termios.tcgetattr(0)
status = subprocess.call(sys.argv[1:])
queued = bool(select.select([0], [], [], 0)[0])
print(f"AFTER:{status}:{termios.tcgetattr(0) == before}:{queued}", flush=True)
"""
        wrapper = Path(dr.__file__).with_name("devroom_tui.py")
        for case, code in (("exit", 0), ("error", 3), ("quit", 0), ("child-term", 143), ("launcher-term", 143)):
            with self.subTest(case=case):
                receipt = self.fixture.task_dir / f"{case}.json"
                argv = [
                    sys.executable, "-c", shell, sys.executable, str(wrapper),
                    "devroom-tui-title-restore", "WORKER TITLE", str(receipt),
                    sys.executable, "-c", child, case,
                ]
                leader, master = pty.fork()
                if leader == 0:
                    os.execv(argv[0], argv)
                output = b""
                try:
                    deadline = time.monotonic() + 5
                    triggered = False
                    report_sent = False
                    while time.monotonic() < deadline:
                        if not select.select([master], [], [], 0.1)[0]:
                            continue
                        try:
                            data = os.read(master, 4096)
                        except OSError as exc:
                            if exc.errno != errno.EIO:
                                raise
                            break
                        if not data:
                            break
                        output += data
                        if case == "child-term" and b"\x1b[?1006l" in output and not report_sent:
                            os.write(master, b"\x1b[<35;37;28M\n")
                            report_sent = True
                        if b"READY" in output and not triggered and receipt.is_file():
                            info = dr.read_json(receipt)
                            if case == "quit":
                                os.kill(info["pid"], signal.SIGUSR1)
                            elif case == "child-term":
                                os.kill(info["tui_pid"], signal.SIGTERM)
                            elif case == "launcher-term":
                                os.kill(info["pid"], signal.SIGTERM)
                            else:
                                os.write(master, b"x")
                            triggered = True
                    before, _, after = output.partition(b"AFTER:")
                    for mode in (b"?1003l", b"?1006l", b"?2004l", b"?25h", b"?1049l"):
                        self.assertIn(b"\x1b[" + mode, before)
                    self.assertIn(b"\x1b]0;WORKER TITLE\x07", before)
                    self.assertIn(f"{code}:True:False".encode(), after)
                    if case == "child-term":
                        self.assertTrue(report_sent)
                    self.assertEqual(dr.read_json(receipt)["state"], "RESTORED")
                    self.assertEqual(dr.read_json(receipt)["exit_code"], code)
                finally:
                    os.close(master)
                    os.waitpid(leader, 0)

    def test_tui_launch_command_preserves_four_argument_entry_point(self):
        task = self.fixture.load_task()
        expected_binary = f"{self.fixture.root}/codex"
        with mock.patch.object(dr, "codex_binary", return_value=expected_binary):
            command = dr.tui_launch_command(
                task,
                self.fixture.root / "worker-home",
                self.fixture.root / "server.sock",
                "thread-exact",
            )
        self.assertEqual(command[0], "/usr/bin/env")
        self.assertIn(expected_binary, command)
        self.assertEqual(command[-2:], ["resume", "thread-exact"])
        self.assertNotIn("/bin/sh", command)

    def test_tui_matching_handles_spaces_and_excludes_the_supervisor(self):
        binary = str(self.fixture.root / "Codex App" / "codex")
        socket_path = self.fixture.root / "server.sock"
        native_tui = f"{binary} --strict-config --remote unix://{socket_path} resume thread-exact"

        def matches(command):
            return dr._tui_command_matches(command, "thread-exact", socket_path, expected_binary=binary)

        self.assertTrue(matches(native_tui))
        self.assertFalse(matches(f"/bin/sh -c restore {native_tui}"))
        self.assertFalse(matches(native_tui.replace(binary, f"{binary}-old")))

    def test_verify_tui_exact_uses_original_process_identity(self):
        socket_path = self.fixture.root / "server.sock"
        fingerprint = (
            f"Thu Dec  9 12:00:00 2026 {self.fixture.root}/Old Codex/codex "
            f"--strict-config --remote unix://{socket_path} resume thread-exact"
        )
        runtime = {
            "tty": "ttys001",
            "thread_id": "thread-exact",
            "socket_client": str(socket_path),
            "tui_pid": 42,
            "tui_pid_fingerprint": fingerprint,
        }
        completed = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=f"42 {fingerprint}\n",
        )
        with (
            mock.patch.object(dr, "process_is_owned", return_value=True),
            mock.patch.object(
                dr,
                "codex_binary",
                side_effect=dr.RoomError("installed binary changed"),
            ) as binary_mock,
            mock.patch.object(dr.subprocess, "run", return_value=completed),
        ):
            self.assertTrue(dr.verify_tui_exact(runtime))
        binary_mock.assert_not_called()

    def test_thread_initialization_marker_is_injected_before_tui(self):
        with mock.patch.object(dr, "rpc") as rpc_mock:
            rpc_mock.return_value = {}
            dr.thread_inject_initialization(object(), "thread-exact")
        args = rpc_mock.call_args.args
        self.assertEqual(args[1], 21)
        self.assertEqual(args[2], "thread/inject_items")
        self.assertEqual(args[3]["threadId"], "thread-exact")
        self.assertEqual(args[3]["items"][0]["role"], "user")
        self.assertEqual(
            args[3]["items"][0]["content"][0]["text"],
            dr.INITIALIZATION_MARKER,
        )

    def test_workspace_prompt_uses_actual_role_and_explicit_result_contract(self):
        task_data = dict(self.fixture.task_data)
        task_data["role"] = "reviewer"
        self.fixture.write_task(task_data)
        task = self.fixture.load_task()

        prompt = dr._workspace_prompt(task)

        self.assertIn("Worker reviewer", prompt)
        self.assertNotIn("Worker builder", prompt)
        self.assertNotIn("work-probe.txt", prompt)
        for key in (
            "schema_version",
            "task_id",
            "attempt",
            "status",
            "changed_files",
            "tests",
            "evidence_path",
        ):
            self.assertIn(key, prompt)
        self.assertIn("evidence_path là file evidence", prompt)

    def test_followup_prompt_names_instruction_path_and_priority(self):
        task = self.fixture.load_task()
        updated = dict(task.data)
        updated["followup"] = {
            "base_attempt": 1,
            "attempt": 2,
            "instruction_path": "followups/attempt-2.md",
        }
        self.fixture.write_task(updated)
        followup_task = self.fixture.load_task()

        prompt = dr._workspace_prompt(followup_task, followup=True)

        self.assertIn("followups/attempt-2.md", prompt)
        self.assertIn("thư mục chứa task.json", prompt)
        self.assertIn("ưu tiên instruction này hơn objective gốc", prompt)

    def test_result_cannot_become_ready_before_mapped_turn_completes(self):
        task = self.fixture.load_task()
        dr.atomic_write_json(task.result_path, self._valid_result())
        runtime = {
            "task_id": task.task_id,
            "attempt": 1,
            "pid": 41,
            "pid_fingerprint": "server",
            "tui_pid": 42,
            "tui_pid_fingerprint": "tui",
            "status": "ACK",
            "result_baseline": {"exists": False},
        }
        with (
            mock.patch.object(dr, "task_context", return_value=task),
            mock.patch.object(dr, "load_runtime", return_value=runtime),
            mock.patch.object(dr, "process_is_owned", return_value=True),
            mock.patch.object(dr, "verify_tui_exact", return_value=True),
            mock.patch.object(dr, "_thread_status", return_value={"state": "inProgress"}),
        ):
            line, snapshot = dr.status_summary(task.task_id)
        self.assertIn("status=TURN_IN_PROGRESS", line)
        self.assertNotIn("status=READY_FOR_REVIEW", line)
        self.assertEqual(snapshot["validation"]["state"], "VALID")

    def test_status_preserves_accepted_checkpoint(self):
        task = self.fixture.load_task()
        result = self._valid_result()
        dr.atomic_write_json(task.result_path, result)
        dr.atomic_write_json(
            task.task_dir / "acceptance.json",
            {
                "schema_version": 1,
                "decision": "ACCEPTED",
                "task_id": task.task_id,
                "attempt": task.attempt,
                "result_sha256": dr.sha256_file(task.result_path),
                "accepted_at": "2026-12-09T00:00:00Z",
                "checks": [
                    {
                        "check_id": "CHECK-1",
                        "command_argv": ["python3", "-m", "unittest"],
                        "evidence_sha256": dr.sha256_file(
                            Path(result["tests"][0]["evidence_path"])
                        ),
                    }
                ],
            },
        )
        runtime = {
            "task_id": task.task_id,
            "attempt": 1,
            "pid": 41,
            "pid_fingerprint": "server",
            "tui_pid": 42,
            "tui_pid_fingerprint": "tui",
            "status": "ACCEPTED",
            "result_baseline": {"exists": False},
        }
        with (
            mock.patch.object(dr, "task_context", return_value=task),
            mock.patch.object(dr, "load_runtime", return_value=runtime),
            mock.patch.object(dr, "process_is_owned", return_value=True),
            mock.patch.object(dr, "verify_tui_exact", return_value=True),
            mock.patch.object(dr, "_thread_status", return_value={"state": "completed"}),
        ):
            line, _ = dr.status_summary(task.task_id)
        self.assertIn("status=ACCEPTED", line)
        self.assertIn("server=PRESENT", line)
        self.assertIn("tui=PRESENT", line)
        self.assertNotIn("status=READY_FOR_REVIEW", line)

    def test_status_preserves_stopped_checkpoint_and_reports_health(self):
        task = self.fixture.load_task()
        runtime = {
            "task_id": task.task_id,
            "attempt": 1,
            "pid": 41,
            "pid_fingerprint": "server",
            "tui_pid": 42,
            "tui_pid_fingerprint": "tui",
            "status": "STOPPED",
        }
        with (
            mock.patch.object(dr, "task_context", return_value=task),
            mock.patch.object(dr, "load_runtime", return_value=runtime),
            mock.patch.object(dr, "process_is_owned", return_value=False),
            mock.patch.object(dr, "verify_tui_exact", return_value=False),
            mock.patch.object(
                dr,
                "validate_result",
                return_value={"state": "MISSING", "errors": []},
            ),
        ):
            line, _ = dr.status_summary(task.task_id)
        self.assertIn("status=STOPPED", line)
        self.assertIn("server=NOT_RUNNING", line)
        self.assertIn("tui=NOT_RUNNING", line)
        self.assertNotIn("status=SERVER_LOST", line)

    def test_wait_resumes_exact_thread_before_waiting_for_events(self):
        task = self.fixture.load_task()
        runtime = {
            "task_id": task.task_id,
            "attempt": 1,
            "pid": 41,
            "pid_fingerprint": "server",
            "thread_id": "thread-exact",
            "turn_id": "turn-exact",
            "status": "ACK",
        }

        class FakeSocket:
            def recv(self, timeout=None):
                raise TimeoutError

        @contextlib.contextmanager
        def connected(_task, _runtime):
            yield FakeSocket()

        with (
            mock.patch.object(dr, "task_context", return_value=task),
            mock.patch.object(dr, "load_runtime", return_value=runtime),
            mock.patch.object(dr, "process_is_owned", return_value=True),
            mock.patch.object(dr, "_connect_session", connected),
            mock.patch.object(dr, "thread_resume", return_value={}) as resume_mock,
            mock.patch.object(
                dr,
                "thread_read",
                return_value={
                    "thread": {
                        "id": "thread-exact",
                        "turns": [{"id": "turn-exact", "status": "inProgress"}],
                    }
                },
            ),
            mock.patch.object(
                dr,
                "status_summary",
                return_value=("TASK-ONE timeout", {"state": "TIMEOUT"}),
            ),
        ):
            line, code, _ = dr.wait_for_task(task.task_id, timeout=0.01)
        resume_mock.assert_called_once()
        self.assertEqual(resume_mock.call_args.args[1:], (task, "thread-exact"))
        self.assertEqual(code, 2)
        self.assertIn("timeout", line)

    def test_accept_refuses_result_before_mapped_turn_completion(self):
        task = self.fixture.load_task()
        runtime = {"task_id": task.task_id, "attempt": 1}
        with (
            mock.patch.object(dr, "task_context", side_effect=[task, task]),
            mock.patch.object(dr, "load_runtime", return_value=runtime),
            mock.patch.object(dr, "_thread_status", return_value={"state": "inProgress"}),
            mock.patch.object(dr, "validate_result") as validate_mock,
        ):
            with self.assertRaisesRegex(dr.RoomError, "before the mapped turn completes"):
                dr.accept_task(task.task_id)
        validate_mock.assert_not_called()

    def test_post_open_dispatch_failure_preserves_visible_tui(self):
        task = self.fixture.load_task()
        runtime = {"task_id": task.task_id, "attempt": 1, "status": "TUI_PRESENT"}
        with mock.patch.object(dr, "_stop_runtime_processes") as stop_mock:
            dr._record_dispatch_failure(task, runtime, True, RuntimeError("turn failed"))
        stop_mock.assert_not_called()
        saved = dr.read_json(dr.runtime_path(task))
        self.assertTrue(saved["preserve_visible_tui"])

    @unittest.skipUnless(
        importlib.util.find_spec("tomli_w") is not None,
        "tomli-w is optional for stdlib-only controller tests",
    )
    def test_worker_config_uses_task_credential_slot_without_key_value(self):
        special_root = self.fixture.root / 'room with "quote" and \\backslash'
        template = special_root / "config/templates/worker.toml"
        template.parent.mkdir(parents=True, exist_ok=True)
        template.write_text(
            """
model = "placeholder"
model_provider = "deepseek"
model_catalog_json = "__ABS_MODEL_CATALOG__"

[model_providers.deepseek]
name = "DeepSeek"
base_url = "https://api.deepseek.com/"
wire_api = "responses"

[model_providers.deepseek.auth]
command = "__ABS_PYTHON3__"
args = ["__ABS_ROOT__/scripts/deepseek_credential.py", "--slot", "1"]
""".strip()
            + "\n",
            encoding="utf-8",
        )
        catalog = special_root / "config/model-catalog/deepseek.json"
        catalog.parent.mkdir(parents=True)
        catalog.write_text("{}\n", encoding="utf-8")
        helper = special_root / "scripts/deepseek_credential.py"
        helper.parent.mkdir()
        helper.write_text("# helper metadata only\n", encoding="utf-8")
        task_data = dict(self.fixture.task_data)
        task_data["worker"] = {"model": "deepseek-flash", "credential_slot": 2}
        self.fixture.write_task(task_data)
        task = self.fixture.load_task()

        worker_home = dr.materialize_worker_home(task, template, root=special_root)

        text = (worker_home / "config.toml").read_text(encoding="utf-8")
        import tomllib

        config = tomllib.loads(text)
        auth = config["model_providers"]["deepseek"]["auth"]
        self.assertIn('model = "deepseek-flash"', text)
        self.assertEqual(auth["command"], str(Path(sys.executable).resolve()))
        self.assertEqual(auth["args"], [str(helper.resolve()), "--slot", "2"])
        self.assertEqual(config["model_catalog_json"], str(catalog.resolve()))
        self.assertFalse(config["agents"]["enabled"])
        self.assertEqual(config["web_search"], "disabled")
        self.assertIn("DEEPSEEK_API_KEY", config["shell_environment_policy"]["exclude"])
        self.assertNotIn("must-not-propagate", text)
        self.assertEqual((worker_home / "config.toml").stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
