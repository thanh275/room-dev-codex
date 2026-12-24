import os
from pathlib import Path
import socket
import stat
import sys
import tempfile
import unittest
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import devroom as dr


class CheckpointFixture:
    def __init__(self, *, long_path: bool = False, base_parent=None):
        self.temp = tempfile.TemporaryDirectory(dir=base_parent)
        base = Path(self.temp.name)
        if long_path:
            base = (
                base
                / ("long-room-component-" + "a" * 40)
                / ("second-room-component-" + "b" * 40)
            )
            base.mkdir(parents=True)
        self.root = base
        self.task_id = "CHECKPOINT"
        self.task_dir = self.root / "tasks" / self.task_id
        self.evidence_dir = self.task_dir / "evidence"
        self.evidence_dir.mkdir(parents=True)
        self.source_dir = self.root / "src"
        self.source_dir.mkdir()
        self.task_data = {
            "schema_version": 1,
            "task_id": self.task_id,
            "attempt": 1,
            "project_id": "DEV_ROOM_SELF",
            "role": "builder",
            "objective": "Verify checkpoint behavior",
            "cwd": str(self.root),
            "read_paths": ["src/"],
            "write_paths": ["src/", f"tasks/{self.task_id}/"],
            "do_not_read": ["key.txt", "**/auth.json"],
            "dependencies": [],
            "tools": {"cli": [], "mcp": [], "skills": []},
            "acceptance": [
                {
                    "id": "CHECK-1",
                    "requirement": "focused regression",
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

    def task(self):
        return dr.load_task(self.task_path, root=self.root)

    def valid_result(self):
        evidence = self.evidence_dir / "tests.log"
        evidence.write_text("1 test, OK\n", encoding="utf-8")
        changed = self.source_dir / "checkpoint.py"
        changed.write_text("VALUE = 1\n", encoding="utf-8")
        return {
            "schema_version": 1,
            "task_id": self.task_id,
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

    def write_acceptance(self, task, result):
        evidence = Path(result["tests"][0]["evidence_path"])
        receipt = {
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
                    "evidence_sha256": dr.sha256_file(evidence),
                }
            ],
        }
        dr.atomic_write_json(task.task_dir / "acceptance.json", receipt)
        return receipt

    def runtime(self, status="ACCEPTED"):
        return {
            "schema_version": 1,
            "task_id": self.task_id,
            "attempt": 1,
            "pid": 41,
            "pid_fingerprint": "server",
            "tui_pid": 42,
            "tui_pid_fingerprint": "tui",
            "tty": "ttys001",
            "thread_id": "thread-exact",
            "turn_id": "turn-exact",
            "status": status,
            "result_baseline": {"exists": False},
        }

    def close(self):
        self.temp.cleanup()


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.fixture = CheckpointFixture()

    def tearDown(self):
        self.fixture.close()

    def _status(self, task, runtime, *, server=True, tui=True, thread_state="completed"):
        with (
            mock.patch.object(dr, "task_context", return_value=task),
            mock.patch.object(dr, "load_runtime", return_value=runtime),
            mock.patch.object(dr, "process_is_owned", return_value=server),
            mock.patch.object(dr, "verify_tui_exact", return_value=tui),
            mock.patch.object(dr, "_thread_status", return_value={"state": thread_state}),
        ):
            return dr.status_summary(task.task_id)

    def test_resume_refuses_an_accepted_attempt_without_changing_its_mapping(self):
        task = self.fixture.task()
        result = self.fixture.valid_result()
        dr.atomic_write_json(task.result_path, result)
        self.fixture.write_acceptance(task, result)
        runtime = self.fixture.runtime("ACCEPTED")
        dr.save_runtime(task, runtime)
        acceptance = (task.task_dir / "acceptance.json").read_bytes()

        with (
            mock.patch.object(dr, "task_context", side_effect=[task, task]),
            mock.patch.object(dr, "_resume_server_and_thread") as restart,
            self.assertRaisesRegex(dr.RoomError, "finalized"),
        ):
            dr.resume_task(task.task_id)

        restart.assert_not_called()
        saved = dr.load_runtime(task)
        self.assertEqual(saved["status"], "ACCEPTED")
        self.assertEqual(saved["thread_id"], runtime["thread_id"])
        self.assertEqual(saved["turn_id"], runtime["turn_id"])
        self.assertEqual((task.task_dir / "acceptance.json").read_bytes(), acceptance)

    def test_superseded_or_tampered_result_cannot_keep_accepted_status(self):
        task = self.fixture.task()
        result = self.fixture.valid_result()
        dr.atomic_write_json(task.result_path, result)
        self.fixture.write_acceptance(task, result)
        runtime = self.fixture.runtime("RESUMED")

        self.assertIn("status=ACCEPTED", self._status(task, runtime)[0])

        result["summary"] = "A newer reviewable result superseded the accepted bytes"
        dr.atomic_write_json(task.result_path, result)
        superseded_line, superseded = self._status(task, runtime)
        self.assertIn("status=READY_FOR_REVIEW", superseded_line)
        self.assertNotIn("status=ACCEPTED", superseded_line)
        self.assertEqual(superseded["validation"]["state"], "VALID")

        result["attempt"] = 2
        dr.atomic_write_json(task.result_path, result)
        tampered_line, tampered = self._status(task, runtime)
        self.assertIn("status=RESULT_INVALID", tampered_line)
        self.assertNotIn("status=ACCEPTED", tampered_line)
        self.assertEqual(tampered["validation"]["state"], "INVALID")

    def test_stopped_checkpoint_stays_stopped_until_resume_keeps_mapping(self):
        task = self.fixture.task()
        runtime = self.fixture.runtime("STOPPED")
        line, _ = self._status(task, runtime, server=False, tui=False)
        self.assertIn("status=STOPPED", line)
        self.assertIn("server=NOT_RUNNING", line)

        def resumed(_task, _worker_home, current):
            return {**current, "status": "TUI_PRESENT"}

        with (
            mock.patch.object(dr, "task_context", side_effect=[task, task]),
            mock.patch.object(dr, "load_runtime", return_value=runtime),
            mock.patch.object(dr, "materialize_worker_home", return_value=self.fixture.root),
            mock.patch.object(dr, "_resume_server_and_thread", side_effect=resumed),
        ):
            resumed_runtime = dr.resume_task(task.task_id)

        self.assertEqual(resumed_runtime["status"], "RESUMED")
        self.assertEqual(resumed_runtime["thread_id"], "thread-exact")
        self.assertEqual(resumed_runtime["turn_id"], "turn-exact")

    def test_terminal_blocked_and_failed_results_are_surfaced_only_when_identity_matches(self):
        task = self.fixture.task()
        runtime = self.fixture.runtime("completed")
        for terminal_status in ("BLOCKED", "FAILED"):
            with self.subTest(status=terminal_status):
                result = self.fixture.valid_result()
                result["status"] = terminal_status
                result["tests"][0]["exit_code"] = None
                result["tests"][0]["status"] = "NOT_RUN"
                dr.atomic_write_json(task.result_path, result)
                line, snapshot = self._status(task, runtime)
                self.assertIn(f"status={terminal_status}", line)
                self.assertIn(f"result={terminal_status}", line)
                self.assertEqual(snapshot["validation"]["state"], terminal_status)

                result["attempt"] = 2
                dr.atomic_write_json(task.result_path, result)
                line, snapshot = self._status(task, runtime)
                self.assertIn("status=RESULT_INVALID", line)
                self.assertEqual(snapshot["validation"]["state"], "INVALID")

                result["attempt"] = 1
                result["schema_version"] = 2
                dr.atomic_write_json(task.result_path, result)
                self.assertEqual(
                    dr.validate_result(task, {"exists": False})["state"],
                    "INVALID",
                )

    def test_fresh_result_fields_and_exact_evidence_are_validated_with_legacy_optional_fields(self):
        task = self.fixture.task()
        result = self.fixture.valid_result()
        dr.atomic_write_json(task.result_path, result)
        self.assertEqual(dr.validate_result(task, {"exists": False})["state"], "VALID")

        without_optional = dict(result)
        without_optional.pop("commit")
        without_optional.pop("next_action")
        dr.atomic_write_json(task.result_path, without_optional)
        validation = dr.validate_result(task, {"exists": False})
        self.assertEqual(validation["state"], "VALID", validation["errors"])

        invalid_cases = {
            "summary": lambda value: value.update({"summary": " "}),
            "tools_used": lambda value: value.update({"tools_used": "python"}),
            "remaining_issues": lambda value: value.update({"remaining_issues": None}),
            "duplicate evidence": lambda value: value["tests"].append(dict(value["tests"][0])),
        }
        for name, mutate in invalid_cases.items():
            with self.subTest(case=name):
                candidate = self.fixture.valid_result()
                mutate(candidate)
                dr.atomic_write_json(task.result_path, candidate)
                self.assertEqual(
                    dr.validate_result(task, {"exists": False})["state"],
                    "INVALID",
                )

    def test_normal_socket_is_private_and_entirely_inside_room(self):
        fixture = CheckpointFixture(base_parent=Path("/private/tmp"))
        self.addCleanup(fixture.close)
        task = fixture.task()
        room_runtime = task.root / "runtime"
        room_runtime.mkdir(mode=0o755)
        room_runtime.chmod(0o755)
        public, actual, transport = dr._socket_location(task)

        self.assertEqual(transport["transport"], "room")
        self.assertEqual(transport["provenance"], str(actual))
        self.assertTrue(actual.is_relative_to(task.root / "runtime" / "s"))
        self.assertNotEqual(actual.parents[2], Path("/private/tmp"))
        self.assertEqual(stat.S_IMODE(actual.parent.stat().st_mode), 0o700)
        self.assertEqual(actual.parent.stat().st_uid, os.geteuid())
        self.assertEqual(public.resolve(strict=False), actual)
        self.assertEqual(len(actual.parent.name), 16)
        self.assertEqual(stat.S_IMODE(room_runtime.stat().st_mode), 0o755)
        self.assertEqual(transport["client_socket"], str(public))
        argv = dr.tui_launch_command(task, fixture.root, public, "thread-exact")
        self.assertIn(f"unix://{public}", argv)

        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            server.bind(str(actual))
            dr._validate_owned_socket(actual)
        finally:
            server.close()
        self.assertEqual(stat.S_IMODE(actual.stat().st_mode), 0o600)

    def test_long_room_path_uses_documented_private_short_transport(self):
        fixture = CheckpointFixture(long_path=True)
        self.addCleanup(fixture.close)
        task = fixture.task()

        public, actual, transport = dr._socket_location(task)

        self.assertEqual(transport["transport"], "private-short")
        self.assertEqual(transport["reason"], "public_or_actual_path_too_long")
        self.assertEqual(transport["provenance"], str(actual))
        self.assertEqual(transport["client_socket"], str(actual))
        self.assertEqual(transport["room_alias"], str(public))
        self.assertTrue(actual.is_relative_to(Path("/private/tmp")))
        self.assertLessEqual(len(os.fsencode(str(actual))), dr.UNIX_SOCKET_PATH_LIMIT)
        self.assertEqual(stat.S_IMODE(actual.parent.stat().st_mode), 0o700)
        self.assertEqual(actual.parent.stat().st_uid, os.geteuid())

        legacy_runtime = {"socket": str(public), "socket_actual": str(actual)}
        self.assertEqual(dr.runtime_socket_path(legacy_runtime), actual)
        argv = dr.tui_launch_command(task, fixture.root, actual, "thread-exact")
        self.assertIn(f"unix://{actual}", argv)
        self.assertNotIn(f"unix://{public}", argv)

    def test_native_codex_alias_is_validated_without_following_arbitrary_links(self):
        fixture = CheckpointFixture(base_parent=Path("/private/tmp"))
        self.addCleanup(fixture.close)
        task = fixture.task()
        _public, actual, _transport = dr._socket_location(task)
        native_dir = fixture.root / "native-owned"
        native_dir.mkdir(mode=0o700)
        native_dir.chmod(0o700)
        native = native_dir / ("a" * 64)
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            server.bind(str(native))
            actual.symlink_to(native)
            with mock.patch.object(dr, "_native_codex_socket_dir", return_value=native_dir):
                endpoint = dr._validate_owned_socket(actual)
            self.assertEqual(endpoint["kind"], "native-alias")
            self.assertEqual(endpoint["requested"], str(actual))
            self.assertEqual(endpoint["native"], str(native))

            with mock.patch.object(dr, "_native_codex_socket_dir", return_value=native_dir):
                dr._remove_owned_requested_endpoint(actual)
            self.assertFalse(actual.is_symlink())
            self.assertTrue(native.exists())

            unexpected = fixture.root / "unexpected"
            unexpected.mkdir(mode=0o700)
            unexpected.chmod(0o700)
            unexpected_socket = unexpected / ("b" * 64)
            other = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                other.bind(str(unexpected_socket))
                actual.symlink_to(unexpected_socket)
                with (
                    mock.patch.object(dr, "_native_codex_socket_dir", return_value=native_dir),
                    self.assertRaisesRegex(dr.RoomError, "outside the native"),
                ):
                    dr._validate_owned_socket(actual)
            finally:
                other.close()
        finally:
            server.close()

    def test_start_server_terminates_only_its_child_on_validation_failure(self):
        task = self.fixture.task()
        actual = task.task_dir / "transport" / "server.sock"

        class Child:
            pid = 12345

            def __init__(self):
                self.terminated = 0
                self.waited = 0

            def poll(self):
                return None

            def terminate(self):
                self.terminated += 1

            def wait(self, timeout=None):
                self.waited += 1
                return 0

            def kill(self):
                raise AssertionError("validating failure should terminate rather than kill")

        child = Child()
        with (
            mock.patch.object(
                dr,
                "_socket_location",
                return_value=(task.task_dir / "app-server.sock", actual, {}),
            ),
            mock.patch.object(dr, "codex_binary", return_value="/usr/bin/true"),
            mock.patch.object(dr, "subprocess") as subprocess_mock,
            mock.patch.object(dr, "_wait_for_socket"),
            mock.patch.object(dr, "_validate_owned_socket", side_effect=dr.RoomError("invalid alias")),
        ):
            subprocess_mock.Popen.return_value = child
            subprocess_mock.DEVNULL = object()
            subprocess_mock.TimeoutExpired = TimeoutError
            with self.assertRaisesRegex(dr.RoomError, "invalid alias"):
                dr.start_server(task, self.fixture.root)
        self.assertEqual(child.terminated, 1)
        self.assertEqual(child.waited, 1)


if __name__ == "__main__":
    unittest.main()
