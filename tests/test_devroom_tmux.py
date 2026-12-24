import contextlib
import errno
import hashlib
import json
import os
from pathlib import Path
import pty
import select
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import devroom as dr
import devroom_tmux as tmux


class Fixture:
    def __init__(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        scripts = self.root / "scripts"
        scripts.mkdir()
        (scripts / "devroom_terminal_background.applescript").write_text(
            "-- test fixture\n", encoding="utf-8"
        )
        self.task_dir = self.root / "tasks" / "TMUX-PILOT"
        self.task_dir.mkdir(parents=True)
        self.worker_home = self.root / "worker-home"
        self.worker_home.mkdir()
        self.thread_id = "thread-exact"
        self.codex = self.root / "Codex App" / "codex"
        self.codex.parent.mkdir()
        self.server_socket = self.root / "server.sock"
        self.terminal_receipt = self.task_dir / "tui-terminal-test01.json"
        self.task = SimpleNamespace(
            task_id="TMUX-PILOT",
            attempt=1,
            project_id="project-alpha",
            worker_id="tmux-pilot",
            cwd=self.root,
            root=self.root,
            task_dir=self.task_dir,
            output_dirs=[self.task_dir],
            data={"tui_transport": "tmux"},
        )

    def binary_receipt(self):
        return {
            "path": str(self.root / "tools/tmux-3.6a/bin/tmux"),
            "sha256": tmux.OFFICIAL_BINARY_SHA256,
            "version": tmux.EXPECTED_VERSION,
            "source": tmux.OFFICIAL_SOURCE,
            "archive_sha256": tmux.OFFICIAL_ARCHIVE_SHA256,
        }

    def room_pin(self, *, mode=0o700):
        binary = self.root / tmux.ROOM_PINNED_BINARY_RELATIVE
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_text("#!/bin/sh\nprintf 'tmux 3.6a\\n'\n", encoding="utf-8")
        binary.chmod(mode)
        return binary, hashlib.sha256(binary.read_bytes()).hexdigest()

    def transport_policy(self, value):
        path = self.root / tmux.ROOM_TRANSPORT_POLICY_RELATIVE
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def prepared(self):
        with mock.patch.object(
            tmux, "resolve_binary", return_value=self.binary_receipt()
        ):
            return tmux.prepare_launch(
                self.task,
                self.terminal_receipt,
                self.native_command(),
            )

    def native_command(self):
        return [
            "/usr/bin/env",
            f"CODEX_HOME={self.worker_home}",
            str(self.codex),
            "--strict-config",
            "--remote",
            f"unix://{self.server_socket}",
            "resume",
            self.thread_id,
        ]

    def runtime(self, prepared=None):
        prepared = prepared or self.prepared()
        return {
            "task_id": self.task.task_id,
            "attempt": self.task.attempt,
            "thread_id": self.thread_id,
            "socket_client": str(self.server_socket),
            "tui_binary": str(self.codex),
            "tmux_transport": {
                key: prepared[key]
                for key in (
                    "id",
                    "task_id",
                    "attempt",
                    "socket_path",
                    "socket_dir",
                    "spec_path",
                    "transport_receipt",
                    "pane_receipt",
                    "terminal_receipt",
                    "session_name",
                )
            }
            | {"transport": "tmux", "schema_version": 1},
        }

    def write_pane_state(
        self,
        prepared,
        *,
        state="RUNNING",
        tui_pid=4101,
        tui_fingerprint="Thu Dec 11 00:00:00 2026 native codex",
        supervisor_pid=4100,
        supervisor_fingerprint="Thu Dec 11 00:00:00 2026 tmux pane",
        server_pid=4099,
        server_fingerprint="Thu Dec 11 00:00:00 2026 tmux server",
        pane_id="%7",
        pane_tty="/dev/ttys777",
        session_id="$4",
    ):
        pane = {
            "state": state,
            "spec_sha256": tmux.spec_digest(tmux.read_json(Path(prepared["spec_path"]))),
            "tui_pid": tui_pid,
            "tui_pid_fingerprint": tui_fingerprint,
            "pane_supervisor_pid": supervisor_pid,
            "pane_supervisor_pid_fingerprint": supervisor_fingerprint,
            "pane_id": pane_id,
            "pane_tty": pane_tty,
        }
        spec = tmux.read_json(Path(prepared["spec_path"]))
        tmux._update_pane_receipt(spec, **pane)
        receipt = tmux._update_receipt(
            spec,
            state="DETACHED",
            session_id=session_id,
            pane_id=pane_id,
            pane_pid=5120,
            pane_tty=pane_tty,
            server_pid=server_pid,
            server_pid_fingerprint=server_fingerprint,
            pane_state="RUNNING",
        )
        return receipt, pane

    def restored_tmux_runtime(
        self,
        *,
        pane_state="RESTORED",
        terminal_state="RESTORED",
        terminal_tty="/dev/ttys010",
        outer_pid=6101,
        attach_helper_pid=6102,
        client_pid=6103,
        client_tty="/dev/ttys006",
        include_terminal_binding=True,
    ):
        prepared = self.prepared()
        receipt, pane = self.write_pane_state(prepared, state=pane_state)
        spec = tmux.read_json(Path(prepared["spec_path"]))
        tmux._update_receipt(
            spec,
            state="DETACHED",
            pane_state=pane_state,
        )
        runtime = self.runtime(prepared)
        title = "PHONG DEV CODEX · TMUX-PILOT · attempt 1 · exact"
        terminal_receipt = Path(prepared["terminal_receipt"])
        terminal_receipt.write_text(
            json.dumps(
                {
                    "pid": outer_pid,
                    "tui_pid": attach_helper_pid,
                    "tty": terminal_tty,
                    "state": terminal_state,
                    "exit_code": 130,
                }
            ),
            encoding="utf-8",
        )
        runtime.update(
            {
                "tty": terminal_tty,
                "window_id": 77,
                "tui_title": title,
                "tui_pid": pane["tui_pid"],
                "tui_pid_fingerprint": pane["tui_pid_fingerprint"],
                "tui_supervisor_pid": pane["pane_supervisor_pid"],
                "tui_supervisor_pid_fingerprint": pane[
                    "pane_supervisor_pid_fingerprint"
                ],
                "tui_terminal_receipt": str(terminal_receipt),
                "tui_launch": {
                    "id": "launch-exact",
                    "task_id": self.task.task_id,
                    "attempt": self.task.attempt,
                    "thread_id": self.thread_id,
                    "receipt": str(terminal_receipt),
                    "window_id": 77,
                    "tty": terminal_tty,
                    "transport_reused": True,
                    "state": "ATTACHED",
                },
            }
        )
        runtime["tmux_transport"]["terminal_receipt"] = str(terminal_receipt)
        devroom_tui = REPO_ROOT / "scripts/devroom_tui.py"
        devroom_tmux = REPO_ROOT / "scripts/devroom_tmux.py"
        outer_command = (
            f"{sys.executable} {devroom_tui} devroom-tui-title-restore {title} "
            f"{terminal_receipt} {sys.executable} {devroom_tmux} attach "
            f"{prepared['spec_path']}"
        )
        attach_helper_command = (
            f"{sys.executable} {devroom_tmux} attach {prepared['spec_path']}"
        )
        spec = tmux.read_json(Path(prepared["spec_path"]))
        client_command = " ".join(
            tmux.tmux_argv(
                Path(spec["tmux_binary"]["path"]),
                Path(spec["socket_path"]),
                "attach-session",
                "-t",
                f"={spec['session_name']}",
            )
        )
        outer_fingerprint = f"Thu Dec 11 00:00:00 2026 {outer_command}"
        attach_helper_fingerprint = (
            f"Thu Dec 11 00:00:00 2026 {attach_helper_command}"
        )
        client_fingerprint = f"Thu Dec 11 00:00:00 2026 {client_command}"
        runtime["allowed_tty_processes"] = [
            {
                "pid": outer_pid,
                "fingerprint": outer_fingerprint,
                "tty": terminal_tty,
            }
        ]
        if include_terminal_binding:
            runtime["tui_terminal_binding"] = {
                "schema_version": 1,
                "task_id": self.task.task_id,
                "attempt": self.task.attempt,
                "launch_id": "launch-exact",
                "receipt": str(terminal_receipt),
                "window_id": 77,
                "tty": terminal_tty,
                "transport_id": runtime["tmux_transport"]["id"],
                "spec_path": prepared["spec_path"],
                "spec_sha256": tmux.spec_digest(
                    tmux.read_json(Path(prepared["spec_path"]))
                ),
                "outer": {
                    "pid": outer_pid,
                    "ppid": 6099,
                    "tty": terminal_tty,
                    "fingerprint": outer_fingerprint,
                },
                "attach_helper": {
                    "pid": attach_helper_pid,
                    "ppid": outer_pid,
                    "tty": client_tty,
                    "fingerprint": attach_helper_fingerprint,
                },
                "client": {
                    "pid": client_pid,
                    "ppid": attach_helper_pid,
                    "tty": client_tty,
                    "fingerprint": client_fingerprint,
                },
                "captured_at": "2026-12-11T00:00:00Z",
            }
        return runtime, receipt, pane

    def retained_tmux_runtime(self):
        runtime, receipt, pane = self.restored_tmux_runtime()
        original_runtime = json.loads(json.dumps(runtime))
        archive = self.task_dir / "attempts" / "1"
        archive.mkdir(parents=True)
        (archive / "task.json").write_text(
            json.dumps(
                {
                    "task_id": self.task.task_id,
                    "attempt": self.task.attempt,
                }
            ),
            encoding="utf-8",
        )
        (archive / "runtime.json").write_text(
            json.dumps(original_runtime),
            encoding="utf-8",
        )
        runtime.update(
            {
                "attempt": 2,
                "previous_attempt": 1,
                "attempt_history": [
                    {
                        "attempt": 1,
                        "thread_id": self.thread_id,
                        "turn_id": "turn-original",
                        "status": "completed",
                        "archived_task": str(archive / "task.json"),
                    }
                ],
            }
        )
        return runtime, receipt, pane

    def close(self):
        with contextlib.suppress(tmux.TmuxError, OSError):
            socket_dir = Path(
                tmux.runtime_descriptor(
                    self.task, self.terminal_receipt
                )["socket_dir"]
            )
            if socket_dir.parent == Path("/private/tmp"):
                socket_dir.rmdir()
        self.temp.cleanup()


class DevroomTmuxTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture()

    def tearDown(self):
        self.fixture.close()

    def test_default_transport_is_unchanged_and_has_no_tmux_module(self):
        self.fixture.task.data = {}
        with mock.patch.object(
            dr, "codex_binary", return_value=str(self.fixture.codex)
        ):
            command = dr.tui_launch_command(
                self.fixture.task,
                self.fixture.worker_home,
                self.fixture.server_socket,
                self.fixture.thread_id,
                "WORKER",
                terminal_receipt=self.fixture.terminal_receipt,
            )
        self.assertTrue(command[1].endswith("devroom_tui.py"))
        self.assertNotIn("devroom_tmux.py", " ".join(command))
        self.assertEqual(command[-2:], ["resume", self.fixture.thread_id])

    def test_opt_in_wraps_native_resume_in_private_tmux_transport(self):
        with (
            mock.patch.object(
                tmux, "resolve_binary", return_value=self.fixture.binary_receipt()
            ),
            mock.patch.object(
                dr, "codex_binary", return_value=str(self.fixture.codex)
            ),
        ):
            command = dr.tui_launch_command(
                self.fixture.task,
                self.fixture.worker_home,
                self.fixture.server_socket,
                self.fixture.thread_id,
                "WORKER TITLE",
                terminal_receipt=self.fixture.terminal_receipt,
            )
        joined = "\n".join(command)
        self.assertTrue(command[1].endswith("devroom_tui.py"))
        self.assertIn("devroom_tmux.py\nattach", joined)
        descriptor = tmux.runtime_descriptor(
            self.fixture.task, self.fixture.terminal_receipt
        )
        spec = json.loads(Path(descriptor["spec_path"]).read_text(encoding="utf-8"))
        self.assertEqual(spec["native_command"][-1], self.fixture.thread_id)
        self.assertEqual(spec["native_command"][-2], "resume")
        self.assertIn(str(self.fixture.codex), spec["native_command"])
        self.assertIn(
            f"CODEX_HOME={self.fixture.worker_home}",
            spec["native_command"],
        )
        self.assertEqual(spec["native_command"][-2:], ["resume", self.fixture.thread_id])
        self.assertEqual(
            spec["tmux_binary"]["sha256"], tmux.OFFICIAL_BINARY_SHA256
        )
        self.assertIn(descriptor["spec_path"], command[-1])

    def test_private_socket_uses_explicit_socket_config_and_no_default_server(self):
        argv = tmux.tmux_argv(
            Path("/task/tmux"), Path("/task/tmux/one.sock"), "list-sessions"
        )
        self.assertEqual(argv[1:5], ["-S", "/task/tmux/one.sock", "-f", "/dev/null"])
        self.assertNotIn("-L", argv)
        prepared = self.fixture.prepared()
        socket_dir = Path(prepared["socket_dir"])
        details = socket_dir.lstat()
        self.assertTrue(stat.S_ISDIR(details.st_mode))
        self.assertEqual(stat.S_IMODE(details.st_mode), 0o700)
        self.assertNotEqual(Path(prepared["socket_path"]).name, "default")
        self.assertEqual(
            Path(prepared["socket_path"]).parent, socket_dir
        )

    def test_binary_resolution_requires_owner_executable_pin_and_version(self):
        binary = self.fixture.task_dir / "tools/tmux-3.6a/bin/tmux"
        binary.parent.mkdir(parents=True)
        binary.write_text("#!/bin/sh\nprintf 'tmux 3.6a\\n'\n", encoding="utf-8")
        binary.chmod(0o700)
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        with mock.patch.object(tmux, "OFFICIAL_BINARY_SHA256", digest):
            receipt = tmux.resolve_binary(self.fixture.task)
        self.assertEqual(receipt["sha256"], digest)
        self.assertEqual(receipt["version"], "tmux 3.6a")
        with self.assertRaisesRegex(tmux.TmuxError, "TMUX_BINARY_CHECKSUM"):
            tmux.resolve_binary(self.fixture.task)

    def test_missing_task_pin_is_provisioned_atomically_and_idempotently(self):
        source, digest = self.fixture.room_pin()
        target = self.fixture.task_dir / tmux.TASK_PINNED_BINARY_RELATIVE
        receipt_path = target.parent.parent / "provision.json"
        with mock.patch.object(tmux, "OFFICIAL_BINARY_SHA256", digest):
            first = tmux.resolve_binary(self.fixture.task)
            first_receipt = receipt_path.read_bytes()
            second = tmux.resolve_binary(self.fixture.task)

        self.assertEqual(first["path"], str(target.resolve()))
        self.assertEqual(second["path"], str(target.resolve()))
        self.assertEqual(target.read_bytes(), source.read_bytes())
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
        self.assertEqual(receipt_path.read_bytes(), first_receipt)
        receipt = json.loads(first_receipt)
        self.assertEqual(receipt["state"], "PROVISIONED")
        self.assertEqual(receipt["source"], str(source.resolve()))
        self.assertEqual(receipt["source_sha256"], digest)
        self.assertEqual(receipt["mode"], "0700")

    def test_provisioning_fails_closed_for_missing_bad_and_unsafe_room_pins(self):
        target = self.fixture.task_dir / tmux.TASK_PINNED_BINARY_RELATIVE
        with self.assertRaisesRegex(
            tmux.TmuxError, "TMUX_BINARY_SOURCE_MISSING"
        ):
            tmux.resolve_binary(self.fixture.task)
        self.assertFalse(target.exists())

        _, digest = self.fixture.room_pin()
        with mock.patch.object(tmux, "OFFICIAL_BINARY_SHA256", "0" * 64):
            with self.assertRaisesRegex(
                tmux.TmuxError, "TMUX_BINARY_SOURCE_CHECKSUM"
            ):
                tmux.resolve_binary(self.fixture.task)
        self.assertFalse(target.exists())

        source, digest = self.fixture.room_pin(mode=0o720)
        with mock.patch.object(tmux, "OFFICIAL_BINARY_SHA256", digest):
            with self.assertRaisesRegex(
                tmux.TmuxError, "TMUX_BINARY_SOURCE_UNSAFE"
            ):
                tmux.resolve_binary(self.fixture.task)
        self.assertEqual(stat.S_IMODE(source.stat().st_mode), 0o720)
        self.assertFalse(target.exists())

    def test_provisioning_rolls_back_staged_binary_on_replace_failure(self):
        _, digest = self.fixture.room_pin()
        target = self.fixture.task_dir / tmux.TASK_PINNED_BINARY_RELATIVE
        with (
            mock.patch.object(tmux, "OFFICIAL_BINARY_SHA256", digest),
            mock.patch.object(tmux.os, "replace", side_effect=OSError("replace failed")),
        ):
            with self.assertRaisesRegex(OSError, "replace failed"):
                tmux.resolve_binary(self.fixture.task)
        self.assertFalse(target.exists())
        self.assertEqual(
            list(target.parent.glob(f".{target.name}.*.tmp")),
            [],
        )
        self.assertFalse((target.parent.parent / "provision.json").exists())

    def test_existing_valid_task_local_pin_is_used_without_room_source(self):
        target = self.fixture.task_dir / tmux.TASK_PINNED_BINARY_RELATIVE
        target.parent.mkdir(parents=True)
        target.write_text("#!/bin/sh\nprintf 'tmux 3.6a\\n'\n", encoding="utf-8")
        target.chmod(0o700)
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        with mock.patch.object(tmux, "OFFICIAL_BINARY_SHA256", digest):
            receipt = tmux.resolve_binary(self.fixture.task)
        self.assertEqual(receipt["path"], str(target.resolve()))
        self.assertFalse((target.parent.parent / "provision.json").exists())

    def test_transport_pin_survives_later_packet_and_default_changes(self):
        self.fixture.task.data = {}
        runtime = {}
        self.assertEqual(tmux.pin_transport(self.fixture.task, runtime), "terminal")
        self.fixture.task.data = {"tui_transport": "tmux"}
        self.assertEqual(tmux.pin_transport(self.fixture.task, runtime), "terminal")
        self.assertEqual(runtime["tui_transport"], "terminal")
        self.assertEqual(runtime["tui_transport_selection"]["mode"], "terminal")

        legacy = {
            "tui_launch": {"state": "WINDOW_OPEN"},
            "tui_terminal_receipt": str(self.fixture.terminal_receipt),
        }
        self.assertEqual(tmux.pin_transport(self.fixture.task, legacy), "terminal")
        self.assertEqual(legacy["tui_transport_selection"]["source"], "legacy_launch")

        self.fixture.task.data = {"tui_transport": "tmux"}
        fresh = {}
        self.assertEqual(tmux.pin_transport(self.fixture.task, fresh), "tmux")
        self.assertEqual(fresh["tui_transport_selection"]["source"], "task_packet")

    def test_existing_terminal_worker_resume_ignores_new_tmux_packet_override(self):
        runtime = {
            "tui_transport": "terminal",
            "tui_launch": {"state": "WINDOW_OPEN"},
            "tui_terminal_receipt": str(self.fixture.terminal_receipt),
            "status": "TUI_PRESENT",
        }
        self.fixture.task.data = {"tui_transport": "tmux"}
        completed = subprocess.CompletedProcess(
            [], 0, "55|/dev/ttys099\n", ""
        )
        with (
            mock.patch.object(dr, "_assert_worker_can_run"),
            mock.patch.object(dr, "_assert_previous_tui_gone"),
            mock.patch.object(dr, "codex_binary", return_value=str(self.fixture.codex)),
            mock.patch.object(
                dr, "_open_background_terminal", return_value=completed
            ) as opened,
            mock.patch.object(dr, "_refresh_tui_processes"),
            mock.patch.object(dr, "verify_tui_exact", return_value=True),
            mock.patch.object(dr, "_tty_process_records", return_value=([], True)),
            mock.patch.object(dr.time, "monotonic", side_effect=[0, 0, 0, 1, 1]),
        ):
            result = dr.open_tui(
                self.fixture.task,
                self.fixture.worker_home,
                self.fixture.server_socket,
                self.fixture.thread_id,
                runtime,
            )
        launch = opened.call_args.args[2]
        self.assertIn("devroom_tui.py", launch)
        self.assertNotIn("devroom_tmux.py", launch)
        self.assertEqual(result["tui_transport"], "terminal")
        self.assertNotIn("tmux_transport", result)

    def test_room_policy_is_off_by_default_and_allowlists_new_project_defaults(self):
        self.fixture.task.data = {}
        absent = {}
        self.assertEqual(tmux.pin_transport(self.fixture.task, absent), "terminal")
        self.assertEqual(absent["tui_transport_selection"]["source"], "default")

        policy_path = self.fixture.transport_policy(
            {
                "schema_version": 1,
                "enabled": True,
                "default_transport": "tmux",
                "project_allowlist": ["project-alpha"],
            }
        )
        allowed = {}
        self.assertEqual(tmux.pin_transport(self.fixture.task, allowed), "tmux")
        self.assertEqual(
            allowed["tui_transport_selection"]["source"], "room_policy"
        )
        self.assertEqual(
            allowed["tui_transport_selection"]["policy_path"], str(policy_path)
        )

        self.fixture.task.project_id = "project-beta"
        not_allowed = {}
        self.assertEqual(tmux.pin_transport(self.fixture.task, not_allowed), "terminal")

        self.fixture.task.data = {"tui_transport": "terminal"}
        explicit_terminal = {}
        self.assertEqual(
            tmux.pin_transport(self.fixture.task, explicit_terminal), "terminal"
        )
        self.assertEqual(
            explicit_terminal["tui_transport_selection"]["source"], "task_packet"
        )

        self.fixture.transport_policy(
            {
                "schema_version": 1,
                "enabled": False,
                "default_transport": "terminal",
                "project_allowlist": [],
            }
        )
        self.fixture.task.data = {"tui_transport": "tmux"}
        explicit_tmux = {}
        self.assertEqual(tmux.pin_transport(self.fixture.task, explicit_tmux), "tmux")

    def test_malformed_room_policy_fails_closed_without_reselecting_pinned_worker(self):
        self.fixture.task.data = {}
        policy_path = self.fixture.root / tmux.ROOM_TRANSPORT_POLICY_RELATIVE
        policy_path.parent.mkdir(parents=True, exist_ok=True)
        policy_path.write_text("{not-json", encoding="utf-8")
        with self.assertRaisesRegex(tmux.TmuxError, "TMUX_POLICY_INVALID"):
            tmux.pin_transport(self.fixture.task, {})

        malformed = (
            {
                "schema_version": 1,
                "enabled": True,
                "default_transport": "tmux",
                "project_allowlist": "project-alpha",
            },
            {
                "schema_version": 1,
                "enabled": True,
                "default_transport": "tmux",
            },
        )
        for policy in malformed:
            with self.subTest(policy=policy):
                self.fixture.transport_policy(policy)
                with self.assertRaisesRegex(tmux.TmuxError, "TMUX_POLICY_INVALID"):
                    tmux.pin_transport(self.fixture.task, {})

        pinned = {"tui_transport": "tmux"}
        self.assertEqual(tmux.pin_transport(self.fixture.task, pinned), "tmux")

    def test_queued_selection_is_carried_into_launched_runtime_without_rewrite(self):
        self.fixture.task.data = {}
        self.fixture.task.result_path = self.fixture.task_dir / "result.json"
        self.fixture.task.model = "deepseek-flash"
        self.fixture.task.provider = "deepseek"
        self.fixture.transport_policy(
            {
                "schema_version": 1,
                "enabled": True,
                "default_transport": "tmux",
                "project_allowlist": ["project-alpha"],
            }
        )
        queued = dr._queue_runtime(
            self.fixture.task,
            reason="waiting for shared resource",
            state="WAITING_RESOURCE",
        )
        self.assertEqual(queued["tui_transport"], "tmux")
        queued_on_disk = dr.load_runtime(self.fixture.task)
        queued_selection = dict(queued_on_disk["tui_transport_selection"])
        with mock.patch.object(
            dr, "save_runtime", wraps=dr.save_runtime
        ) as save_runtime:
            unchanged = dr._queue_runtime(
                self.fixture.task,
                reason="waiting for shared resource",
                state="WAITING_RESOURCE",
            )
        save_runtime.assert_not_called()
        self.assertEqual(unchanged, queued_on_disk)

        self.fixture.transport_policy(
            {
                "schema_version": 1,
                "enabled": False,
                "default_transport": "terminal",
                "project_allowlist": [],
            }
        )
        requeued = dr._queue_runtime(
            self.fixture.task,
            reason="waiting for dependency",
            state="WAITING_DEPENDENCY",
        )
        self.assertEqual(requeued["tui_transport"], "tmux")
        self.assertEqual(
            requeued["tui_transport_selection"]["source"], "room_policy"
        )
        launched = {}
        self.assertEqual(
            tmux.pin_transport(
                self.fixture.task,
                launched,
                previous_runtime=requeued,
            ),
            "tmux",
        )
        self.assertEqual(launched["tui_transport_selection"]["source"], "room_policy")
        self.assertEqual(
            launched["tui_transport_selection"]["policy_sha256"],
            queued_selection["policy_sha256"],
        )

    def test_terminal_pin_survives_policy_enablement_and_rollback(self):
        self.fixture.task.data = {}
        terminal_runtime = {}
        self.assertEqual(
            tmux.pin_transport(self.fixture.task, terminal_runtime), "terminal"
        )
        self.fixture.transport_policy(
            {
                "schema_version": 1,
                "enabled": True,
                "default_transport": "tmux",
                "project_allowlist": ["project-alpha"],
            }
        )
        self.assertEqual(
            tmux.pin_transport(self.fixture.task, terminal_runtime), "terminal"
        )
        self.assertEqual(
            tmux.selected_transport(self.fixture.task, terminal_runtime), "terminal"
        )

    def test_prepare_launch_accepts_validated_policy_transport(self):
        self.fixture.task.data = {}
        with mock.patch.object(
            tmux, "resolve_binary", return_value=self.fixture.binary_receipt()
        ):
            prepared = tmux.prepare_launch(
                self.fixture.task,
                self.fixture.terminal_receipt,
                self.fixture.native_command(),
                transport="tmux",
            )
        self.assertTrue(Path(prepared["spec_path"]).is_file())
        with self.assertRaisesRegex(tmux.TmuxError, "TMUX_NOT_OPTED_IN"):
            tmux.prepare_launch(
                self.fixture.task,
                self.fixture.terminal_receipt,
                self.fixture.native_command(),
                transport="terminal",
            )

    def test_attach_reuses_exact_pane_when_only_client_identity_changes(self):
        prepared = self.fixture.prepared()
        spec = tmux.read_json(Path(prepared["spec_path"]))
        identity = {
            "session_name": prepared["session_name"],
            "session_id": "$3",
            "pane_id": "%4",
            "pane_pid": 5010,
            "pane_tty": "/dev/ttys004",
            "server_pid": 5009,
            "pane_dead": False,
        }
        pane = {
            "state": "RUNNING",
            "spec_sha256": tmux.spec_digest(spec),
            "tui_pid": 5011,
            "tui_pid_fingerprint": "native",
            "pane_supervisor_pid": 5010,
            "pane_supervisor_pid_fingerprint": "supervisor",
            "pane_id": "%4",
            "pane_tty": "/dev/ttys004",
        }
        tmux._update_pane_receipt(spec, **pane)
        completed = subprocess.CompletedProcess([], 0, "", "")
        with (
            mock.patch.object(
                tmux,
                "_start_or_reuse_session",
                return_value=(identity, False),
            ),
            mock.patch.object(
                tmux, "_wait_pane_receipt", return_value=pane
            ),
            mock.patch.object(tmux, "_identity", return_value=identity),
            mock.patch.object(tmux, "process_fingerprint", return_value="server"),
            mock.patch.object(tmux.os, "getpid", return_value=6001),
            mock.patch.object(tmux.os, "isatty", return_value=True),
            mock.patch.object(tmux.os, "ttyname", return_value="/dev/ttys009"),
        ):
            self.assertEqual(
                tmux.attach(Path(prepared["spec_path"]), runner=lambda *a, **k: completed),
                0,
            )
            first = tmux.read_json(Path(prepared["transport_receipt"]))
        with (
            mock.patch.object(
                tmux,
                "_start_or_reuse_session",
                return_value=(identity, False),
            ),
            mock.patch.object(
                tmux, "_wait_pane_receipt", return_value=pane
            ),
            mock.patch.object(tmux, "_identity", return_value=identity),
            mock.patch.object(tmux, "process_fingerprint", return_value="server"),
            mock.patch.object(tmux.os, "getpid", return_value=6002),
            mock.patch.object(tmux.os, "isatty", return_value=True),
            mock.patch.object(tmux.os, "ttyname", return_value="/dev/ttys010"),
        ):
            self.assertEqual(
                tmux.attach(Path(prepared["spec_path"]), runner=lambda *a, **k: completed),
                0,
            )
            second = tmux.read_json(Path(prepared["transport_receipt"]))
        self.assertNotEqual(first["client_tty"], second["client_tty"])
        self.assertEqual(first["pane_id"], second["pane_id"])
        self.assertEqual(first["pane_pid"], second["pane_pid"])
        self.assertEqual(first["server_pid"], second["server_pid"])
        self.assertEqual(second["state"], "DETACHED")
        self.assertTrue(second["live_after_client"])

    def test_client_loss_leaves_native_pane_owned_and_alive(self):
        prepared = self.fixture.prepared()
        spec = tmux.read_json(Path(prepared["spec_path"]))
        identity = {
            "session_name": prepared["session_name"],
            "session_id": "$3",
            "pane_id": "%4",
            "pane_pid": 5010,
            "pane_tty": "/dev/ttys004",
            "server_pid": 5009,
            "pane_dead": False,
        }
        pane = {
            "state": "RUNNING",
            "spec_sha256": tmux.spec_digest(spec),
            "tui_pid": 5011,
            "tui_pid_fingerprint": "native",
            "pane_supervisor_pid": 5010,
            "pane_supervisor_pid_fingerprint": "supervisor",
            "pane_id": "%4",
            "pane_tty": "/dev/ttys004",
        }
        tmux._update_pane_receipt(spec, **pane)
        lost = subprocess.CompletedProcess([], 129, "", "client lost")
        with (
            mock.patch.object(
                tmux,
                "_start_or_reuse_session",
                return_value=(identity, False),
            ),
            mock.patch.object(tmux, "_wait_pane_receipt", return_value=pane),
            mock.patch.object(tmux, "_identity", return_value=identity),
            mock.patch.object(tmux, "process_fingerprint", return_value="server"),
        ):
            code = tmux.attach(Path(prepared["spec_path"]), runner=lambda *a, **k: lost)
        receipt = tmux.read_json(Path(prepared["transport_receipt"]))
        self.assertEqual(code, 129)
        self.assertEqual(receipt["state"], "CLIENT_LOST")
        self.assertTrue(receipt["live_after_client"])
        self.assertEqual(receipt["pane_id"], "%4")

    def test_ownership_rejects_pid_reuse_and_accepts_exact_pane(self):
        prepared = self.fixture.prepared()
        descriptor = tmux.runtime_descriptor(
            self.fixture.task, self.fixture.terminal_receipt
        )
        socket_path = Path(descriptor["socket_path"])
        owned_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            owned_socket.bind(str(socket_path))
            spec = tmux.read_json(Path(descriptor["spec_path"]))
            pane = {
                "state": "RUNNING",
                "spec_sha256": tmux.spec_digest(spec),
                "tui_pid": 4101,
                "tui_pid_fingerprint": "native",
                "pane_supervisor_pid": 4100,
                "pane_supervisor_pid_fingerprint": "supervisor",
                "pane_id": "%7",
                "pane_tty": "/dev/ttys777",
            }
            tmux._update_receipt(
                spec,
                state="DETACHED",
                pane_id="%7",
                pane_tty="/dev/ttys777",
                server_pid=4099,
                server_pid_fingerprint="server",
            )
            tmux._update_pane_receipt(spec, **pane)
            runtime = self.fixture.runtime(prepared)
            runtime.update(
                {
                    "tui_pid": 4101,
                    "tui_pid_fingerprint": "native",
                    "tui_supervisor_pid": 4100,
                    "tui_supervisor_pid_fingerprint": "supervisor",
                }
            )
            def owned(pid, fingerprint):
                return (pid, fingerprint) in {
                    (4101, "native"),
                    (4100, "supervisor"),
                    (4099, "server"),
                }
            with mock.patch.object(tmux, "process_owned", side_effect=owned):
                self.assertTrue(tmux.verify_runtime(runtime))
            runtime["tui_pid_fingerprint"] = "reused-pid"
            with mock.patch.object(tmux, "process_owned", side_effect=owned):
                self.assertFalse(tmux.verify_runtime(runtime))
        finally:
            owned_socket.close()
            with contextlib.suppress(FileNotFoundError):
                socket_path.unlink()

    def test_stop_updates_summary_after_pane_writes_restore_receipt(self):
        prepared = self.fixture.prepared()
        self.fixture.write_pane_state(prepared)
        runtime = self.fixture.runtime(prepared)
        spec = tmux.read_json(Path(prepared["spec_path"]))
        cleanup = {
            "state": "CLEANED",
            "socket_absent": True,
            "socket_path": prepared["socket_path"],
        }

        def restore_during_shutdown(_spec):
            tmux._update_pane_receipt(spec, state="RESTORED")
            return cleanup

        with (
            mock.patch.object(tmux, "process_owned", return_value=False),
            mock.patch.object(tmux, "cleanup_private_server", side_effect=restore_during_shutdown),
        ):
            stopped = tmux.stop(runtime)
        self.assertEqual(stopped["state"], "STOPPED")
        self.assertEqual(stopped["pane_state"], "RESTORED")

    def test_stop_is_idempotent_for_normal_error_and_cancel_reasons(self):
        for reason in ("normal", "error", "cancel"):
            with self.subTest(reason=reason):
                fixture = Fixture()
                try:
                    prepared = fixture.prepared()
                    receipt, pane = fixture.write_pane_state(prepared)
                    runtime = fixture.runtime(prepared)
                    cleanup = {
                        "state": "CLEANED",
                        "socket_absent": True,
                        "socket_path": prepared["socket_path"],
                        "stale_socket_removed": False,
                        "commands": [],
                    }
                    with (
                        mock.patch.object(
                            tmux,
                            "process_owned",
                            return_value=True,
                        ),
                        mock.patch.object(
                            tmux, "_wait_process_exit", return_value=True
                        ),
                        mock.patch.object(tmux.os, "kill") as kill_mock,
                        mock.patch.object(
                            tmux, "cleanup_private_server", return_value=cleanup
                        ),
                    ):
                        stopped = tmux.stop(runtime, reason=reason)
                    self.assertEqual(stopped["state"], "STOPPED")
                    self.assertEqual(stopped["stop_reason"], reason)
                    self.assertEqual(
                        kill_mock.call_args.args[1], tmux.signal.SIGUSR1
                    )
                finally:
                    fixture.close()

    def test_cleanup_failure_fails_closed_without_release(self):
        prepared = self.fixture.prepared()
        self.fixture.write_pane_state(prepared)
        runtime = self.fixture.runtime(prepared)
        with (
            mock.patch.object(tmux, "process_owned", return_value=False),
            mock.patch.object(
                tmux,
                "cleanup_private_server",
                return_value={
                    "state": "FAILED",
                    "socket_path": prepared["socket_path"],
                    "socket_absent": False,
                },
            ),
        ):
            with self.assertRaisesRegex(tmux.TmuxError, "TMUX_CLEANUP_FAILED"):
                tmux.stop(runtime, reason="cancel")
        self.assertNotIn("completion_status", runtime)

    def test_restart_cleans_old_generation_then_prepares_new_identity(self):
        prepared = self.fixture.prepared()
        self.fixture.write_pane_state(prepared)
        runtime = self.fixture.runtime(prepared)
        next_receipt = self.fixture.task_dir / "tui-terminal-test02.json"
        with (
            mock.patch.object(tmux, "process_owned", return_value=False),
            mock.patch.object(
                tmux,
                "cleanup_private_server",
                return_value={
                    "state": "CLEANED",
                    "socket_absent": True,
                    "socket_path": prepared["socket_path"],
                    "stale_socket_removed": False,
                    "commands": [],
                },
            ),
            mock.patch.object(
                tmux, "resolve_binary", return_value=self.fixture.binary_receipt()
            ),
        ):
            result = tmux.restart(
                runtime,
                self.fixture.task,
                next_receipt,
                self.fixture.native_command(),
            )
        self.assertEqual(result["previous"]["state"], "STOPPED")
        self.assertNotEqual(result["previous"]["transport_id"], result["next"]["id"])
        self.assertNotEqual(
            result["previous"]["socket_path"], result["next"]["socket_path"]
        )
        self.assertTrue(Path(result["next"]["spec_path"]).is_file())

    def test_process_exit_receipt_distinguishes_owned_exit_from_probe_failure(self):
        prepared = self.fixture.prepared()
        self.fixture.write_pane_state(prepared)
        runtime = self.fixture.runtime(prepared)
        with mock.patch.object(
            tmux, "observe_process", return_value=("different", True)
        ):
            exited = tmux.process_exit_receipt(runtime)
        self.assertTrue(exited["stopped"])
        self.assertTrue(exited["probe_complete"])
        with mock.patch.object(tmux, "observe_process", return_value=(None, False)):
            unknown = tmux.process_exit_receipt(runtime)
        self.assertFalse(unknown["stopped"])
        self.assertFalse(unknown["probe_complete"])

    def test_pane_wrapper_records_native_pid_and_exit_code(self):
        prepared = self.fixture.prepared()
        with (
            mock.patch.dict(os.environ, {"TMUX_PANE": "%19"}, clear=False),
            mock.patch.object(tmux.os, "isatty", return_value=True),
            mock.patch.object(tmux.os, "ttyname", return_value="/dev/ttys019"),
            mock.patch.object(
                tmux, "process_fingerprint", side_effect=lambda pid: f"fp-{pid}"
            ),
        ):
            code = tmux._pane(
                Path(prepared["spec_path"]),
                popen=lambda *args, **kwargs: subprocess.Popen(
                    [sys.executable, "-c", "raise SystemExit(7)"]
                ),
            )
        receipt = tmux.read_json(Path(prepared["pane_receipt"]))
        self.assertEqual(code, 7)
        self.assertEqual(receipt["state"], "RESTORED")
        self.assertEqual(receipt["exit_code"], 7)
        self.assertEqual(receipt["pane_id"], "%19")
        self.assertEqual(receipt["pane_tty"], "/dev/ttys019")
        self.assertIsInstance(receipt["tui_pid"], int)
        self.assertIsInstance(receipt["pane_supervisor_pid"], int)

    def test_invalid_opt_in_and_relative_socket_fail_closed(self):
        self.fixture.task.data = {"tui_transport": {"mode": "tmux", "enabled": "yes"}}
        with self.assertRaisesRegex(tmux.TmuxError, "TMUX_OPT_IN_INVALID"):
            tmux.transport_enabled(self.fixture.task)
        with self.assertRaisesRegex(tmux.TmuxError, "TMUX_ARGUMENT_UNSAFE"):
            tmux.tmux_argv(Path("tmux"), Path("default"), "list-sessions")

    def test_connected_clients_require_exact_private_session(self):
        prepared = self.fixture.prepared()
        self.fixture.write_pane_state(prepared)
        runtime = self.fixture.runtime(prepared)
        completed = subprocess.CompletedProcess(
            [],
            0,
            f"/dev/ttys031|7001|{prepared['session_name']}\n",
            "",
        )
        with mock.patch.object(tmux, "_run", return_value=completed):
            clients = tmux.connected_clients(runtime)
        self.assertEqual(
            clients,
            [
                {
                    "tty": "/dev/ttys031",
                    "pid": 7001,
                    "session": prepared["session_name"],
                }
            ],
        )
        completed.stdout = "/dev/ttys031|7001|another-session\n"
        with mock.patch.object(tmux, "_run", return_value=completed):
            with self.assertRaisesRegex(tmux.TmuxError, "TMUX_CLIENT_IDENTITY"):
                tmux.connected_clients(runtime)

    def test_open_tui_reattaches_existing_pane_to_new_terminal_receipt(self):
        prepared = self.fixture.prepared()
        self.fixture.write_pane_state(prepared)
        runtime = self.fixture.runtime(prepared)
        runtime.update(
            {
                "pid": 9001,
                "pid_fingerprint": "server",
                "thread_id": self.fixture.thread_id,
                "tui_pid": 4101,
                "tui_pid_fingerprint": "native",
                "tui_supervisor_pid": 4100,
                "tui_supervisor_pid_fingerprint": "pane-supervisor",
                "status": "TUI_PRESENT",
            }
        )
        completed = subprocess.CompletedProcess(
            [], 0, "55|/dev/ttys099\n", ""
        )
        with (
            mock.patch.object(dr, "_assert_worker_can_run"),
            mock.patch.object(dr, "verify_tui_exact", return_value=True),
            mock.patch.object(dr, "codex_binary", return_value=str(self.fixture.codex)),
            mock.patch.object(
                dr, "_open_background_terminal", return_value=completed
            ) as opened,
            mock.patch.object(dr, "_refresh_tui_processes"),
            mock.patch.object(dr, "_tty_process_records", return_value=([], True)),
            mock.patch.object(
                dr,
                "_capture_tmux_terminal_binding",
                return_value={"schema_version": 1, "state": "CAPTURED"},
            ),
            mock.patch.object(
                tmux,
                "connected_clients",
                return_value=[{"tty": "/dev/ttys099", "pid": 7002, "session": "s"}],
            ),
            mock.patch.object(
                dr.time, "monotonic", side_effect=[0, 0, 0, 1, 1]
            ),
        ):
            result = dr.open_tui(
                self.fixture.task,
                self.fixture.worker_home,
                self.fixture.server_socket,
                self.fixture.thread_id,
                runtime,
                reason="tmux_reattach",
            )
        self.assertEqual(result["tui_pid"], 4101)
        self.assertEqual(
            result["tmux_transport"]["spec_path"], prepared["spec_path"]
        )
        self.assertNotEqual(
            result["tui_terminal_receipt"], prepared["terminal_receipt"]
        )
        self.assertTrue(result["tui_launch"]["transport_reused"])
        self.assertEqual(
            result["tui_terminal_binding"],
            {"schema_version": 1, "state": "CAPTURED"},
        )
        self.assertIn(prepared["spec_path"], opened.call_args.args[2])

    def test_open_tui_captures_exact_sidecar_wrapper_and_client_before_ready(self):
        prepared = self.fixture.prepared()
        self.fixture.write_pane_state(prepared)
        runtime = self.fixture.runtime(prepared)
        runtime.update(
            {
                "pid": 9001,
                "pid_fingerprint": "server",
                "thread_id": self.fixture.thread_id,
                "tui_pid": 4101,
                "tui_pid_fingerprint": "native",
                "tui_supervisor_pid": 4100,
                "tui_supervisor_pid_fingerprint": "pane-supervisor",
                "status": "TUI_PRESENT",
            }
        )
        completed = subprocess.CompletedProcess(
            [], 0, "55|/dev/ttys099\n", ""
        )
        outer_pid = 7001
        attach_helper_pid = 7002
        client_pid = 7003

        def open_terminal(_script, receipt, _launch, _title):
            receipt.write_text(
                json.dumps(
                    {
                        "pid": outer_pid,
                        "tui_pid": attach_helper_pid,
                        "tty": "/dev/ttys099",
                        "state": "RUNNING",
                    }
                ),
                encoding="utf-8",
            )
            return completed

        def process_record(pid):
            title = runtime["tui_title"]
            terminal_receipt = runtime["tui_terminal_receipt"]
            tmux_script = REPO_ROOT / "scripts/devroom_tmux.py"
            spec = tmux.read_json(Path(prepared["spec_path"]))
            if pid == outer_pid:
                command = (
                    f"{sys.executable} {REPO_ROOT / 'scripts/devroom_tui.py'} "
                    f"devroom-tui-title-restore {title} {terminal_receipt} "
                    f"{sys.executable} {tmux_script} attach {prepared['spec_path']}"
                )
                return {
                    "pid": pid,
                    "ppid": 6999,
                    "tty": "/dev/ttys099",
                    "fingerprint": f"Thu Dec 11 00:00:00 2026 {command}",
                }
            if pid == attach_helper_pid:
                command = (
                    f"{sys.executable} {tmux_script} attach {prepared['spec_path']}"
                )
                return {
                    "pid": pid,
                    "ppid": outer_pid,
                    "tty": "/dev/ttys006",
                    "fingerprint": f"Thu Dec 11 00:00:00 2026 {command}",
                }
            if pid == client_pid:
                command = " ".join(
                    tmux.tmux_argv(
                        Path(spec["tmux_binary"]["path"]),
                        Path(spec["socket_path"]),
                        "attach-session",
                        "-t",
                        f"={spec['session_name']}",
                    )
                )
                return {
                    "pid": pid,
                    "ppid": attach_helper_pid,
                    "tty": "/dev/ttys006",
                    "fingerprint": f"Thu Dec 11 00:00:00 2026 {command}",
                }
            return None

        with (
            mock.patch.object(dr, "_assert_worker_can_run"),
            mock.patch.object(dr, "verify_tui_exact", return_value=True),
            mock.patch.object(dr, "codex_binary", return_value=str(self.fixture.codex)),
            mock.patch.object(
                dr,
                "_open_background_terminal",
                side_effect=open_terminal,
            ),
            mock.patch.object(dr, "_refresh_tui_processes"),
            mock.patch.object(dr, "_tty_process_records", return_value=([], True)),
            mock.patch.object(
                dr,
                "_process_record_with_parent",
                side_effect=process_record,
            ),
            mock.patch.object(
                tmux,
                "connected_clients",
                return_value=[
                    {
                        "tty": "/dev/ttys006",
                        "pid": client_pid,
                        "session": prepared["session_name"],
                    }
                ],
            ),
            mock.patch.object(
                dr.time, "monotonic", side_effect=[0, 0, 0, 1, 1]
            ),
        ):
            result = dr.open_tui(
                self.fixture.task,
                self.fixture.worker_home,
                self.fixture.server_socket,
                self.fixture.thread_id,
                runtime,
                reason="tmux_reattach",
            )

        binding = result["tui_terminal_binding"]
        self.assertEqual(result["tui_launch"]["state"], "ATTACHED")
        self.assertEqual(binding["launch_id"], result["tui_launch"]["id"])
        self.assertEqual(binding["window_id"], 55)
        self.assertEqual(binding["tty"], "/dev/ttys099")
        self.assertEqual(binding["receipt"], result["tui_terminal_receipt"])
        self.assertEqual(binding["transport_id"], prepared["id"])
        self.assertEqual(binding["spec_path"], prepared["spec_path"])
        self.assertEqual(binding["outer"]["pid"], outer_pid)
        self.assertEqual(binding["outer"]["tty"], "/dev/ttys099")
        self.assertEqual(binding["attach_helper"]["pid"], attach_helper_pid)
        self.assertEqual(binding["attach_helper"]["ppid"], outer_pid)
        self.assertEqual(binding["attach_helper"]["tty"], "/dev/ttys006")
        self.assertEqual(binding["client"]["pid"], client_pid)
        self.assertEqual(binding["client"]["ppid"], attach_helper_pid)
        self.assertEqual(binding["client"]["tty"], "/dev/ttys006")

    def test_open_tui_does_not_mark_ready_without_launch_binding(self):
        prepared = self.fixture.prepared()
        self.fixture.write_pane_state(prepared)
        runtime = self.fixture.runtime(prepared)
        runtime.update(
            {
                "pid": 9001,
                "pid_fingerprint": "server",
                "thread_id": self.fixture.thread_id,
                "tui_pid": 4101,
                "tui_pid_fingerprint": "native",
                "tui_supervisor_pid": 4100,
                "tui_supervisor_pid_fingerprint": "pane-supervisor",
                "status": "TUI_PRESENT",
            }
        )
        completed = subprocess.CompletedProcess(
            [], 0, "55|/dev/ttys099\n", ""
        )

        def open_terminal(_script, receipt, _launch, _title):
            receipt.write_text(
                json.dumps(
                    {
                        "pid": 7001,
                        "tui_pid": 7002,
                        "tty": "/dev/ttys099",
                        "state": "RUNNING",
                    }
                ),
                encoding="utf-8",
            )
            return completed

        with (
            mock.patch.object(dr, "_assert_worker_can_run"),
            mock.patch.object(dr, "verify_tui_exact", return_value=True),
            mock.patch.object(dr, "codex_binary", return_value=str(self.fixture.codex)),
            mock.patch.object(
                dr,
                "_open_background_terminal",
                side_effect=open_terminal,
            ),
            mock.patch.object(dr, "_refresh_tui_processes"),
            mock.patch.object(dr, "_tty_process_records", return_value=([], True)),
            mock.patch.object(
                dr,
                "_capture_tmux_terminal_binding",
                return_value={},
            ),
            mock.patch.object(
                tmux,
                "connected_clients",
                return_value=[
                    {
                        "tty": "/dev/ttys006",
                        "pid": 7002,
                        "session": prepared["session_name"],
                    }
                ],
            ),
            mock.patch.object(dr.time, "sleep"),
            mock.patch.object(
                dr.time,
                "monotonic",
                side_effect=[0, 0, 0, 1, 1, 16],
            ),
        ):
            with self.assertRaisesRegex(
                dr.RoomError,
                "did not remain attached",
            ):
                dr.open_tui(
                    self.fixture.task,
                    self.fixture.worker_home,
                    self.fixture.server_socket,
                    self.fixture.thread_id,
                    runtime,
                    reason="tmux_reattach",
                )

        self.assertEqual(runtime["tui_launch"]["state"], "ATTACH_FAILED")
        self.assertNotIn("tui_terminal_binding", runtime)

    def test_terminal_binding_rejects_wrong_client_ancestry(self):
        runtime, _, _ = self.fixture.restored_tmux_runtime()
        outer = runtime["tui_terminal_binding"]["outer"]
        attach_helper = runtime["tui_terminal_binding"]["attach_helper"]
        client = runtime["tui_terminal_binding"]["client"]
        records = {
            outer["pid"]: {
                "pid": outer["pid"],
                "ppid": 6999,
                "tty": outer["tty"],
                "fingerprint": outer["fingerprint"],
            },
            attach_helper["pid"]: {
                "pid": attach_helper["pid"],
                "ppid": outer["pid"],
                "tty": attach_helper["tty"],
                "fingerprint": attach_helper["fingerprint"],
            },
            client["pid"]: {
                "pid": client["pid"],
                "ppid": 6998,
                "tty": client["tty"],
                "fingerprint": client["fingerprint"],
            },
        }

        with mock.patch.object(
            dr,
            "_process_record_with_parent",
            side_effect=lambda pid: records.get(pid),
        ):
            captured = dr._capture_tmux_terminal_binding(
                runtime,
                clients=[
                    {
                        "tty": client["tty"],
                        "pid": client["pid"],
                        "session": runtime["tmux_transport"]["session_name"],
                    }
                ],
            )

        self.assertEqual(captured, {})

    def test_terminal_binding_rejects_attach_helper_as_tmux_client(self):
        runtime, _, _ = self.fixture.restored_tmux_runtime()
        binding = runtime["tui_terminal_binding"]
        records = {
            binding["outer"]["pid"]: binding["outer"],
            binding["attach_helper"]["pid"]: binding["attach_helper"],
        }

        with mock.patch.object(
            dr,
            "_process_record_with_parent",
            side_effect=lambda pid: records.get(pid),
        ):
            captured = dr._capture_tmux_terminal_binding(
                runtime,
                clients=[
                    {
                        "tty": binding["attach_helper"]["tty"],
                        "pid": binding["attach_helper"]["pid"],
                        "session": runtime["tmux_transport"]["session_name"],
                    }
                ],
            )

        self.assertEqual(captured, {})

    def test_terminal_binding_requires_exact_binary_argv_and_client_pty(self):
        mutations = {
            "argv": {
                "fingerprint": (
                    "Thu Dec 11 00:00:00 2026 /tmp/other-tmux "
                    "-S /tmp/other.sock -f /dev/null "
                    "attach-session -t =other-session"
                )
            },
            "pty": {"tty": "/dev/ttys007"},
        }
        for mutation, change in mutations.items():
            with self.subTest(mutation=mutation):
                fixture = Fixture()
                try:
                    runtime, _, _ = fixture.restored_tmux_runtime()
                    binding = runtime["tui_terminal_binding"]
                    client = {**binding["client"], **change}
                    records = {
                        binding["outer"]["pid"]: binding["outer"],
                        binding["attach_helper"]["pid"]: binding["attach_helper"],
                        binding["client"]["pid"]: client,
                    }
                    with mock.patch.object(
                        dr,
                        "_process_record_with_parent",
                        side_effect=lambda pid: records.get(pid),
                    ):
                        captured = dr._capture_tmux_terminal_binding(
                            runtime,
                            clients=[
                                {
                                    "tty": binding["client"]["tty"],
                                    "pid": binding["client"]["pid"],
                                    "session": runtime["tmux_transport"][
                                        "session_name"
                                    ],
                                }
                            ],
                        )
                    self.assertEqual(captured, {})
                finally:
                    fixture.close()

    def test_terminal_binding_accepts_actual_framework_interpreter_exact_prefix(
        self,
    ):
        if sys.platform != "darwin":
            self.skipTest("libproc framework interpreter identity is macOS-only")
        runtime, _, _ = self.fixture.restored_tmux_runtime()
        binding = runtime["tui_terminal_binding"]
        observed, complete = tmux._observe_process_libproc(os.getpid())
        self.assertTrue(complete)
        self.assertIsInstance(observed, str)
        interpreter_fields = observed.split(maxsplit=1)
        self.assertEqual(len(interpreter_fields), 2)
        framework_interpreter = interpreter_fields[1]
        self.assertTrue(Path(framework_interpreter).is_absolute())
        self.assertNotEqual(framework_interpreter, sys.executable)

        outer_argv = tmux.terminal_attach_command(
            Path(binding["receipt"]),
            runtime["tui_title"],
            Path(binding["spec_path"]),
        )
        attach_helper_argv = outer_argv[5:]
        self.assertEqual(outer_argv[5], sys.executable)

        def framework_argv(argv):
            if not argv or argv[0] != sys.executable:
                return list(argv)
            return [framework_interpreter, *argv[1:]]

        framework_outer_argv = framework_argv(outer_argv)
        self.assertEqual(framework_outer_argv[5], sys.executable)
        outer_command = " ".join(framework_outer_argv)
        attach_helper_command = " ".join(framework_argv(attach_helper_argv))
        outer_fingerprint = f"Thu Dec 11 00:00:00 2026 {outer_command}"
        attach_helper_fingerprint = (
            f"Thu Dec 11 00:00:00 2026 {attach_helper_command}"
        )

        with mock.patch.object(
            dr,
            "_trusted_framework_interpreter",
            return_value=framework_interpreter,
        ):
            self.assertTrue(
                dr._tmux_terminal_commands_match(
                    runtime,
                    outer_fingerprint,
                    attach_helper_fingerprint,
                    binding["client"]["fingerprint"],
                )
            )
            self.assertFalse(
                dr._tmux_terminal_commands_match(
                    runtime,
                    outer_fingerprint,
                    f"{attach_helper_fingerprint} --unexpected",
                    binding["client"]["fingerprint"],
                )
            )
            transformed_nested_operand = list(framework_outer_argv)
            transformed_nested_operand[5] = framework_interpreter
            self.assertFalse(
                dr._tmux_terminal_commands_match(
                    runtime,
                    "Thu Dec 11 00:00:00 2026 "
                    + " ".join(transformed_nested_operand),
                    attach_helper_fingerprint,
                    binding["client"]["fingerprint"],
                )
            )
            unrelated_command = " ".join(
                [
                    "/tmp/untrusted-python",
                    *attach_helper_argv[1:],
                ]
            )
            self.assertFalse(
                dr._tmux_terminal_commands_match(
                    runtime,
                    outer_fingerprint,
                    f"Thu Dec 11 00:00:00 2026 {unrelated_command}",
                    binding["client"]["fingerprint"],
                )
            )

        with mock.patch.object(
            dr, "_trusted_framework_interpreter", return_value=None
        ):
            self.assertFalse(
                dr._tmux_terminal_commands_match(
                    runtime,
                    outer_fingerprint,
                    attach_helper_fingerprint,
                    binding["client"]["fingerprint"],
                )
            )
            self.assertTrue(
                dr._tmux_terminal_commands_match(
                    runtime,
                    binding["outer"]["fingerprint"],
                    binding["attach_helper"]["fingerprint"],
                    binding["client"]["fingerprint"],
                )
            )

    def test_tty_restore_uses_separate_outer_and_tmux_pane_identities(self):
        runtime, _, pane = self.fixture.restored_tmux_runtime()

        receipt = dr._tty_restore_receipt(runtime)

        self.assertEqual(receipt["state"], "RESTORED")
        self.assertEqual(receipt["terminal"]["pid"], 6101)
        self.assertEqual(receipt["terminal"]["attach_helper_pid"], 6102)
        self.assertEqual(receipt["terminal"]["client_pid"], 6103)
        self.assertEqual(receipt["pane"]["tui_pid"], pane["tui_pid"])
        self.assertEqual(
            receipt["pane"]["pane_supervisor_pid"],
            pane["pane_supervisor_pid"],
        )
        self.assertNotEqual(
            receipt["terminal"]["pid"],
            receipt["pane"]["pane_supervisor_pid"],
        )

    def test_expired_tmux_window_requires_complete_pane_and_tty_absence(self):
        runtime, _, pane = self.fixture.restored_tmux_runtime()
        with (
            mock.patch.object(dr, "_tmux_pane_restore_receipt", return_value={
                "state": "RESTORED", "transport_stopped": True, "pane_tty": pane["pane_tty"],
            }),
            mock.patch.object(dr, "_tmux_terminal_restore_receipt", return_value={}),
            mock.patch.object(dr, "_process_exit_receipt", return_value={"stopped": True}),
            mock.patch.object(dr, "_terminal_observation", return_value={"state": "ABSENT"}),
            mock.patch.object(dr, "_tty_has_departed", return_value=True),
            mock.patch.object(dr, "_tty_process_records", return_value=([], True)) as probe,
        ):
            self.assertEqual(dr._tty_restore_receipt(runtime)["state"], "TTY_ABSENT")
            probe.assert_called_once_with(pane["pane_tty"])
            for evidence in (([], False), ([{"pid": 10001}], True)):
                probe.return_value = evidence
                self.assertEqual(dr._tty_restore_receipt(runtime)["state"], "UNPROVEN")
            probe.return_value = ([], True)
            with mock.patch.object(dr, "_terminal_observation", return_value={"state": "UNKNOWN"}):
                self.assertEqual(dr._tty_restore_receipt(runtime)["state"], "UNPROVEN")

    def test_stale_stopped_tmux_summary_reconciles_exact_absent_terminal(self):
        runtime, _, pane = self.fixture.restored_tmux_runtime(
            include_terminal_binding=False,
        )
        descriptor = runtime["tmux_transport"]
        spec = tmux.read_json(Path(descriptor["spec_path"]))
        tmux._update_receipt(
            spec,
            state="STOPPED",
            pane_state="RUNNING",
            cleanup={
                "state": "CLEANED",
                "socket_path": spec["socket_path"],
                "socket_absent": True,
            },
        )
        receipt_path = Path(descriptor["transport_receipt"])
        previous_bytes = receipt_path.read_bytes()
        with (
            mock.patch.object(dr, "_process_exit_receipt", return_value={"stopped": True}),
            mock.patch.object(dr, "_terminal_observation", return_value={"state": "ABSENT"}),
            mock.patch.object(dr, "_tty_has_departed", return_value=True),
            mock.patch.object(dr, "_tty_process_records", return_value=([], True)) as probe,
        ):
            result = dr._tty_restore_receipt(runtime)
            self.assertEqual(result["state"], "TTY_ABSENT")
            self.assertTrue(result["pane"]["requires_terminal_absence"])
            probe.assert_called_once_with(pane["pane_tty"])
        self.assertEqual(receipt_path.read_bytes(), previous_bytes)

    def test_tty_restore_rejects_swapped_outer_client_identity(self):
        runtime, _, _ = self.fixture.restored_tmux_runtime()
        terminal_receipt = Path(runtime["tui_terminal_receipt"])
        receipt = json.loads(terminal_receipt.read_text(encoding="utf-8"))
        receipt["pid"], receipt["tui_pid"] = (
            receipt["tui_pid"],
            receipt["pid"],
        )
        terminal_receipt.write_text(json.dumps(receipt), encoding="utf-8")

        self.assertEqual(dr._tty_restore_receipt(runtime)["state"], "UNPROVEN")

    def test_tty_restore_rejects_sidecar_from_independent_launch(self):
        runtime, _, _ = self.fixture.restored_tmux_runtime()
        independent = (
            self.fixture.task_dir / "tui-terminal-independent.json"
        )
        independent.write_bytes(
            Path(runtime["tui_terminal_receipt"]).read_bytes()
        )
        runtime["tui_terminal_receipt"] = str(independent)
        runtime["tmux_transport"]["terminal_receipt"] = str(independent)

        self.assertEqual(dr._tty_restore_receipt(runtime)["state"], "UNPROVEN")

    def test_tty_restore_rejects_wrong_outer_tty(self):
        runtime, _, _ = self.fixture.restored_tmux_runtime()
        terminal_receipt = Path(runtime["tui_terminal_receipt"])
        receipt = json.loads(terminal_receipt.read_text(encoding="utf-8"))
        receipt["tty"] = "/dev/ttys999"
        terminal_receipt.write_text(json.dumps(receipt), encoding="utf-8")

        self.assertEqual(dr._tty_restore_receipt(runtime)["state"], "UNPROVEN")

    def test_tty_restore_rejects_stale_tmux_spec_digest(self):
        runtime, _, _ = self.fixture.restored_tmux_runtime()
        pane_receipt = Path(runtime["tmux_transport"]["pane_receipt"])
        pane = json.loads(pane_receipt.read_text(encoding="utf-8"))
        pane["spec_sha256"] = "0" * 64
        pane_receipt.write_text(json.dumps(pane), encoding="utf-8")

        self.assertEqual(dr._tty_restore_receipt(runtime)["state"], "UNPROVEN")

    def test_tty_restore_requires_both_terminal_and_pane_restoration(self):
        incomplete = (
            ("terminal", {"terminal_state": "RUNNING"}),
            ("pane", {"pane_state": "RUNNING"}),
        )
        for label, options in incomplete:
            with self.subTest(component=label):
                fixture = Fixture()
                try:
                    runtime, _, _ = fixture.restored_tmux_runtime(**options)
                    self.assertEqual(
                        dr._tty_restore_receipt(runtime)["state"],
                        "UNPROVEN",
                    )
                finally:
                    fixture.close()

    def test_tty_restore_rejects_unbound_existing_outer_receipt(self):
        runtime, _, _ = self.fixture.restored_tmux_runtime(
            include_terminal_binding=False
        )

        self.assertEqual(dr._tty_restore_receipt(runtime)["state"], "UNPROVEN")

    def test_tty_restore_accepts_retained_initial_launch_after_followup(self):
        runtime, _, _ = self.fixture.retained_tmux_runtime()

        receipt = dr._tty_restore_receipt(runtime)

        self.assertEqual(receipt["state"], "RESTORED")

    def test_tty_restore_requires_a_contiguous_retained_attempt_chain(self):
        runtime, _, _ = self.fixture.retained_tmux_runtime()
        archive = self.fixture.task_dir / "attempts" / "2"
        archive.mkdir()
        (archive / "task.json").write_text(
            json.dumps({"task_id": self.fixture.task.task_id, "attempt": 2}),
            encoding="utf-8",
        )
        (archive / "runtime.json").write_text(
            json.dumps(runtime),
            encoding="utf-8",
        )
        runtime["attempt_history"].append(
            {
                "attempt": 2,
                "thread_id": self.fixture.thread_id,
                "turn_id": "turn-followup",
                "status": "completed",
                "archived_task": str(archive / "task.json"),
            }
        )
        runtime.update({"attempt": 3, "previous_attempt": 2})

        self.assertEqual(dr._tty_restore_receipt(runtime)["state"], "RESTORED")

        runtime["attempt_history"].pop(0)
        self.assertEqual(dr._tty_restore_receipt(runtime)["state"], "UNPROVEN")

    def test_tty_restore_rejects_missing_retained_attempt_archive(self):
        runtime, _, _ = self.fixture.retained_tmux_runtime()
        archived = Path(runtime["attempt_history"][0]["archived_task"])
        archived.unlink()
        archived.with_name("runtime.json").unlink()

        self.assertEqual(dr._tty_restore_receipt(runtime)["state"], "UNPROVEN")

    def test_tty_restore_rejects_spoofed_retained_thread_chain(self):
        runtime, _, _ = self.fixture.retained_tmux_runtime()
        runtime["attempt_history"][0]["thread_id"] = "thread-forged"

        self.assertEqual(dr._tty_restore_receipt(runtime)["state"], "UNPROVEN")

    def test_tty_restore_rejects_spoofed_archived_runtime(self):
        runtime, _, _ = self.fixture.retained_tmux_runtime()
        archive_runtime = (
            Path(runtime["attempt_history"][0]["archived_task"]).with_name(
                "runtime.json"
            )
        )
        archived = json.loads(archive_runtime.read_text(encoding="utf-8"))
        archived["thread_id"] = "thread-forged"
        archive_runtime.write_text(json.dumps(archived), encoding="utf-8")

        self.assertEqual(dr._tty_restore_receipt(runtime)["state"], "UNPROVEN")

    def test_cancel_like_owned_app_server_remains_stop_pending(self):
        runtime, _, _ = self.fixture.restored_tmux_runtime()
        runtime.update(
            {
                "pid": 9001,
                "pid_fingerprint": "Thu Dec 11 00:00:00 2026 app-server",
            }
        )

        def observe_controller(pid, _fingerprint):
            if pid == runtime["pid"]:
                return {
                    "pid": pid,
                    "fingerprint": runtime["pid_fingerprint"],
                }, True
            return None, True

        with (
            mock.patch.object(
                dr, "_observe_process", side_effect=observe_controller
            ),
            mock.patch.object(
                tmux, "observe_process", return_value=(None, True)
            ),
        ):
            receipt = dr._process_exit_receipt(runtime)

        self.assertFalse(receipt["probe_complete"] and receipt["stopped"])
        server = next(
            process
            for process in receipt["processes"]
            if process["process"] == "server"
        )
        self.assertEqual(server["recorded_pid"], runtime["pid"])
        self.assertEqual(server["state"], "OWNED")
        self.assertTrue(server["probe_complete"])


class LivePinnedTmuxTests(unittest.TestCase):
    """Optional real-transport smoke; acceptance remains deterministic offline."""

    @classmethod
    def setUpClass(cls):
        binary = os.environ.get("DEVROOM_TMUX_LIVE_BINARY")
        if not binary:
            raise unittest.SkipTest(
                "set DEVROOM_TMUX_LIVE_BINARY to the checksum-pinned tmux 3.6a"
            )
        cls.binary = Path(binary).resolve()
        if not cls.binary.is_file() or hashlib.sha256(
            cls.binary.read_bytes()
        ).hexdigest() != tmux.OFFICIAL_BINARY_SHA256:
            raise unittest.SkipTest("live binary does not match the official pin")
        _, probe_complete = tmux.observe_process(os.getpid())
        if not probe_complete:
            raise unittest.SkipTest(
                "process ownership probes are unavailable in this sandbox"
            )

    def setUp(self):
        self.fixture = Fixture()

    def tearDown(self):
        self.fixture.close()

    def _spawn_attach(self, spec_path):
        pid, fd = pty.fork()
        if pid == 0:
            try:
                os.execve(
                    sys.executable,
                    [
                        sys.executable,
                        str(REPO_ROOT / "scripts/devroom_tmux.py"),
                        "attach",
                        str(spec_path),
                    ],
                    os.environ.copy(),
                )
            except BaseException:
                os._exit(127)
        os.set_blocking(fd, False)
        return pid, fd

    def _drain(self, fd):
        output = bytearray()
        while True:
            try:
                if not select.select([fd], [], [], 0)[0]:
                    return bytes(output)
                chunk = os.read(fd, 65536)
            except OSError as exc:
                if exc.errno == errno.EIO:
                    return bytes(output)
                raise
            if not chunk:
                return bytes(output)
            output.extend(chunk)

    def _wait(self, predicate, timeout=8):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            value = predicate()
            if value:
                return value
            time.sleep(0.05)
        self.fail("timed out waiting for live tmux state")

    def _wait_child(self, pid, fd):
        output = bytearray()
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            output.extend(self._drain(fd))
            waited, status = os.waitpid(pid, os.WNOHANG)
            if waited == pid:
                os.close(fd)
                return os.waitstatus_to_exitcode(status), bytes(output)
            time.sleep(0.05)
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        os.close(fd)
        self.fail("live attach client did not exit")

    def _client_identity(self, spec):
        completed = subprocess.run(
            [
                str(self.binary),
                "-S",
                spec["socket_path"],
                "-f",
                "/dev/null",
                "list-clients",
                "-F",
                "#{client_tty}|#{client_pid}",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5,
            check=False,
        )
        if completed.returncode != 0 or not completed.stdout.strip():
            return None
        tty, pid = completed.stdout.strip().split("|", 1)
        return {"tty": tty, "pid": int(pid)}

    def test_real_private_tmux_keeps_exact_pane_across_detach_and_client_loss(self):
        ready = self.fixture.root / "native.ready"
        release = self.fixture.root / "native.release"
        child_code = (
            "from pathlib import Path; import sys, time;"
            "Path(sys.argv[1]).write_text('ready');"
            "\nwhile not Path(sys.argv[2]).exists(): time.sleep(0.05)\n"
            "raise SystemExit(17)"
        )
        prepared = tmux.prepare_launch(
            self.fixture.task,
            self.fixture.terminal_receipt,
            [sys.executable, "-c", child_code, str(ready), str(release)],
            binary_resolver=lambda *_: {
                "path": str(self.binary),
                "sha256": tmux.OFFICIAL_BINARY_SHA256,
                "version": tmux.EXPECTED_VERSION,
                "source": tmux.OFFICIAL_SOURCE,
                "archive_sha256": tmux.OFFICIAL_ARCHIVE_SHA256,
            },
        )
        spec = tmux.read_json(Path(prepared["spec_path"]))
        viewers = []
        try:
            first_pid, first_fd = self._spawn_attach(prepared["spec_path"])
            viewers.append((first_pid, first_fd))
            def live_state():
                if not (
                    Path(prepared["transport_receipt"]).is_file()
                    and Path(prepared["pane_receipt"]).is_file()
                ):
                    return None
                transport = tmux.read_json(Path(prepared["transport_receipt"]))
                pane = tmux.read_json(Path(prepared["pane_receipt"]))
                if transport.get("state") != "ATTACHED" or pane.get("state") != "RUNNING":
                    return None
                return {**transport, "pane_receipt": pane}
            try:
                receipt = self._wait(live_state)
            except AssertionError:
                output = self._drain(first_fd)
                states = {
                    name: (
                        tmux.read_json(Path(prepared[name]))
                        if Path(prepared[name]).is_file()
                        else "MISSING"
                    )
                    for name in ("transport_receipt", "pane_receipt")
                }
                self.fail(
                    f"attach did not become ready: {states!r}; "
                    f"output={output[-2000:]!r}"
                )
            first_client = self._wait(lambda: self._client_identity(spec))
            pane_one = receipt["pane_receipt"]
            detached = subprocess.run(
                [
                    str(self.binary),
                    "-S",
                    prepared["socket_path"],
                    "-f",
                    "/dev/null",
                    "detach-client",
                    "-s",
                    first_client["tty"],
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(detached.returncode, 0, detached.stderr)
            first_code, _ = self._wait_child(first_pid, first_fd)
            viewers.pop(0)
            self.assertEqual(first_code, 0)
            self.assertTrue(ready.is_file())

            second_pid, second_fd = self._spawn_attach(prepared["spec_path"])
            viewers.append((second_pid, second_fd))
            second_client = self._wait(lambda: self._client_identity(spec))
            self.assertNotEqual(first_client["pid"], second_client["pid"])
            second_receipt = tmux.read_json(Path(prepared["transport_receipt"]))
            self.assertEqual(second_receipt["pane_id"], pane_one["pane_id"])
            self.assertEqual(second_receipt["pane_pid"], receipt["pane_pid"])
            self.assertEqual(second_receipt["server_pid"], receipt["server_pid"])
            os.kill(second_pid, signal.SIGKILL)
            _, status = os.waitpid(second_pid, 0)
            os.close(second_fd)
            viewers.pop(0)
            self.assertTrue(os.WIFSIGNALED(status))

            third_pid, third_fd = self._spawn_attach(prepared["spec_path"])
            viewers.append((third_pid, third_fd))
            third_client = self._wait(lambda: self._client_identity(spec))
            self.assertNotEqual(second_client["pid"], third_client["pid"])
            self.assertEqual(tmux._identity(self.binary, spec, os.environ.copy(), self.fixture.root)["pane_id"], pane_one["pane_id"])

            release.write_text("release", encoding="utf-8")
            final = self._wait(
                lambda: (
                    tmux.read_json(Path(prepared["pane_receipt"]))
                    if Path(prepared["pane_receipt"]).is_file()
                    and tmux.read_json(Path(prepared["pane_receipt"])).get("state")
                    == "RESTORED"
                    else None
                )
            )
            self.assertEqual(final["exit_code"], 17)
            cleanup = tmux.cleanup_private_server(spec)
            self.assertTrue(cleanup["socket_absent"], cleanup)
        finally:
            for pid, fd in viewers:
                with contextlib.suppress(OSError):
                    os.kill(pid, signal.SIGKILL)
                with contextlib.suppress(ChildProcessError, OSError):
                    os.waitpid(pid, 0)
                with contextlib.suppress(OSError):
                    os.close(fd)
            with contextlib.suppress(tmux.TmuxError, OSError):
                tmux.cleanup_private_server(spec)


if __name__ == "__main__":
    unittest.main()
