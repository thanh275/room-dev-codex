from __future__ import annotations

import copy
import contextlib
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import devroom as dr  # noqa: E402
from devroom_admission import AdmissionStore  # noqa: E402


class ControllerFixture:
    def __init__(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "room"
        self.root.mkdir()
        (self.root / "config").mkdir()
        (self.root / "config/model-catalog").mkdir()
        (self.root / "config/templates").mkdir(parents=True)
        (self.root / "scripts").mkdir()
        shutil.copy2(
            REPO_ROOT / "scripts/deepseek_credential.py",
            self.root / "scripts/deepseek_credential.py",
        )
        shutil.copy2(
            REPO_ROOT / "scripts/devroom_close_terminal.applescript",
            self.root / "scripts/devroom_close_terminal.applescript",
        )
        self.key_text = (
            "sk-synthetic-controller-alpha-4f7d2c\n"
            "sk-synthetic-controller-beta-91a0e5\n"
        )
        self.write_keys(self.key_text)
        self.write_room()
        self.write_catalog()
        self.write_template()

    def write_room(self, *, legacy_ids=None, provider_capacity=None):
        if provider_capacity is None:
            provider_capacity = {"deepseek": 1}
        (self.root / "config/room.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "workers": {
                        "runtime": "native_codex_cli",
                        "provider": "deepseek",
                        "wire_api": "responses",
                        "v3": {
                            "schema_version": 1,
                            "mode": "admission",
                            "provider_capacity": provider_capacity,
                            "legacy_event_wait": {
                                "enabled": bool(legacy_ids),
                                "task_ids": list(legacy_ids or []),
                            },
                        },
                    },
                }
            )
            + "\n",
            encoding="utf-8",
        )

    def write_catalog(self):
        (self.root / "config/model-catalog/deepseek.json").write_text(
            json.dumps(
                {
                    "models": [
                        {
                            "slug": "deepseek-flash",
                            "context_window": 100_000,
                            "max_context_window": 100_000,
                            "max_output_tokens": 16_000,
                            "effective_context_window_percent": 90,
                        }
                    ]
                }
            )
            + "\n",
            encoding="utf-8",
        )

    def write_template(self):
        (self.root / "config/templates/worker.toml").write_text(
            """
model = "placeholder"
model_provider = "deepseek"
model_catalog_json = "__ABS_MODEL_CATALOG__"
approval_policy = "on-request"
sandbox_mode = "workspace-write"
web_search = "enabled"

[sandbox_workspace_write]
network_access = true

[model_providers.deepseek]
name = "DeepSeek"
base_url = "https://api.deepseek.com/"
wire_api = "responses"

[model_providers.deepseek.auth]
command = "__ABS_PYTHON3__"
args = ["__ABS_ROOT__/scripts/deepseek_credential.py", "--slot", "1"]
timeout_ms = 5000
refresh_interval_ms = 0
""".strip()
            + "\n",
            encoding="utf-8",
        )

    def write_keys(self, text):
        key_path = self.root / "key.txt"
        key_path.write_text(text, encoding="utf-8")
        key_path.chmod(0o600)

    def task(
        self,
        task_id,
        *,
        dependencies=None,
        slot=1,
        controller_mode=None,
        shared_resources=None,
        continuation=None,
        lab_requirement=None,
        cleanup=True,
    ):
        cwd = self.root / "work" / task_id
        (cwd / "src" / task_id).mkdir(parents=True)
        task_dir = self.root / "tasks" / task_id
        evidence_dir = task_dir / "evidence"
        evidence_dir.mkdir(parents=True)
        scratch = task_dir / "scratch"
        scratch.mkdir()
        (scratch / "owned.txt").write_text("task-owned scratch\n", encoding="utf-8")
        data = {
            "schema_version": 1,
            "task_id": task_id,
            "attempt": 1,
            "project_id": "PROJECT",
            "role": "builder",
            "objective": "offline integration fixture",
            "cwd": str(cwd),
            "worktree": str(cwd),
            "read_paths": [f"src/{task_id}/"],
            "write_paths": [f"src/{task_id}/", f"tasks/{task_id}/"],
            "do_not_read": ["key.txt", "**/auth.json"],
            "dependencies": list(dependencies or []),
            "shared_resources": list(shared_resources or []),
            "tools": {"cli": [], "mcp": [], "skills": []},
            "acceptance": [
                {
                    "id": "CHECK-1",
                    "requirement": "fixture command",
                    "command_argv": [sys.executable, "-c", "pass"],
                    "cwd": str(cwd),
                }
            ],
            "worker": {
                "model": "deepseek-flash",
                "credential_slot": slot,
            },
            "result_path": str(task_dir / "result.json"),
            "output_dirs": [str(task_dir)],
            "report_limit": "short",
            "next_action": "BOSS reviews",
        }
        if cleanup:
            data["cleanup"] = [
                {
                    "path": str(scratch),
                    "artifact_id": "task-scratch",
                    "recursive": True,
                }
            ]
        if continuation:
            data["continuation"] = continuation
        if lab_requirement:
            data["lab"] = lab_requirement
        if shared_resources:
            data["shared_resources"] = shared_resources
        if controller_mode:
            data["controller"] = {"mode": controller_mode}
        task_path = task_dir / "task.json"
        dr.atomic_write_json(task_path, data)
        return task_path

    def write_lab_inventory(self):
        (self.root / "lab-inventory.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "environments": [
                        {
                            "id": "fixture-lab-arm64",
                            "name": "Fixture Lab",
                            "platform": "macos",
                            "arch": "arm64",
                            "status": "AVAILABLE_VERIFIED",
                            "capabilities": ["build", "test"],
                            "priority": 1,
                            "tools": {"python": "/fixture/python"},
                            "lifecycle": {"start": "fixture", "shutdown": "fixture"},
                        }
                    ],
                    "reservations": [],
                }
            )
            + "\n",
            encoding="utf-8",
        )

    def write_valid_result(self, task_path):
        task = dr.load_task(task_path, root=self.root)
        evidence = task.task_dir / "evidence/check.log"
        evidence.write_text("fixture: PASS\n", encoding="utf-8")
        changed = task.cwd / f"src/{task.task_id}/result.py"
        changed.write_text("VALUE = 1\n", encoding="utf-8")
        result = {
            "schema_version": 1,
            "task_id": task.task_id,
            "attempt": task.attempt,
            "status": "READY_FOR_REVIEW",
            "summary": "fixture complete",
            "changed_files": [str(changed)],
            "commit": None,
            "tests": [
                {
                    "check_id": "CHECK-1",
                    "command_argv": task.acceptance[0]["command_argv"],
                    "exit_code": 0,
                    "status": "PASS",
                    "evidence_path": str(evidence),
                }
            ],
            "tools_used": ["python"],
            "remaining_issues": [],
            "next_action": "BOSS reviews",
        }
        dr.atomic_write_json(task.result_path, result)
        return task, result

    def close(self):
        self.temp.cleanup()


def bridge_mocks(root):
    stack = contextlib.ExitStack()

    def owned(pid, fingerprint):
        return (
            isinstance(pid, int)
            and pid > 1
            and isinstance(fingerprint, str)
            and bool(fingerprint)
        )

    def worker_home(task, template=None, root_override=None, credential_key_id=None):
        path = root / "worker-homes" / task.worker_id
        path.mkdir(parents=True, exist_ok=True)
        return path

    def start_server(task, _worker_home):
        number = sum(task.task_id.encode("utf-8")) + task.attempt
        return {
            "pid": 50_000 + number,
            "pid_fingerprint": f"server-{task.task_id}",
            "socket": str(root / f"{task.task_id}.sock"),
            "socket_client": str(root / f"{task.task_id}.sock"),
        }

    @contextlib.contextmanager
    def connected(_task, _runtime, **_kwargs):
        yield object()

    def thread_start(_ws, task):
        return {
            "thread": {"id": f"thread-{task.task_id}"},
            "model": task.model,
            "modelProvider": "deepseek",
            "runtimeWorkspaceRoots": [str(task.cwd)],
        }

    def open_tui(task, _home, _socket, _thread, _runtime):
        return {
            "window_id": 7000 + sum(task.task_id.encode("utf-8")),
            "tty": f"ttys{700 + sum(task.task_id.encode('utf-8')) % 100:03d}",
            "tui_title": f"fixture {task.task_id}",
            "tui_pid": 60_000 + sum(task.task_id.encode("utf-8")),
            "tui_pid_fingerprint": f"tui-{task.task_id}",
        }

    def turn_start(_ws, thread_id, _prompt, **kwargs):
        return {"id": f"turn-{thread_id}"}

    stack.enter_context(mock.patch.object(dr, "materialize_worker_home", side_effect=worker_home))
    stack.enter_context(mock.patch.object(dr, "strict_config_preflight"))
    stack.enter_context(mock.patch.object(dr, "start_server", side_effect=start_server))
    stack.enter_context(mock.patch.object(dr, "_connect_session", connected))
    stack.enter_context(mock.patch.object(dr, "thread_start", side_effect=thread_start))
    stack.enter_context(mock.patch.object(dr, "thread_inject_initialization"))
    stack.enter_context(mock.patch.object(dr, "open_tui", side_effect=open_tui))
    stack.enter_context(mock.patch.object(dr, "thread_read", return_value={}))
    stack.enter_context(mock.patch.object(dr, "turn_start", side_effect=turn_start))
    stack.enter_context(mock.patch.object(dr, "process_is_owned", side_effect=owned))
    stack.enter_context(mock.patch.object(dr, "_process_fingerprint", return_value="owned"))
    return stack


class V3ControllerIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.fixture = ControllerFixture()
        self.addCleanup(self.fixture.close)
        self.root_patch = mock.patch.object(dr, "ROOT", self.fixture.root)
        self.root_patch.start()
        self.addCleanup(self.root_patch.stop)
        self.enterContext(
            mock.patch.object(
                AdmissionStore,
                "_resource_snapshot",
                return_value={
                    "cpu_count": 8.0,
                    "cpu_available": 8.0,
                    "memory_total_mb": 32_768.0,
                    "memory_available_mb": 24_576.0,
                    "memory_pressure": 0.25,
                    "disk_free_mb": 65_536.0,
                },
            )
        )

    @staticmethod
    def close_exact(_task, runtime, _checkpoint, _durability):
        runtime["terminal_close"] = {"state": "CLOSED", "executed": True}
        return runtime["terminal_close"]

    def test_undeclared_packet_is_never_started_by_drain(self):
        draft = self.fixture.task("DRAFT-NOT-ADMITTED")
        task = dr.load_task(draft, root=self.fixture.root)
        with mock.patch.object(
            dr,
            "dispatch_batch",
            side_effect=AssertionError("draft packet must not dispatch"),
        ):
            result = dr.drain_admission(root=self.fixture.root)
        self.assertEqual(result["results"], [])
        self.assertEqual(result["skipped"], [])
        self.assertFalse(dr.runtime_path(task).exists())

    def test_drain_rejects_changed_registered_scope(self):
        task_path = self.fixture.task("TASK-CHANGED")
        task = dr.load_task(task_path, root=self.fixture.root)
        AdmissionStore(self.fixture.root).register_task(
            dr._admission_task_record(task)
        )
        changed = copy.deepcopy(task.data)
        changed["write_paths"].append("src/unapproved/")
        dr.atomic_write_json(task_path, changed)
        with mock.patch.object(
            dr,
            "_dispatch_claimed_task",
            side_effect=AssertionError("changed scope must not dispatch"),
        ):
            result = dr.drain_admission(
                root=self.fixture.root,
                task_ids=[task.task_id],
            )
        self.assertEqual(result["results"], [])
        self.assertIn("write_scopes", result["skipped"][0]["reason"])
        self.assertFalse(dr.runtime_path(task).exists())

    def test_scoped_drain_uses_registered_ids_and_is_restart_idempotent(self):
        first = dr.load_task(self.fixture.task("TASK-A"), root=self.fixture.root)
        second = dr.load_task(self.fixture.task("TASK-B"), root=self.fixture.root)
        store = AdmissionStore(self.fixture.root)
        store.register_tasks(
            [dr._admission_task_record(first), dr._admission_task_record(second)]
        )
        active = store.try_acquire(
            first.task_id,
            keys=dr._admission_keys(self.fixture.root),
            owner="fixture-active",
        )
        self.assertIsNotNone(active)

        with bridge_mocks(self.fixture.root), mock.patch.object(
            dr, "turn_start", wraps=dr.turn_start
        ) as turn_mock:
            started = dr.drain_admission(
                root=self.fixture.root,
                task_ids=[second.task_id],
            )
            repeated = dr.drain_admission(
                root=self.fixture.root,
                task_ids=[second.task_id],
            )
            restarted = dr.drain_admission(
                root=self.fixture.root,
                task_ids=[second.task_id],
            )

        self.assertEqual(turn_mock.call_count, 1)
        self.assertEqual(started["results"][0]["task_id"], second.task_id)
        self.assertEqual(started["results"][0]["status"], "ACK")
        self.assertEqual(repeated["results"], [])
        self.assertEqual(restarted["results"], [])
        self.assertFalse(dr.runtime_path(first).exists())
        self.assertEqual(dr.load_runtime(second)["status"], "ACK")

    def test_watch_passes_scoped_task_ids_to_drain(self):
        calls = []

        def fake_drain(**kwargs):
            calls.append(kwargs)
            return {"results": []}

        with (
            mock.patch.object(dr, "drain_admission", side_effect=fake_drain),
            mock.patch.object(dr, "_active_task_ids", return_value=[]),
        ):
            dr.watch_room(timeout=0.01, task_ids=["TASK-SCOPED"], root=self.fixture.root)
        self.assertTrue(calls)
        self.assertTrue(
            all(call.get("task_ids") == ["TASK-SCOPED"] for call in calls)
        )

    def test_dispatch_batch_is_key_bounded_and_does_not_duplicate_turns(self):
        self.fixture.write_keys(self.fixture.key_text.splitlines()[0] + "\n")
        first = self.fixture.task("TASK-A")
        second = self.fixture.task("TASK-B")
        with bridge_mocks(self.fixture.root), mock.patch.object(
            dr, "turn_start", wraps=dr.turn_start
        ) as turn_mock:
            result = dr.dispatch_batch([first, second])

        statuses = sorted(item["status"] for item in result["results"])
        self.assertEqual(statuses, ["ACK", "QUEUED"])
        self.assertEqual(turn_mock.call_count, 1)
        queue = AdmissionStore(self.fixture.root).read_queue()
        active = [
            item
            for item in queue["reservations"].values()
            if item["state"] in {"reserved", "launched"}
        ]
        self.assertEqual(len(active), 1)
        active_runtime = next(
            dr.load_task(path, root=self.fixture.root)
            for path in (first, second)
            if dr.load_runtime(dr.load_task(path, root=self.fixture.root))["status"] == "ACK"
        )
        runtime = dr.load_runtime(active_runtime)
        self.assertEqual(runtime["reservation_id"], active[0]["reservation_id"])
        self.assertEqual(runtime["credential_binding"]["key_id"], active[0]["key_id"])

    def test_default_single_key_shares_without_artificial_provider_cap(self):
        self.fixture.write_room(provider_capacity={})
        self.fixture.write_keys(self.fixture.key_text.splitlines()[0] + "\n")
        first = self.fixture.task("TASK-SHARE-A")
        second = self.fixture.task("TASK-SHARE-B")
        with bridge_mocks(self.fixture.root):
            result = dr.dispatch_batch([first, second])
        self.assertEqual(
            sorted(item["status"] for item in result["results"]),
            ["ACK", "ACK"],
        )

    def test_dependency_accept_persists_lifecycle_then_schedules_dependent(self):
        first = self.fixture.task("TASK-A")
        dependent = self.fixture.task("TASK-B", dependencies=["TASK-A"])
        with bridge_mocks(self.fixture.root):
            initial = dr.dispatch_batch([first, dependent])
            task, _result = self.fixture.write_valid_result(first)

            def close_exact(_task, runtime, _checkpoint, _durability):
                runtime["terminal_close"] = {"state": "CLOSED", "executed": True}
                return runtime["terminal_close"]

            with (
                mock.patch.object(dr, "_thread_status", return_value={"state": "completed"}),
                mock.patch.object(dr, "_stop_runtime_processes"),
                mock.patch.object(
                    dr,
                    "_process_exit_receipt",
                    return_value={
                        "probe_complete": True,
                        "stopped": True,
                        "processes": [],
                    },
                ),
                mock.patch.object(
                    dr,
                    "_attempt_exact_terminal_close",
                    side_effect=close_exact,
                ),
            ):
                decision = dr.accept_task(task.task_id)

        self.assertEqual(decision["runtime_status"], "ACCEPTED")
        self.assertTrue((task.task_dir / "checkpoint.json").is_file())
        self.assertEqual(dr.load_runtime(task)["status"], "ACCEPTED")
        queue = AdmissionStore(self.fixture.root).read_queue()
        public = {item["task_id"]: item for item in queue["tasks"]}
        self.assertTrue(public["TASK-A"]["accepted"])
        b_runtime = dr.load_runtime(dr.load_task(dependent, root=self.fixture.root))
        self.assertEqual(b_runtime["status"], "ACK")
        self.assertEqual(
            sorted(item["status"] for item in initial["results"]),
            ["ACK", "QUEUED"],
        )

    def test_explicit_same_session_continuation_keeps_reservation_and_processes(self):
        first = self.fixture.task(
            "TASK-CONTINUE",
            continuation={"mode": "same_session"},
        )
        dependent = self.fixture.task("TASK-NEXT", dependencies=["TASK-CONTINUE"])
        with bridge_mocks(self.fixture.root):
            dr.dispatch_batch([first, dependent])
            task, _result = self.fixture.write_valid_result(first)
            with (
                mock.patch.object(dr, "_thread_status", return_value={"state": "completed"}),
                mock.patch.object(dr, "_stop_runtime_processes") as stop_mock,
                mock.patch.object(
                    dr,
                    "_process_exit_receipt",
                    return_value={"probe_complete": True, "stopped": True, "processes": []},
                ),
            ):
                decision = dr.accept_task(task.task_id)

        runtime = dr.load_runtime(task)
        self.assertEqual(decision["runtime_status"], "CONTINUATION_ACTIVE")
        self.assertEqual(runtime["status"], "CONTINUATION_ACTIVE")
        self.assertTrue((task.task_dir / "scratch/owned.txt").is_file())
        self.assertTrue(dr._active_reservation_for_task(task, runtime["reservation_id"]))
        stop_mock.assert_not_called()
        next_runtime = dr.load_runtime(
            dr.load_task(dependent, root=self.fixture.root)
        )
        self.assertEqual(next_runtime["status"], "QUEUED")

    def test_accept_retry_finishes_partial_release_without_model_or_turn(self):
        task_path = self.fixture.task("TASK-RETRY-ACCEPT")
        with bridge_mocks(self.fixture.root):
            dr.dispatch_batch([task_path])
            task, _result = self.fixture.write_valid_result(task_path)
            common = (
                mock.patch.object(dr, "_thread_status", return_value={"state": "completed"}),
                mock.patch.object(dr, "_stop_runtime_processes"),
                mock.patch.object(
                    dr,
                    "_process_exit_receipt",
                    return_value={"probe_complete": True, "stopped": True, "processes": []},
                ),
                mock.patch.object(
                    dr,
                    "_attempt_exact_terminal_close",
                    side_effect=self.close_exact,
                ),
            )
            with common[0], common[1], common[2], common[3], mock.patch.object(
                dr,
                "_release_v3_reservation",
                return_value=None,
            ):
                pending = dr.accept_task(task.task_id)
            self.assertEqual(pending["runtime_status"], "ACCEPT_PENDING_RELEASE")
            inbox = dr._event_inbox(self.fixture.root)
            lifecycle_event = dr._lifecycle_pending_event(
                inbox,
                task,
                dr.load_runtime(task),
            )
            self.assertIsNotNone(lifecycle_event)

            with (
                mock.patch.object(
                    dr,
                    "_thread_status",
                    side_effect=AssertionError("retry must not inspect or send a turn"),
                ),
                mock.patch.object(dr, "_stop_runtime_processes"),
                mock.patch.object(
                    dr,
                    "_process_exit_receipt",
                    return_value={"probe_complete": True, "stopped": True, "processes": []},
                ),
                mock.patch.object(
                    dr,
                    "_attempt_exact_terminal_close",
                    side_effect=self.close_exact,
                ),
            ):
                completed = dr.accept_task(task.task_id)

        self.assertEqual(completed["runtime_status"], "ACCEPTED")
        self.assertEqual(dr.load_runtime(task)["status"], "ACCEPTED")
        retired = inbox.get(lifecycle_event["event_id"])
        self.assertEqual(retired["delivery"]["state"], "retired")

    def test_stop_retry_never_reports_stopped_while_exit_is_uncertain(self):
        task_path = self.fixture.task("TASK-RETRY-STOP")
        with bridge_mocks(self.fixture.root):
            dr.dispatch_batch([task_path])
            task = dr.load_task(task_path, root=self.fixture.root)
            with (
                mock.patch.object(dr, "_signal_owned", return_value=True),
                mock.patch.object(
                    dr,
                    "_process_exit_receipt",
                    return_value={
                        "probe_complete": False,
                        "stopped": False,
                        "processes": [{"process": "tui", "state": "UNKNOWN"}],
                    },
                ),
            ):
                pending = dr.stop_task(task.task_id)
            self.assertEqual(pending["status"], "STOP_PENDING")
            self.assertTrue(dr._active_reservation_for_task(task, pending["reservation_id"]))

            with (
                mock.patch.object(
                    dr, "_process_exit_receipt",
                    return_value={"probe_complete": True, "stopped": True, "processes": []},
                ),
                mock.patch.object(dr, "_attempt_exact_terminal_close", side_effect=self.close_exact),
            ):
                terminal = dr.stop_task(task.task_id)
        self.assertEqual(terminal["status"], "STOPPED")

    def test_preflight_failure_releases_reservation_conclusively(self):
        task_path = self.fixture.task("TASK-PREFLIGHT-FAIL")
        with bridge_mocks(self.fixture.root), mock.patch.object(
            dr,
            "strict_config_preflight",
            side_effect=RuntimeError("preflight rejected"),
        ):
            with self.assertRaises(dr.RoomError):
                dr.dispatch(task_path)
        task = dr.load_task(task_path, root=self.fixture.root)
        queue = AdmissionStore(self.fixture.root).read_queue()
        active = [
            item
            for item in queue["reservations"].values()
            if item["state"] in {"reserved", "launched"}
        ]
        self.assertEqual(active, [])
        runtime = dr.load_runtime(task)
        self.assertEqual(runtime["status"], "FAILED")
        self.assertEqual(runtime["admission_release_conclusive"], "preflight_failed")

    def test_definitive_auth_failure_blocks_key_and_rate_limit_sets_cooldown(self):
        task = dr.load_task(
            self.fixture.task("TASK-FAILURE"),
            root=self.fixture.root,
        )
        key_id = dr.credential_inventory(self.fixture.root)["credentials"][0]["key_id"]
        helper = dr._load_credential_helper(self.fixture.root)

        auth_runtime = {
            "schema_version": 1,
            "task_id": task.task_id,
            "attempt": task.attempt,
            "status": "FAILED",
            "credential_binding": {
                "key_id": key_id,
                "root": str(task.root.resolve()),
            },
        }
        error = RuntimeError("provider rejected")
        error.safe_classification = helper.classify_provider_failure(401)
        with mock.patch.object(dr, "_stop_runtime_processes"):
            dr._record_dispatch_failure(task, auth_runtime, False, error)
        self.assertEqual(auth_runtime["credential_block"]["category"], "authentication")
        with self.assertRaisesRegex(dr.RoomError, "blocked"):
            dr._verify_runtime_credential(task, auth_runtime)

        rate_runtime = {
            "schema_version": 1,
            "task_id": task.task_id,
            "attempt": task.attempt,
            "status": "FAILED",
            "credential_binding": {"key_id": key_id, "root": str(task.root.resolve())},
        }
        error = RuntimeError("provider throttled")
        error.safe_classification = helper.classify_provider_failure(429)
        with mock.patch.object(dr, "_stop_runtime_processes"):
            dr._record_dispatch_failure(task, rate_runtime, False, error)
        self.assertGreater(rate_runtime["provider_cooldown_until"], time.time())
        self.assertIn(key_id, AdmissionStore(self.fixture.root).read_queue()["key_cooldowns"])

    def test_task_owned_cleanup_deletes_only_scratch_and_keeps_controller_state(self):
        task = dr.load_task(
            self.fixture.task("TASK-CLEANUP"),
            root=self.fixture.root,
        )
        sibling = task.task_dir / "keep.txt"
        sibling.write_text("keep\n", encoding="utf-8")
        acceptance = task.task_dir / "acceptance.json"
        acceptance.write_text("{}\n", encoding="utf-8")
        evidence = task.task_dir / "evidence/keep.log"
        evidence.write_text("evidence\n", encoding="utf-8")

        receipt = dr._task_cleanup_receipt(task)
        self.assertTrue(receipt["proven"], receipt)
        self.assertFalse((task.task_dir / "scratch").exists())
        self.assertTrue(sibling.is_file())
        self.assertTrue(acceptance.is_file())
        self.assertTrue(evidence.is_file())

        no_declaration = dr.load_task(
            self.fixture.task("TASK-NO-CLEANUP", cleanup=False),
            root=self.fixture.root,
        )
        self.assertFalse(dr._task_cleanup_receipt(no_declaration)["proven"])

        empty_path = self.fixture.task("TASK-EMPTY-CLEANUP", cleanup=False)
        empty_data = dr.read_json(empty_path)
        empty_data["cleanup"] = []
        dr.atomic_write_json(empty_path, empty_data)
        empty_task = dr.load_task(empty_path, root=self.fixture.root)
        self.assertTrue(dr._task_cleanup_receipt(empty_task)["proven"])

    def test_resume_refuses_released_reservation_without_restarting(self):
        task = dr.load_task(
            self.fixture.task("TASK-UNRESERVED"),
            root=self.fixture.root,
        )
        store = AdmissionStore(self.fixture.root)
        store.register_task(dr._admission_task_record(task))
        reservation = store.try_acquire(
            task.task_id,
            keys=dr._admission_keys(self.fixture.root),
            owner="fixture",
        )
        store.release(
            reservation["reservation_id"],
            owner=reservation["owner"],
            owned_processes_stopped=True,
        )
        runtime = {
            "schema_version": 1,
            "task_id": task.task_id,
            "attempt": task.attempt,
            "status": "ACK",
            "controller_mode": "admission",
            "reservation_id": reservation["reservation_id"],
            "credential_binding": {
                "key_id": reservation["key_id"],
                "root": str(task.root.resolve()),
            },
        }
        dr.save_runtime(task, runtime)
        with mock.patch.object(
            dr,
            "_ensure_session",
            side_effect=AssertionError("must not restart unreserved"),
        ):
            with self.assertRaisesRegex(dr.RoomError, "no active reservation"):
                dr.resume_task(task.task_id)

    def test_resume_recovers_abrupt_pending_send_only_by_exact_client_id(self):
        task = dr.load_task(
            self.fixture.task("TASK-CRASH-RECOVER"),
            root=self.fixture.root,
        )
        store = AdmissionStore(self.fixture.root)
        store.register_task(dr._admission_task_record(task))
        reservation = store.try_acquire(
            task.task_id,
            keys=dr._admission_keys(self.fixture.root),
            owner="fixture",
        )
        client_id = "devroom-initial-exact-client"
        runtime = {
            "schema_version": 1,
            "task_id": task.task_id,
            "attempt": task.attempt,
            "status": "TURN_SEND_PENDING",
            "controller_mode": "admission",
            "thread_id": "thread-crash",
            "turn_id": None,
            "reservation_id": reservation["reservation_id"],
            "reservation_owner": reservation["owner"],
            "credential_binding": {
                "key_id": reservation["key_id"],
                "root": str(task.root.resolve()),
            },
            "context_policy": dr._context_policy_for_task(task),
            "pending_turn_send": {
                "schema_version": 1,
                "purpose": "initial",
                "client_user_message_id": client_id,
                "prompt_sha256": "a" * 64,
                "base_turn_id": None,
                "state": "SENDING",
            },
        }
        dr.save_runtime(task, runtime)

        @contextlib.contextmanager
        def connected(_task, _runtime, **_kwargs):
            yield object()

        recovered_turn = {
            "id": "turn-exact-recovered",
            "status": "inProgress",
            "items": [
                {
                    "type": "userMessage",
                    "clientId": client_id,
                    "content": [],
                }
            ],
        }
        with (
            mock.patch.object(dr, "materialize_worker_home", return_value=self.fixture.root),
            mock.patch.object(
                dr,
                "_resume_server_and_thread",
                side_effect=lambda _task, _home, current: {
                    **current,
                    "status": "TUI_PRESENT",
                },
            ),
            mock.patch.object(dr, "_connect_session", connected),
            mock.patch.object(dr, "thread_resume", return_value={}),
            mock.patch.object(
                dr,
                "thread_turns_list",
                return_value={"data": [recovered_turn]},
            ),
            mock.patch.object(
                dr,
                "turn_start",
                side_effect=AssertionError("reconciliation must not send another turn"),
            ),
        ):
            resumed = dr.resume_task(task.task_id)
        self.assertEqual(resumed["turn_id"], "turn-exact-recovered")
        self.assertEqual(resumed["status"], "RESUMED")
        self.assertEqual(
            resumed["pending_turn_send"]["state"],
            "RECOVERED",
        )

    def test_unmatched_abrupt_pending_send_becomes_actionable_unknown(self):
        task = dr.load_task(
            self.fixture.task("TASK-CRASH-UNKNOWN"),
            root=self.fixture.root,
        )
        store = AdmissionStore(self.fixture.root)
        store.register_task(dr._admission_task_record(task))
        reservation = store.try_acquire(
            task.task_id,
            keys=dr._admission_keys(self.fixture.root),
            owner="fixture",
        )
        runtime = {
            "schema_version": 1,
            "task_id": task.task_id,
            "attempt": task.attempt,
            "status": "TURN_SEND_PENDING",
            "controller_mode": "admission",
            "thread_id": "thread-unknown",
            "reservation_id": reservation["reservation_id"],
            "reservation_owner": reservation["owner"],
            "credential_binding": {
                "key_id": reservation["key_id"],
                "root": str(task.root.resolve()),
            },
            "context_policy": dr._context_policy_for_task(task),
            "pending_turn_send": {
                "schema_version": 1,
                "purpose": "initial",
                "client_user_message_id": "devroom-unmatched-client",
                "prompt_sha256": "b" * 64,
                "base_turn_id": None,
                "state": "SENDING",
            },
        }
        dr.save_runtime(task, runtime)

        @contextlib.contextmanager
        def connected(_task, _runtime, **_kwargs):
            yield object()

        with (
            mock.patch.object(dr, "materialize_worker_home", return_value=self.fixture.root),
            mock.patch.object(
                dr,
                "_resume_server_and_thread",
                side_effect=lambda _task, _home, current: {
                    **current,
                    "status": "TUI_PRESENT",
                },
            ),
            mock.patch.object(dr, "_connect_session", connected),
            mock.patch.object(dr, "thread_resume", return_value={}),
            mock.patch.object(dr, "thread_turns_list", return_value={"data": []}),
        ):
            with self.assertRaisesRegex(dr.RoomError, "unknown outcome"):
                dr.resume_task(task.task_id)
        saved = dr.load_runtime(task)
        self.assertEqual(saved["status"], "TURN_SEND_UNKNOWN")
        self.assertTrue(dr._active_reservation_for_task(task, reservation["reservation_id"]))
        pending = dr._event_inbox(self.fixture.root).pending(task_id=task.task_id)
        self.assertEqual(len(pending), 1)
        self.assertIn("no duplicate", pending[0]["summary"])

    def test_pending_lifecycle_event_is_deduped_across_watch_and_restart(self):
        task = dr.load_task(
            self.fixture.task("TASK-LIFECYCLE-EVENT"),
            root=self.fixture.root,
        )
        store = AdmissionStore(self.fixture.root)
        store.register_task(dr._admission_task_record(task))
        reservation = store.try_acquire(
            task.task_id,
            keys=dr._admission_keys(self.fixture.root),
            owner="fixture",
        )
        runtime = {
            "schema_version": 1,
            "task_id": task.task_id,
            "attempt": task.attempt,
            "status": "ACCEPT_PENDING_RELEASE",
            "controller_mode": "admission",
            "thread_id": "thread-lifecycle",
            "turn_id": "turn-lifecycle",
            "reservation_id": reservation["reservation_id"],
            "reservation_owner": reservation["owner"],
        }
        dr.save_runtime(task, runtime)
        first, state_one = dr.watch_room(
            timeout=0.01,
            task_ids=[task.task_id],
            root=self.fixture.root,
        )
        self.assertIn(state_one, {"PENDING", "EVENT"})
        self.assertEqual(first["identity_key"].split(":g", 1)[0],
                         f"lifecycle:{task.task_id}:{task.attempt}")

        restarted_inbox = dr._event_inbox(self.fixture.root)
        second, state_two = dr.watch_room(
            timeout=0.01,
            task_ids=[task.task_id],
            root=self.fixture.root,
        )
        self.assertIn(state_two, {"PENDING", "EVENT"})
        self.assertEqual(second["event_id"], first["event_id"])
        self.assertEqual(
            len(restarted_inbox.pending(task_id=task.task_id)),
            1,
        )

        restarted_inbox.resolve_incidents(f"lifecycle:{task.task_id}:")
        runtime["status"] = "ACCEPTED"
        dr.save_runtime(task, runtime)
        final, state_final = dr.watch_room(
            timeout=0.01,
            task_ids=[task.task_id],
            root=self.fixture.root,
        )
        self.assertIsNone(final)
        self.assertEqual(state_final, "WAIT_EXPIRED")

    def test_future_iso_cooldown_blocks_key_admission(self):
        task_path = self.fixture.task("TASK-ISO-COOLDOWN")
        self.fixture.write_keys(self.fixture.key_text.splitlines()[0] + "\n")
        key_id = dr.credential_inventory(self.fixture.root)["credentials"][0]["key_id"]
        future = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
        room_path = self.fixture.root / "config/room.json"
        room = dr.read_json(room_path)
        room["workers"]["v3"]["cooldown_until"] = {key_id: future}
        dr.atomic_write_json(room_path, room)
        with bridge_mocks(self.fixture.root):
            runtime = dr.dispatch(task_path)
        self.assertEqual(runtime["status"], "QUEUED")
        self.assertIn("no valid key", runtime["queue_reason"])
        active = [
            item
            for item in AdmissionStore(self.fixture.root).read_queue()[
                "reservations"
            ].values()
            if item["state"] in {"reserved", "launched"}
        ]
        self.assertEqual(active, [])

    def test_lab_selection_is_exposed_and_exclusive(self):
        self.fixture.write_lab_inventory()
        lab_requirement = {
            "platform": "macos",
            "arch": "arm64",
            "capabilities": ["test"],
            "verified_only": True,
            "runner": {"id": "fixture-runner"},
        }
        first = self.fixture.task("TASK-LAB-A", lab_requirement=lab_requirement)
        second = self.fixture.task("TASK-LAB-B", lab_requirement=lab_requirement)
        with bridge_mocks(self.fixture.root):
            result = dr.dispatch_batch([first, second])
        statuses = sorted(item["status"] for item in result["results"])
        self.assertEqual(statuses, ["ACK", "QUEUED"])
        selected_path = next(
            path
            for path in (first, second)
            if dr.load_runtime(dr.load_task(path, root=self.fixture.root))["status"]
            == "ACK"
        )
        first_task = dr.load_task(selected_path, root=self.fixture.root)
        first_runtime = dr.load_runtime(first_task)
        self.assertEqual(
            first_runtime["lab_selection"]["selected"]["id"],
            "fixture-lab-arm64",
        )
        self.assertIn("LAB_SELECTION=", dr._workspace_prompt(first_task))
        active = [
            reservation
            for reservation in AdmissionStore(self.fixture.root).read_queue()[
                "reservations"
            ].values()
            if reservation["state"] in {"reserved", "launched"}
        ]
        self.assertEqual(len(active), 1)
        self.assertIn("lab:environment:fixture-lab-arm64", active[0]["shared_resources"])
        self.assertTrue(
            any(value.startswith("lab:reservation:") for value in active[0]["shared_resources"])
        )

    def test_missing_lab_inventory_queues_with_honest_reason(self):
        task_path = self.fixture.task(
            "TASK-LAB-MISSING",
            lab_requirement={"platform": "linux", "capabilities": ["run"]},
        )
        with bridge_mocks(self.fixture.root):
            result = dr.dispatch(task_path)
        self.assertEqual(result["status"], "QUEUED")
        self.assertIn("lab inventory is unavailable", result["queue_reason"])

    def test_bound_key_id_survives_reorder_and_removal_fails_closed(self):
        task_path = self.fixture.task("TASK-BIND")
        task = dr.load_task(task_path, root=self.fixture.root)
        inventory = dr.credential_inventory(self.fixture.root)
        bound = inventory["credentials"][0]
        runtime = {
            "controller_mode": "admission",
            "credential_binding": {
                "key_id": bound["key_id"],
                "credential_slot": bound["credential_slot"],
                "provider": "deepseek",
                "root": str(self.fixture.root.resolve()),
            },
        }

        reordered = list(reversed(self.fixture.key_text.strip().splitlines()))
        self.fixture.write_keys("\n".join(reordered) + "\n")
        verified = dr._verify_runtime_credential(task, dict(runtime))
        self.assertEqual(verified["credential_binding"]["key_id"], bound["key_id"])
        worker_home = dr._materialize_bound_worker_home(task, verified)
        import tomllib

        config = tomllib.loads((worker_home / "config.toml").read_text(encoding="utf-8"))
        arguments = config["model_providers"]["deepseek"]["auth"]["args"]
        self.assertEqual(arguments[1:3], ["--key-id", bound["key_id"]])
        self.assertEqual(
            arguments[3:],
            ["--root", str(self.fixture.root.resolve())],
        )

        self.fixture.write_keys(reordered[0] + "\n")
        with self.assertRaisesRegex(dr.RoomError, "unavailable, removed"):
            dr._verify_runtime_credential(task, dict(runtime))

    def test_runtime_binding_records_actual_helper_slot_not_packet_placeholder(self):
        task = dr.load_task(
            self.fixture.task("TASK-ACTUAL-SLOT", slot=1),
            root=self.fixture.root,
        )
        second = dr.credential_inventory(self.fixture.root)["credentials"][1]
        binding = dr._runtime_credential_binding(task, second["key_id"])
        self.assertEqual(binding["key_id"], second["key_id"])
        self.assertEqual(binding["credential_slot"], second["credential_slot"])
        self.assertEqual(binding["credential_slot"], 2)

    def test_unknown_process_or_window_blocks_release_and_drain(self):
        task_path = self.fixture.task("TASK-GATE")
        task = dr.load_task(task_path, root=self.fixture.root)
        store = AdmissionStore(self.fixture.root)
        store.register_task(dr._admission_task_record(task))
        reservation = store.try_acquire(
            task.task_id,
            keys=dr._admission_keys(self.fixture.root),
            owner="fixture",
        )
        runtime = {
            "schema_version": 1,
            "task_id": task.task_id,
            "attempt": task.attempt,
            "reservation_id": reservation["reservation_id"],
            "reservation_owner": reservation["owner"],
            "pid": 123,
            "pid_fingerprint": "server",
            "tui_pid": 124,
            "tui_pid_fingerprint": "tui",
            "cleanup_receipt": dr._task_cleanup_receipt(task),
        }
        dr.save_runtime(task, runtime)
        with mock.patch.object(
            dr,
            "_process_exit_receipt",
            return_value={
                "probe_complete": False,
                "stopped": False,
                "processes": [{"process": "tui", "state": "UNKNOWN"}],
            },
        ):
            self.assertIsNone(dr._release_v3_reservation(task, runtime))
        self.assertEqual(dr.load_runtime(task)["status"], "STOP_PENDING")
        active = [
            item
            for item in store.read_queue()["reservations"].values()
            if item["state"] in {"reserved", "launched"}
        ]
        self.assertEqual(len(active), 1)

        with mock.patch.object(
            dr,
            "_process_exit_receipt",
            return_value={
                "probe_complete": True,
                "stopped": True,
                "processes": [],
            },
        ):
            released = dr._release_v3_reservation(task, runtime)
        self.assertEqual(released["state"], "released")

    def test_close_pending_preserves_acceptance_releases_execution_and_prevents_dispatch(self):
        task_path = self.fixture.task("TASK-WINDOW")
        with bridge_mocks(self.fixture.root):
            dr.dispatch(task_path)
            task, _result = self.fixture.write_valid_result(task_path)
            before = task.result_path.read_bytes()
            close_pending = {"state": "SKIPPED", "reason": "window still present"}
            stopped = {"probe_complete": True, "stopped": True, "processes": []}
            with (
                mock.patch.object(dr, "_thread_status", return_value={"state": "completed"}),
                mock.patch.object(dr, "_process_exit_receipt", return_value=stopped),
                mock.patch.object(dr, "_attempt_exact_terminal_close", return_value=close_pending),
                mock.patch.object(dr, "start_server") as restart,
                mock.patch.object(dr, "open_tui") as reopen,
                mock.patch.object(dr, "turn_start") as turn,
            ):
                decision = dr.accept_task(task.task_id)
                self.assertEqual(decision["runtime_status"], "CLOSE_PENDING")
                pending = dr.load_runtime(task)
                self.assertEqual(pending["completion_status"], "ACCEPTED")
                self.assertEqual(pending["admission_release"]["state"], "released")
                self.assertTrue(pending["admission_dependency_accepted"])
                self.assertEqual(dr.drain_admission(root=task.root)["results"], [])
                with self.assertRaisesRegex(dr.RoomError, "finalized"):
                    dr.resume_task(task.task_id)
                with self.assertRaisesRegex(dr.RoomError, "Accepted task"):
                    dr.dispatch(task_path)
                self.assertEqual(dr.accept_task(task.task_id), decision)
                self.assertEqual(task.result_path.read_bytes(), before)
                acceptance = (task.task_dir / "acceptance.json").read_bytes()
                checkpoint = (task.task_dir / "checkpoint.json").read_bytes()
                with mock.patch.object(dr, "_attempt_exact_terminal_close", side_effect=self.close_exact):
                    self.assertEqual(dr.close_task(task.task_id)["status"], "ACCEPTED")
                self.assertEqual((task.task_dir / "acceptance.json").read_bytes(), acceptance)
                self.assertEqual((task.task_dir / "checkpoint.json").read_bytes(), checkpoint)
            restart.assert_not_called()
            reopen.assert_not_called()
            turn.assert_not_called()

    def test_empty_window_recovery_uses_prior_identity_and_caps_retries_after_restart(self):
        task_path = self.fixture.task("TASK-EMPTY")
        task, result = self.fixture.write_valid_result(task_path)
        tty = "/dev/ttys982"
        runtime = {
            "task_id": task.task_id, "attempt": task.attempt, "window_id": 9123,
            "tty": tty, "tui_title": "fixture TASK-EMPTY", "tui_pid": 9124,
            "tui_pid_fingerprint": "fixture-tui", "thread_id": "thread-empty",
            "turn_id": "turn-empty", "reservation_id": "fixture-reservation",
        }
        checkpoint, durability = dr._write_acceptance_checkpoint(task, runtime, result, next_work=False)
        present = {"state": "PRESENT", "window_id": 9123, "tty": tty, "title": runtime["tui_title"], "busy": False}
        stopped = {"probe_complete": True, "stopped": True, "processes": []}
        calls = []
        window = {"state": "PRESENT"}
        original_name = "fixture TASK-EMPTY — logged-in shell"

        def terminal_script(argv, **_kwargs):
            calls.append(argv)
            if len(calls) == 1:
                self.assertEqual(argv[6:], ["tracked-window"])
                window["state"] = "EMPTY"
            else:
                self.assertEqual(
                    argv[2:],
                    ["9123", tty, runtime["tui_title"], checkpoint["checkpoint_id"], "empty-after-close", original_name],
                )
            return subprocess.CompletedProcess(
                argv, 0, stdout=f"SKIPPED|close-not-verified|{checkpoint['checkpoint_id']}|{original_name}",
            )

        with (
            mock.patch.object(dr, "_terminal_observation", side_effect=lambda _: present if window["state"] == "PRESENT" else {"state": window["state"]}),
            mock.patch.object(dr, "_terminal_observation_by_tty", side_effect=lambda _: present if window["state"] == "PRESENT" else {"state": "ABSENT"}),
            mock.patch.object(dr, "_process_exit_receipt", return_value=stopped),
            mock.patch.object(dr, "_tty_process_records", return_value=([], True)),
            mock.patch.object(dr.devroom_tui, "reset_legacy_tty", return_value=True),
            mock.patch.object(dr.subprocess, "run", side_effect=terminal_script),
            mock.patch.object(dr.time, "sleep") as pause,
        ):
            dr._finalize_terminal(task, runtime, checkpoint, durability, outcome="ACCEPTED")
            self.assertEqual(dr.load_runtime(task)["status"], "CLOSE_PENDING")
            self.assertEqual(len(calls), 4)
            self.assertEqual(pause.call_count, 3)
            self.assertEqual(dr.close_task(task.task_id)["status"], "CLOSE_PENDING")
            self.assertEqual(len(calls), 4)
            window["state"] = "ABSENT"
            self.assertEqual(dr.close_task(task.task_id)["status"], "ACCEPTED")
            self.assertEqual(len(calls), 4)

    def test_controller_passes_verified_rewritten_title_to_exact_close(self):
        task_path = self.fixture.task("TASK-TITLE-REWRITE")
        task, result = self.fixture.write_valid_result(task_path)
        launch_title = f"PHONG DEV CODEX · {task.task_id} · attempt 1 · {task.worker_id}"
        rewritten_title = f"Thực hiện task {task.task_id} "
        shells = [
            {"pid": 8101, "fingerprint": "login-shell"},
            {"pid": 8102, "fingerprint": "zsh-shell"},
        ]
        runtime = {
            "schema_version": 1,
            "task_id": task.task_id,
            "attempt": task.attempt,
            "thread_id": "thread-title",
            "turn_id": "turn-title",
            "window_id": 9123,
            "tty": "ttys912",
            "tui_title": launch_title,
            "tui_pid": 8103,
            "tui_pid_fingerprint": "tui-native",
            "allowed_tty_processes": shells,
            "reservation_id": "reservation-title",
        }
        checkpoint, durability = dr._write_acceptance_checkpoint(
            task,
            runtime,
            result,
            next_work=False,
        )
        observation = {
            "state": "PRESENT",
            "window_id": 9123,
            "tty": "ttys912",
            "title": rewritten_title,
            "busy": False,
        }
        with (
            mock.patch.object(dr, "_terminal_observation", return_value=observation),
            mock.patch.object(
                dr,
                "_tty_process_records",
                return_value=([{**item, "tty": "ttys912"} for item in shells], True),
            ),
            mock.patch.object(
                dr,
                "_process_exit_receipt",
                return_value={"probe_complete": True, "stopped": True, "processes": []},
            ),
            mock.patch.object(
                dr.lifecycle,
                "run_exact_tab_close",
                return_value={"state": "CLOSED", "reason": "native receipt"},
            ) as close_mock,
        ):
            result_receipt = dr._attempt_exact_terminal_close(
                task,
                runtime,
                checkpoint,
                durability,
            )
        self.assertEqual(result_receipt["state"], "CLOSED")
        self.assertEqual(
            close_mock.call_args.kwargs["expected_title"],
            rewritten_title,
        )
        self.assertTrue(close_mock.call_args.kwargs["owned_processes_stopped"])
        stored = dr.read_json(task.task_dir / "checkpoint.json")
        self.assertEqual(stored["terminal"]["title"], launch_title)

    def test_terminal_parser_preserves_pipe_title_and_unknown_busy_fails_closed(self):
        parsed = dr._parse_terminal_observation(
            "PRESENT|/dev/ttys007|Thực hiện task TASK-X | live | |false\n",
            expected_window_id=16594,
        )
        self.assertEqual(parsed["state"], "PRESENT")
        self.assertEqual(parsed["window_id"], 16594)
        self.assertEqual(parsed["tty"], "/dev/ttys007")
        self.assertEqual(parsed["title"], "Thực hiện task TASK-X | live | ")
        self.assertFalse(parsed["busy"])
        self.assertEqual(
            dr._parse_terminal_observation(
                "PRESENT|/dev/ttys007|title|unknown",
                expected_window_id=16594,
            )["state"],
            "UNKNOWN",
        )

    def test_retry_can_correct_wrong_window_id_only_through_unique_tty_scan(self):
        task_path = self.fixture.task("TASK-WINDOW-RACE")
        task, result = self.fixture.write_valid_result(task_path)
        launch_title = f"PHONG DEV CODEX · {task.task_id} · attempt 1 · {task.worker_id}"
        native_title = f"Thực hiện task {task.task_id} | live-a"
        shells = [
            {"pid": 9101, "fingerprint": "login-shell", "tty": "/dev/ttys007"},
            {"pid": 9102, "fingerprint": "zsh-shell", "tty": "/dev/ttys007"},
        ]
        runtime = {
            "schema_version": 1,
            "task_id": task.task_id,
            "attempt": task.attempt,
            "thread_id": "thread-window-race",
            "turn_id": "turn-window-race",
            "window_id": 16595,
            "tty": "/dev/ttys007",
            "tui_title": launch_title,
            "tui_pid": 9103,
            "tui_pid_fingerprint": "tui-native",
            "allowed_tty_processes": shells,
            "reservation_id": "reservation-window-race",
        }
        checkpoint, durability = dr._write_acceptance_checkpoint(
            task,
            runtime,
            result,
            next_work=False,
        )
        corrected = {
            "state": "PRESENT",
            "window_id": 16594,
            "tty": "/dev/ttys007",
            "title": native_title,
            "busy": False,
        }
        with (
            mock.patch.object(dr, "_terminal_observation", return_value={"state": "UNKNOWN"}),
            mock.patch.object(
                dr,
                "_terminal_observation_by_tty",
                return_value=corrected,
            ),
            mock.patch.object(
                dr,
                "_process_exit_receipt",
                return_value={"probe_complete": True, "stopped": True, "processes": []},
            ),
            mock.patch.object(
                dr,
                "_tty_process_records",
                return_value=(shells, True),
            ),
            mock.patch.object(
                dr.lifecycle,
                "run_exact_tab_close",
                return_value={"state": "CLOSED", "reason": "native signed receipt"},
            ) as close_mock,
        ):
            receipt = dr._attempt_exact_terminal_close(
                task,
                runtime,
                checkpoint,
                durability,
            )
        self.assertEqual(receipt["state"], "CLOSED")
        self.assertEqual(close_mock.call_args.kwargs["corrected_window_id"], 16594)
        self.assertEqual(close_mock.call_args.kwargs["expected_title"], native_title)
        proof = dr.load_runtime(task)["terminal_window_correction"]
        self.assertEqual(proof["original_window_id"], 16595)
        self.assertEqual(proof["corrected_window_id"], 16594)
        self.assertEqual(proof["candidate_count"], 1)
        stored = dr.read_json(task.task_dir / "checkpoint.json")
        self.assertEqual(stored["terminal"]["window_id"], 16595)

    def test_terminal_launcher_scans_unique_tty_instead_of_front_window(self):
        script = (
            Path(__file__).resolve().parents[1]
            / "scripts/devroom_terminal.applescript"
        )
        text = script.read_text(encoding="utf-8")
        self.assertNotIn("front window", text)
        self.assertIn("tty of candidateTab) is taskTTY", text)
        self.assertIn("matchCount is greater than 1", text)

    def test_legacy_dispatch_is_explicit_and_scoped(self):
        legacy = self.fixture.task("LEGACY-1", controller_mode="legacy_event_wait")
        self.fixture.write_room(legacy_ids=["LEGACY-1"])
        with mock.patch.object(dr, "_legacy_dispatch", return_value={"status": "ACK"}) as old:
            with self.assertRaisesRegex(dr.RoomError, "explicitly marked legacy"):
                dr.dispatch(self.fixture.task("NORMAL-1"), legacy_event_wait=True)
            runtime = dr.dispatch(legacy, legacy_event_wait=True)
        self.assertEqual(runtime["status"], "ACK")
        old.assert_called_once()

        with self.assertRaisesRegex(dr.RoomError, "explicit legacy task packet"):
            dr.dispatch(legacy)

    def test_legacy_recovery_requires_acceptance_and_exact_owned_pids(self):
        task_path = self.fixture.task("LEGACY-RECOVER")
        task, _result = self.fixture.write_valid_result(task_path)
        runtime = {
            "schema_version": 1,
            "task_id": task.task_id,
            "attempt": task.attempt,
            "status": "ACK",
            "controller_mode": "legacy_event_wait",
            "pid": 72001,
            "pid_fingerprint": "legacy-server",
            "tui_pid": 72002,
            "tui_pid_fingerprint": "legacy-tui",
        }
        dr.save_runtime(task, runtime)
        with (
            mock.patch.object(
                dr,
                "_matching_acceptance_receipt",
                return_value={"decision": "ACCEPTED"},
            ),
            mock.patch.object(
                dr,
                "_runtime_process_records",
                return_value=[
                    {"pid": 72001, "fingerprint": "legacy-server"},
                    {"pid": 72002, "fingerprint": "legacy-tui"},
                ],
            ),
        ):
            dry_run = dr.recover_legacy_workers(
                root=self.fixture.root,
                task_ids=[task.task_id],
                apply=False,
            )
        self.assertEqual(dry_run["results"][0]["state"], "WOULD_STOP")

        with (
            mock.patch.object(
                dr,
                "_matching_acceptance_receipt",
                return_value={"decision": "ACCEPTED"},
            ),
            mock.patch.object(dr, "_runtime_process_records", return_value=[]),
        ):
            uncertain = dr.recover_legacy_workers(
                root=self.fixture.root,
                task_ids=[task.task_id],
                apply=True,
            )
        self.assertEqual(uncertain["results"][0]["state"], "SKIP")

    def test_late_listener_notifications_preserve_close_budget(self):
        task = dr.load_task(self.fixture.task("TASK-LATE-NOTICE"), root=self.fixture.root)
        snapshot = {
            "task_id": task.task_id, "attempt": task.attempt, "status": "ACK",
            "thread_id": "thread-late", "turn_id": "turn-late",
            "context_policy": dr._context_policy_for_task(task),
        }
        dr.save_runtime(task, {
            **snapshot, "completion_status": "ACCEPTED", "status": "CLOSE_PENDING",
            "terminal_close_attempts": [{"attempt": i} for i in range(1, 5)],
        })
        dr._record_observed_turn_status(task, snapshot, "completed")
        usage = dr._record_context_usage(task, snapshot, {
            "method": "turn/tokenUsage", "params": {"tokenUsage": {"total_tokens": 82_000}},
        })
        self.assertIsNone(usage)
        current = dr.load_runtime(task)
        self.assertEqual(current["status"], "CLOSE_PENDING")
        self.assertEqual(len(current["terminal_close_attempts"]), 4)

    def test_context_threshold_receipt_is_explicitly_unverified(self):
        task_path = self.fixture.task("TASK-CONTEXT")
        task = dr.load_task(task_path, root=self.fixture.root)
        runtime = {
            "schema_version": 1,
            "task_id": task.task_id,
            "attempt": task.attempt,
            "thread_id": "thread-context",
            "turn_id": "turn-context",
            "reservation_id": "reservation-context",
            "result_baseline": {"exists": False},
            "context_policy": dr._context_policy_for_task(task),
        }
        dr.save_runtime(task, runtime)
        usage = dr._record_context_usage(
            task,
            runtime,
            {
                "method": "turn/tokenUsage",
                "params": {"tokenUsage": {"total_tokens": 65_000}},
            },
        )
        self.assertEqual(usage["state"], "COMPACT")
        saved = dr.load_runtime(task)
        self.assertEqual(
            saved["context_checkpoint"]["action"],
            "COMPACT_REQUESTED_NOT_VERIFIED",
        )
        self.assertFalse(saved["context_checkpoint"]["native_compaction_verified"])

    def test_context_handoff_event_reports_checkpoint_without_interrupting_turn(self):
        task_path = self.fixture.task("TASK-CONTEXT-HANDOFF")
        task = dr.load_task(task_path, root=self.fixture.root)
        runtime = {
            "schema_version": 1,
            "task_id": task.task_id,
            "attempt": task.attempt,
            "status": "ACK",
            "thread_id": "thread-handoff",
            "turn_id": "turn-handoff",
            "reservation_id": "reservation-handoff",
            "result_baseline": {"exists": False},
            "context_policy": dr._context_policy_for_task(task),
        }
        dr.save_runtime(task, runtime)
        message = {
            "method": "turn/tokenUsage",
            "params": {"tokenUsage": {"total_tokens": 82_000}},
        }
        usage = dr._record_context_usage(task, runtime, message)
        self.assertEqual(usage["state"], "HANDOFF")
        saved = dr.load_runtime(task)
        self.assertEqual(saved["status"], "ACK")
        self.assertEqual(
            saved["context_checkpoint"]["action"],
            "HANDOFF_CHECKPOINT_AND_CONTINUATION_REQUIRED",
        )
        self.assertEqual(
            saved["context_checkpoint"]["native_compaction_verified"],
            False,
        )
        inbox = dr._event_inbox(self.fixture.root)
        pending = inbox.pending(task_id=task.task_id)
        self.assertEqual(len(pending), 1)
        self.assertIn("checkpoint persisted", pending[0]["summary"])
        first_event_id = pending[0]["event_id"]
        watched, watch_state = dr.watch_room(
            timeout=0.01,
            task_ids=[task.task_id],
            root=self.fixture.root,
        )
        self.assertIn(watch_state, {"PENDING", "EVENT"})
        self.assertEqual(watched["event_id"], first_event_id)

        repeated = dr._record_context_usage(task, runtime, message)
        self.assertEqual(repeated["state"], "HANDOFF")
        still_pending = inbox.pending(task_id=task.task_id)
        self.assertEqual(len(still_pending), 1)
        self.assertEqual(still_pending[0]["event_id"], first_event_id)
        self.assertEqual(dr.load_runtime(task)["status"], "ACK")


if __name__ == "__main__":
    unittest.main()
