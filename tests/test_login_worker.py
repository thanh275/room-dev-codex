import copy
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import devroom as dr  # noqa: E402
from devroom_admission import AdmissionStore  # noqa: E402


RESOURCE_SNAPSHOT = {
    "cpu_count": 8,
    "cpu_available": 8,
    "memory_total_mb": 16384,
    "memory_available_mb": 12288,
    "disk_free_mb": 100000,
}


class FakeWebSocket:
    def __init__(self, response):
        self.response = response
        self.sent = []

    def send(self, value):
        self.sent.append(json.loads(value))

    def recv(self, timeout=None):
        return json.dumps(self.response)


class LoginFixture:
    def __init__(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.task_id = "LOGIN-TASK"
        (self.root / "config").mkdir()
        (self.root / "config/room.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "workers": {
                        "runtime": "native_codex_cli",
                        "provider": "deepseek",
                    },
                }
            ),
            encoding="utf-8",
        )
        self.task_dir = self.root / "tasks" / self.task_id
        self.evidence_dir = self.task_dir / "evidence"
        self.evidence_dir.mkdir(parents=True)
        self.app = self.root / "runtime/staging/LoginFixture.app"
        (self.app / "Contents").mkdir(parents=True)
        with (self.app / "Contents/Info.plist").open("wb") as stream:
            plistlib.dump(
                {
                    "CFBundleIdentifier": "com.example.login-fixture",
                    "CFBundleExecutable": "LoginFixture",
                },
                stream,
            )
        self.task_data = self._task_data()
        self.write_task()

    def _task_data(self):
        return {
            "schema_version": 1,
            "task_id": self.task_id,
            "project_id": "PROJECT-LOGIN",
            "attempt": 1,
            "role": "builder",
            "provider": dr.LOGIN_PROVIDER,
            "objective": "Use an isolated ChatGPT login Worker",
            "cwd": str(self.root),
            "worktree": str(self.root),
            "read_paths": [str(self.root)],
            "write_paths": [str(self.root)],
            "dependencies": [],
            "tools": {"cli": [], "mcp": [], "skills": []},
            "worker": {"type": "FALLBACK_LOGIN"},
            "resource_requirements": {"cpu": 1, "memory_mb": 512, "disk_mb": 64},
            "acceptance": [
                {
                    "id": "CHECK-1",
                    "requirement": "focused test",
                    "command_argv": ["python3", "-c", "print('ok')"],
                    "cwd": str(self.root),
                }
            ],
            "result_path": str(self.task_dir / "result.json"),
            "output_dirs": [str(self.task_dir)],
        }

    def write_task(self):
        (self.task_dir / "task.json").write_text(
            json.dumps(self.task_data),
            encoding="utf-8",
        )

    def enable_policy(
        self,
        *,
        project_ids=None,
        include_registered_projects=False,
        excluded_project_ids=None,
        verified_models=None,
    ):
        (self.root / "config/worker-login.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "enabled": True,
                    "project_ids": (
                        ["PROJECT-LOGIN"]
                        if project_ids is None
                        else list(project_ids)
                    ),
                    "include_registered_projects": include_registered_projects,
                    "excluded_project_ids": list(excluded_project_ids or []),
                    "verified_account_models": list(verified_models or []),
                }
            ),
            encoding="utf-8",
        )

    def bind_registered_project(
        self,
        *,
        project_id="PROJECT-OWNED",
        status="ACTIVE",
        task_checkpoint=None,
    ):
        root = self.root.resolve()
        checkpoint = root / "PROJECTS" / project_id / "checkpoint.json"
        checkpoint.parent.mkdir(parents=True, exist_ok=True)
        checkpoint.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "project_id": project_id,
                    "canonical_path": str(root),
                }
            ),
            encoding="utf-8",
        )
        registry_path = root / "runtime/boss/registry.json"
        registry_path.parent.mkdir(parents=True, exist_ok=True)
        thread_id = "11111111-1111-1111-1111-111111111111"
        binding = {
            "project_id": project_id,
            "boss_id": "boss-test",
            "thread_id": thread_id,
            "session_id": thread_id,
            "workspace": str(root),
            "status": status,
            "generation": 1,
            "checkpoint": str(checkpoint),
        }
        registry_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "projects": {project_id: binding},
                }
            ),
            encoding="utf-8",
        )
        self.task_data["project_id"] = project_id
        self.task_data["project_checkpoint"] = str(task_checkpoint or checkpoint)
        self.write_task()
        return binding

    def load(self):
        return dr.load_task(self.task_dir / "task.json", root=self.root)

    def close(self):
        self.temp.cleanup()


class LoginWorkerTests(unittest.TestCase):
    def setUp(self):
        self.fixture = LoginFixture()

    def tearDown(self):
        self.fixture.close()

    def test_login_packet_has_no_credential_slot_and_policy_defaults_off(self):
        task = self.fixture.load()
        self.assertEqual(task.provider, dr.LOGIN_PROVIDER)
        self.assertIsNone(task.credential_slot)
        self.assertIsNone(task.model)
        policy = dr.load_login_policy(self.fixture.root)
        self.assertFalse(policy["enabled"])
        self.assertFalse(policy["include_registered_projects"])
        self.assertEqual(policy["excluded_project_ids"], [])
        with self.assertRaisesRegex(dr.RoomError, "disabled"):
            dr._assert_login_dispatch_allowed(task)

        self.fixture.enable_policy()
        task = self.fixture.load()
        dr._assert_login_dispatch_allowed(task)

    def test_login_rejects_credential_slot_and_key_override(self):
        self.fixture.task_data["worker"]["credential_slot"] = 1
        self.fixture.write_task()
        with self.assertRaisesRegex(dr.RoomError, "must not specify"):
            self.fixture.load()

        self.fixture.task_data["worker"].pop("credential_slot")
        self.fixture.task_data["worker"]["credential_key_id"] = "real-key"
        self.fixture.write_task()
        with self.assertRaisesRegex(dr.RoomError, "must not specify"):
            self.fixture.load()

    def test_unverified_account_model_fails_closed(self):
        self.fixture.task_data["worker"]["model"] = "unverified-model"
        self.fixture.write_task()
        self.fixture.enable_policy()
        task = self.fixture.load()
        with self.assertRaisesRegex(dr.RoomError, "not explicitly verified"):
            dr._assert_login_dispatch_allowed(task)

        self.fixture.enable_policy(verified_models=["unverified-model"])
        dr._assert_login_dispatch_allowed(self.fixture.load())

    def test_registered_project_requires_explicit_opt_in(self):
        self.fixture.bind_registered_project(project_id="PROJECT-OWNED")
        self.fixture.enable_policy(project_ids=[])
        with self.assertRaisesRegex(dr.RoomError, "disabled"):
            dr._assert_login_dispatch_allowed(self.fixture.load())

        self.fixture.enable_policy(
            project_ids=[],
            include_registered_projects=True,
        )
        dr._assert_login_dispatch_allowed(self.fixture.load())

    def test_registered_project_must_match_boss_checkpoint(self):
        self.fixture.bind_registered_project(
            project_id="PROJECT-OWNED",
            task_checkpoint=self.fixture.root / "PROJECTS/WRONG/checkpoint.json",
        )
        self.fixture.enable_policy(
            project_ids=[],
            include_registered_projects=True,
        )
        with self.assertRaisesRegex(dr.RoomError, "disabled"):
            dr._assert_login_dispatch_allowed(self.fixture.load())

    def test_unregistered_project_is_not_enabled_by_registered_rollout(self):
        self.fixture.task_data["project_id"] = "PROJECT-UNREGISTERED"
        self.fixture.task_data["project_checkpoint"] = str(
            self.fixture.root / "PROJECTS/PROJECT-UNREGISTERED/checkpoint.json"
        )
        self.fixture.write_task()
        self.fixture.enable_policy(
            project_ids=[],
            include_registered_projects=True,
        )
        with self.assertRaisesRegex(dr.RoomError, "disabled"):
            dr._assert_login_dispatch_allowed(self.fixture.load())

    def test_excluded_project_denies_explicit_and_registered_allowlists(self):
        self.fixture.enable_policy(excluded_project_ids=["PROJECT-LOGIN"])
        with self.assertRaisesRegex(dr.RoomError, "disabled"):
            dr._assert_login_dispatch_allowed(self.fixture.load())

        self.fixture.bind_registered_project(project_id="PROJECT-OWNED")
        self.fixture.enable_policy(
            project_ids=[],
            include_registered_projects=True,
            excluded_project_ids=["PROJECT-OWNED"],
        )
        with self.assertRaisesRegex(dr.RoomError, "disabled"):
            dr._assert_login_dispatch_allowed(self.fixture.load())

    def test_admission_has_one_synthetic_account_without_key_inventory(self):
        self.fixture.enable_policy()
        keys = dr._admission_keys(self.fixture.root)
        self.assertEqual(len(keys), 1)
        self.assertEqual(
            keys,
            [
                {
                    "id": dr.LOGIN_ACCOUNT_KEY_ID,
                    "provider": dr.LOGIN_PROVIDER,
                    "enabled": True,
                    "max_concurrency": 1,
                    "synthetic_account_pool": True,
                }
            ],
        )

    def test_login_config_uses_exact_isolated_home_and_default_model(self):
        self.fixture.enable_policy()
        task = self.fixture.load()
        template = REPO_ROOT / "config/templates/worker-login.toml"
        worker_home = dr.materialize_login_worker_home(
            task,
            template=template,
            root=self.fixture.root,
        )
        self.assertEqual(
            worker_home,
            (self.fixture.root / "config/codex/fallback-login").resolve(),
        )
        self.assertNotEqual(
            worker_home,
            (self.fixture.root / "config/codex/boss").resolve(),
        )
        self.assertFalse((worker_home / "auth.json").exists())
        self.assertEqual(worker_home.stat().st_mode & 0o777, 0o700)
        config_path = worker_home / "config.toml"
        self.assertEqual(config_path.stat().st_mode & 0o777, 0o600)
        import tomllib

        config = tomllib.loads(config_path.read_text(encoding="utf-8"))
        self.assertEqual(config["model_provider"], "openai")
        self.assertEqual(config["forced_login_method"], "chatgpt")
        self.assertEqual(config["cli_auth_credentials_store"], "file")
        self.assertNotIn("model", config)
        self.assertNotIn("deepseek", config.get("model_providers", {}))
        self.assertNotIn("model_catalog_json", config)
        self.assertFalse(config["agents"]["enabled"])
        self.assertEqual(config["web_search"], "disabled")
        self.assertIn("OPENAI_API_KEY", config["shell_environment_policy"]["exclude"])

    def test_verified_explicit_account_model_is_rendered(self):
        self.fixture.task_data["worker"]["model"] = "verified-model"
        self.fixture.write_task()
        self.fixture.enable_policy(verified_models=["verified-model"])
        task = self.fixture.load()
        worker_home = dr.materialize_login_worker_home(
            task,
            template=REPO_ROOT / "config/templates/worker-login.toml",
            root=self.fixture.root,
        )
        import tomllib

        config = tomllib.loads(
            (worker_home / "config.toml").read_text(encoding="utf-8")
        )
        self.assertEqual(config["model"], "verified-model")

    def test_login_status_uses_real_executable_and_sanitized_home(self):
        self.fixture.enable_policy()
        task = self.fixture.load()
        worker_home = dr.materialize_login_worker_home(
            task,
            template=REPO_ROOT / "config/templates/worker-login.toml",
            root=self.fixture.root,
        )
        binary = self.fixture.root / "codex"
        binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        binary.chmod(0o755)
        completed = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout="Logged in using ChatGPT SECRET-RAW-OUTPUT\n",
            stderr="",
        )
        with (
            mock.patch.object(dr, "codex_binary", return_value=str(binary)),
            mock.patch.object(dr.subprocess, "run", return_value=completed) as run_mock,
        ):
            receipt = dr.login_status_receipt(task, worker_home)
        self.assertEqual(receipt["state"], "CHATGPT_AUTHENTICATED")
        self.assertIs(receipt["ready"], True)
        self.assertEqual(receipt["exit_code"], 0)
        serialized = json.dumps(receipt)
        self.assertNotIn("SECRET-RAW-OUTPUT", serialized)
        self.assertNotIn("stdout", receipt)
        self.assertNotIn("stderr", receipt)
        command = run_mock.call_args.args[0]
        env = run_mock.call_args.kwargs["env"]
        self.assertEqual(command, [str(binary.resolve()), "login", "status"])
        self.assertEqual(env["CODEX_HOME"], str(worker_home))
        self.assertNotIn("OPENAI_API_KEY", env)
        self.assertNotIn("DEEPSEEK_API_KEY", env)

    def test_non_chatgpt_success_exit_is_not_ready(self):
        self.fixture.enable_policy()
        task = self.fixture.load()
        worker_home = dr.materialize_login_worker_home(
            task,
            template=REPO_ROOT / "config/templates/worker-login.toml",
            root=self.fixture.root,
        )
        completed = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout="Logged in using an API key\n",
            stderr="",
        )
        with (
            mock.patch.object(dr, "codex_binary", return_value="/bin/true"),
            mock.patch.object(dr.subprocess, "run", return_value=completed),
        ):
            receipt = dr.login_status_receipt(task, worker_home)
        self.assertEqual(receipt["state"], "NON_CHATGPT_AUTH")
        self.assertIs(receipt["ready"], False)

    @unittest.skipUnless(shutil.which("codex"), "stock Codex CLI is unavailable")
    def test_stock_cli_current_version_unauthed_stage_home_and_strict_config(self):
        self.fixture.enable_policy()
        task = self.fixture.load()
        version = subprocess.run(
            [dr.codex_binary(), "--version"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(version.returncode, 0)
        self.assertRegex(
            version.stdout + version.stderr,
            r"codex-cli \d+\.\d+\.\d+",
        )
        worker_home = dr.materialize_login_worker_home(
            task,
            template=REPO_ROOT / "config/templates/worker-login.toml",
            root=self.fixture.root,
        )
        dr.strict_config_preflight(task, worker_home)
        receipt = dr.login_status_receipt(task, worker_home)
        self.assertEqual(receipt["state"], "NOT_LOGGED_IN")
        self.assertIs(receipt["ready"], False)
        self.assertEqual(receipt["worker_home"], str(worker_home))

    def test_default_account_model_has_no_unverified_context_policy(self):
        task = self.fixture.load()
        self.assertIsNone(dr._context_policy_for_task(task))

    def test_thread_start_uses_openai_default_model_without_shared_auth(self):
        self.fixture.enable_policy()
        task = self.fixture.load()
        ws = FakeWebSocket(
            {
                "id": 2,
                "result": {
                    "modelProvider": "openai",
                    "model": "account-default",
                    "thread": {"id": "thread-login"},
                },
            }
        )
        with mock.patch.object(
            dr,
            "_load_credential_helper",
            side_effect=AssertionError("DeepSeek helper must not run"),
        ):
            response = dr.thread_start(ws, task)
        self.assertEqual(response["modelProvider"], "openai")
        params = ws.sent[0]["params"]
        self.assertEqual(params["modelProvider"], "openai")
        self.assertNotIn("model", params)
        self.assertEqual(params["cwd"], str(task.cwd))

    def test_login_rpc_failure_skips_deepseek_classifier(self):
        self.fixture.enable_policy()
        task = self.fixture.load()
        ws = FakeWebSocket(
            {
                "id": 2,
                "error": {
                    "code": "not_logged_in",
                    "type": "authentication",
                },
            }
        )
        with mock.patch.object(
            dr,
            "_load_credential_helper",
            side_effect=AssertionError("DeepSeek helper must not run"),
        ):
            with self.assertRaisesRegex(dr.RoomError, "RPC failed"):
                dr.thread_start(ws, task)

    def test_login_binding_is_sticky_to_synthetic_provider_reservation(self):
        self.fixture.enable_policy()
        task = self.fixture.load()
        store = AdmissionStore(
            self.fixture.root,
            resource_provider=lambda: dict(RESOURCE_SNAPSHOT),
        )
        store.register_tasks([dr._admission_task_record(task)])
        reservation = store.try_acquire(
            task.task_id,
            keys=dr._admission_keys(self.fixture.root),
            owner="login-test",
        )
        self.assertIsNotNone(reservation)
        self.assertEqual(reservation["key_id"], dr.LOGIN_ACCOUNT_KEY_ID)
        self.assertEqual(reservation["provider"], dr.LOGIN_PROVIDER)
        runtime = {
            "reservation_id": reservation["reservation_id"],
            "credential_binding": dr._runtime_credential_binding(
                task,
                dr.LOGIN_ACCOUNT_KEY_ID,
            ),
            "worker_home": str(self.fixture.root / "config/codex/fallback-login"),
        }
        with mock.patch.object(
            dr,
            "_load_credential_helper",
            side_effect=AssertionError("DeepSeek helper must not run"),
        ):
            returned = dr._verify_runtime_credential(task, runtime)
        self.assertIs(returned, runtime)
        self.assertNotIn("credential_slot", runtime["credential_binding"])
        runtime["credential_binding"]["credential_slot"] = 1
        with self.assertRaisesRegex(dr.RoomError, "immutable account pool"):
            dr._verify_runtime_credential(task, runtime)

    def test_login_materialization_fails_closed_without_official_login(self):
        self.fixture.enable_policy()
        task = self.fixture.load()
        store = AdmissionStore(
            self.fixture.root,
            resource_provider=lambda: dict(RESOURCE_SNAPSHOT),
        )
        store.register_tasks([dr._admission_task_record(task)])
        reservation = store.try_acquire(
            task.task_id,
            keys=dr._admission_keys(self.fixture.root),
            owner="login-closed-test",
        )
        runtime = {
            "reservation_id": reservation["reservation_id"],
            "credential_binding": dr._runtime_credential_binding(
                task,
                dr.LOGIN_ACCOUNT_KEY_ID,
            ),
        }
        with (
            mock.patch.object(
                dr,
                "materialize_login_worker_home",
                return_value=self.fixture.root / "config/codex/fallback-login",
            ),
            mock.patch.object(
                dr,
                "login_status_receipt",
                return_value={
                    "state": "NOT_LOGGED_IN",
                    "ready": False,
                    "exit_code": 1,
                },
            ),
        ):
            with self.assertRaisesRegex(dr.RoomError, "ChatGPT login is required"):
                dr._materialize_bound_worker_home(task, runtime)

    def test_provider_key_filter_keeps_login_and_legacy_deepseek_separate(self):
        keys = [
            {
                "id": "deepseek-key",
                "provider": "deepseek",
                "max_concurrency": 1,
            },
            {
                "id": dr.LOGIN_ACCOUNT_KEY_ID,
                "provider": dr.LOGIN_PROVIDER,
                "max_concurrency": 1,
            },
        ]
        self.fixture.enable_policy()
        login_task = self.fixture.load()
        store = AdmissionStore(
            self.fixture.root,
            resource_provider=lambda: dict(RESOURCE_SNAPSHOT),
        )
        login_record = dr._admission_task_record(login_task)
        store.register_tasks([login_record])
        login_public = next(
            row for row in store.read_queue()["tasks"]
            if row["task_id"] == login_task.task_id
        )
        _, login_reservation = dr._acquire_task(
            login_task,
            store,
            keys,
            False,
            login_public,
        )
        self.assertEqual(login_reservation["key_id"], dr.LOGIN_ACCOUNT_KEY_ID)
        self.assertEqual(login_reservation["provider"], dr.LOGIN_PROVIDER)
        store.release(
            login_reservation["reservation_id"],
            owner=login_reservation["owner"],
            owned_processes_stopped=True,
        )

        legacy_root = self.fixture.root / "legacy-worktree"
        legacy_root.mkdir()
        legacy_data = copy.deepcopy(self.fixture.task_data)
        legacy_data.update(
            {
                "task_id": "LEGACY-DEEPSEEK",
                "provider": "deepseek",
                "cwd": str(legacy_root),
                "worktree": str(legacy_root),
                "worker": {
                    "model": "deepseek-flash",
                    "credential_slot": 1,
                },
            }
        )
        legacy_dir = self.fixture.root / "tasks/LEGACY-DEEPSEEK"
        legacy_dir.mkdir()
        legacy_data["result_path"] = str(legacy_dir / "result.json")
        legacy_data["output_dirs"] = [str(legacy_dir)]
        legacy_path = legacy_dir / "task.json"
        legacy_path.write_text(json.dumps(legacy_data), encoding="utf-8")
        legacy_task = dr.load_task(legacy_path, root=self.fixture.root)
        legacy_record = dr._admission_task_record(legacy_task)
        legacy_record["provider"] = None
        store.register_tasks([legacy_record])
        legacy_public = next(
            row for row in store.read_queue()["tasks"]
            if row["task_id"] == legacy_task.task_id
        )
        _, legacy_reservation = dr._acquire_task(
            legacy_task,
            store,
            keys,
            False,
            legacy_public,
        )
        self.assertEqual(legacy_reservation["key_id"], "deepseek-key")
        self.assertEqual(legacy_reservation["provider"], "deepseek")

    def test_signed_out_login_queues_before_claiming_reservation(self):
        self.fixture.enable_policy()
        task = self.fixture.load()
        store = AdmissionStore(
            self.fixture.root,
            resource_provider=lambda: dict(RESOURCE_SNAPSHOT),
        )
        store.register_tasks([dr._admission_task_record(task)])
        public = next(
            row for row in store.read_queue()["tasks"]
            if row["task_id"] == task.task_id
        )
        home = self.fixture.root / "config/codex/fallback-login"
        gate = {
            "schema_version": 1,
            "task_id": task.task_id,
            "attempt": task.attempt,
            "state": "AUTH_REQUIRED",
            "receipt": {
                "state": "NOT_LOGGED_IN",
                "ready": False,
                "exit_code": 1,
            },
            "checked_at": dr.utc_now(),
            "valid_until_epoch": dr.time.time() + 60,
            "worker_home": str(home.resolve()),
        }
        with (
            mock.patch.object(dr, "_login_auth_gate", return_value=(home, gate)),
            mock.patch.object(dr, "_acquire_task") as acquire_mock,
        ):
            runtime = dr._dispatch_claimed_task(
                task.path,
                root=self.fixture.root,
                scheduled=True,
                registered=public,
                keys=dr._admission_keys(self.fixture.root),
            )
        acquire_mock.assert_not_called()
        self.assertEqual(runtime["status"], "QUEUED")
        self.assertEqual(runtime["scheduler_state"], "WAITING_RESOURCE")
        self.assertEqual(runtime["login_auth_gate"]["state"], "AUTH_REQUIRED")
        self.assertNotIn("reservation_id", runtime)
        self.assertEqual(store.read_queue()["reservations"], {})

    def test_auth_required_gate_is_reused_until_bounded_recheck(self):
        self.fixture.enable_policy()
        task = self.fixture.load()
        home = self.fixture.root / "config/codex/fallback-login"
        runtime = {
            "login_auth_gate": {
                "schema_version": 1,
                "task_id": task.task_id,
                "attempt": task.attempt,
                "state": "AUTH_REQUIRED",
                "receipt": {"state": "NOT_LOGGED_IN", "ready": False},
                "checked_at": dr.utc_now(),
                "valid_until_epoch": dr.time.time() + 60,
                "worker_home": str(home.resolve()),
            }
        }
        with (
            mock.patch.object(dr, "materialize_login_worker_home") as materialize_mock,
            mock.patch.object(dr, "login_status_receipt") as status_mock,
        ):
            selected_home, gate = dr._login_auth_gate(task, runtime)
        self.assertEqual(selected_home, home.resolve())
        self.assertEqual(gate["state"], "AUTH_REQUIRED")
        materialize_mock.assert_not_called()
        status_mock.assert_not_called()

    def test_two_login_candidates_preclaim_read_only_without_materializing(self):
        self.fixture.enable_policy()
        first = self.fixture.load()
        home = dr.materialize_login_worker_home(
            first,
            template=REPO_ROOT / "config/templates/worker-login.toml",
            root=self.fixture.root,
        )
        second_data = copy.deepcopy(self.fixture.task_data)
        second_data["task_id"] = "LOGIN-TASK-2"
        second_dir = self.fixture.root / "tasks/LOGIN-TASK-2"
        second_dir.mkdir()
        second_data["result_path"] = str(second_dir / "result.json")
        second_data["output_dirs"] = [str(second_dir)]
        second_path = second_dir / "task.json"
        second_path.write_text(json.dumps(second_data), encoding="utf-8")
        second = dr.load_task(second_path, root=self.fixture.root)
        ready = {
            "state": "CHATGPT_AUTHENTICATED",
            "ready": True,
            "exit_code": 0,
            "worker_home": str(home),
            "raw_output_persisted": False,
        }
        with (
            mock.patch.object(dr, "materialize_login_worker_home") as materialize_mock,
            mock.patch.object(
                dr,
                "login_status_receipt",
                return_value=ready,
            ),
        ):
            _, first_gate = dr._login_auth_gate(first, force=True)
            _, second_gate = dr._login_auth_gate(second, force=True)
        self.assertEqual(first_gate["state"], "READY")
        self.assertEqual(second_gate["state"], "READY")
        materialize_mock.assert_not_called()

    def test_missing_preclaimed_profile_queues_auth_required_read_only(self):
        self.fixture.enable_policy()
        task = self.fixture.load()
        with (
            mock.patch.object(dr, "materialize_login_worker_home") as materialize_mock,
            mock.patch.object(dr, "login_status_receipt") as status_mock,
        ):
            home, gate = dr._login_auth_gate(task, force=True)
        self.assertEqual(home, dr._login_home(task))
        self.assertEqual(gate["state"], "AUTH_REQUIRED")
        self.assertEqual(gate["receipt"]["state"], "PROFILE_REQUIRED")
        materialize_mock.assert_not_called()
        status_mock.assert_not_called()

    def test_admitted_login_gate_renders_only_for_active_account_owner(self):
        self.fixture.enable_policy()
        task = self.fixture.load()
        store = AdmissionStore(
            self.fixture.root,
            resource_provider=lambda: dict(RESOURCE_SNAPSHOT),
        )
        store.register_tasks([dr._admission_task_record(task)])
        reservation = store.try_acquire(
            task.task_id,
            keys=dr._admission_keys(self.fixture.root),
            owner="admitted-owner",
        )
        runtime = {"reservation_owner": reservation["owner"]}
        home = self.fixture.root / "config/codex/fallback-login"
        ready = {
            "state": "CHATGPT_AUTHENTICATED",
            "ready": True,
            "exit_code": 0,
            "worker_home": str(home.resolve()),
            "raw_output_persisted": False,
        }
        with (
            mock.patch.object(
                dr,
                "materialize_login_worker_home",
                return_value=home.resolve(),
            ) as materialize_mock,
            mock.patch.object(dr, "login_status_receipt", return_value=ready),
        ):
            selected, gate = dr._admitted_login_gate(task, runtime, reservation)
        self.assertEqual(selected, home.resolve())
        self.assertEqual(gate["state"], "READY")
        self.assertEqual(materialize_mock.call_count, 1)
        foreign = dict(reservation, task_id="OTHER-TASK")
        with (
            mock.patch.object(dr, "materialize_login_worker_home") as foreign_mock,
            mock.patch.object(dr, "login_status_receipt"),
        ):
            with self.assertRaisesRegex(dr.RoomError, "active account reservation"):
                dr._admitted_login_gate(task, runtime, foreign)
        foreign_mock.assert_not_called()

    def test_auth_race_after_claim_releases_and_queues_without_launch(self):
        self.fixture.enable_policy()
        task = self.fixture.load()
        store = AdmissionStore(
            self.fixture.root,
            resource_provider=lambda: dict(RESOURCE_SNAPSHOT),
        )
        store.register_tasks([dr._admission_task_record(task)])
        public = next(
            row for row in store.read_queue()["tasks"]
            if row["task_id"] == task.task_id
        )
        home = (self.fixture.root / "config/codex/fallback-login").resolve()
        ready = {
            "schema_version": 1,
            "task_id": task.task_id,
            "attempt": task.attempt,
            "state": "READY",
            "receipt": {
                "state": "CHATGPT_AUTHENTICATED",
                "ready": True,
                "exit_code": 0,
            },
            "checked_at": dr.utc_now(),
            "valid_until_epoch": dr.time.time() + 60,
            "worker_home": str(home),
        }
        changed = copy.deepcopy(ready)
        changed.update(
            {
                "state": "AUTH_REQUIRED",
                "receipt": {
                    "state": "NOT_LOGGED_IN",
                    "ready": False,
                    "exit_code": 1,
                },
            }
        )
        with (
            mock.patch.object(dr, "_login_auth_gate", return_value=(home, ready)),
            mock.patch.object(dr, "AdmissionStore", return_value=store),
            mock.patch.object(
                dr,
                "_admitted_login_gate",
                return_value=(home, changed),
            ),
            mock.patch.object(dr, "start_server") as start_mock,
        ):
            runtime = dr._dispatch_claimed_task(
                task.path,
                root=self.fixture.root,
                scheduled=True,
                registered=public,
                keys=dr._admission_keys(self.fixture.root),
            )
        self.assertEqual(runtime["status"], "QUEUED")
        self.assertEqual(runtime["login_auth_gate"]["state"], "AUTH_REQUIRED")
        self.assertNotIn("reservation_id", runtime)
        self.assertIn("login_auth_release", runtime)
        self.assertEqual(
            store.read_queue()["reservations"][
                runtime["login_auth_release"]["reservation_id"]
            ]["state"],
            "released",
        )
        start_mock.assert_not_called()

    def test_sticky_login_followup_reuses_profile_without_rerender(self):
        self.fixture.enable_policy()
        task = self.fixture.load()
        home = dr.materialize_login_worker_home(
            task,
            template=REPO_ROOT / "config/templates/worker-login.toml",
            root=self.fixture.root,
        )
        store = AdmissionStore(
            self.fixture.root,
            resource_provider=lambda: dict(RESOURCE_SNAPSHOT),
        )
        store.register_tasks([dr._admission_task_record(task)])
        reservation = store.try_acquire(
            task.task_id,
            keys=dr._admission_keys(self.fixture.root),
            owner="sticky-profile-owner",
        )
        runtime = {
            "attempt": task.attempt,
            "reservation_id": reservation["reservation_id"],
            "reservation_owner": reservation["owner"],
            "reservation_attempt": reservation["attempt"],
            "reservation_binding": dr._reservation_identity_binding(
                task,
                reservation,
            ),
            "credential_binding": dr._runtime_credential_binding(
                task,
                dr.LOGIN_ACCOUNT_KEY_ID,
            ),
            "worker_home": str(home),
        }
        ready = {
            "state": "CHATGPT_AUTHENTICATED",
            "ready": True,
            "exit_code": 0,
            "worker_home": str(home),
            "raw_output_persisted": False,
        }
        with (
            mock.patch.object(dr, "materialize_login_worker_home") as materialize_mock,
            mock.patch.object(dr, "login_status_receipt", return_value=ready),
        ):
            selected = dr._materialize_bound_worker_home(task, runtime)
        self.assertEqual(selected, home)
        self.assertEqual(runtime["login_auth_gate"]["state"], "READY")
        materialize_mock.assert_not_called()

    def test_login_followup_keeps_original_reservation_and_archives_it(self):
        self.fixture.enable_policy()
        task = self.fixture.load()
        store = AdmissionStore(
            self.fixture.root,
            resource_provider=lambda: dict(RESOURCE_SNAPSHOT),
        )
        store.register_tasks([dr._admission_task_record(task)])
        reservation = store.try_acquire(
            task.task_id,
            keys=dr._admission_keys(self.fixture.root),
            owner="login-followup",
        )
        runtime = {
            "schema_version": 1,
            "task_id": task.task_id,
            "attempt": 1,
            "thread_id": "thread-login-followup",
            "turn_id": "turn-login-followup",
            "status": "READY_FOR_REVIEW",
            "controller_mode": "admission",
            "reservation_id": reservation["reservation_id"],
            "reservation_owner": reservation["owner"],
            "reservation_attempt": 1,
            "reservation_binding": dr._reservation_identity_binding(
                task,
                reservation,
            ),
            "credential_binding": dr._runtime_credential_binding(
                task,
                dr.LOGIN_ACCOUNT_KEY_ID,
            ),
            "worker_home": str(self.fixture.root / "config/codex/fallback-login"),
            "model": "account-default",
            "model_provider": "openai",
            "login_effective_model": "account-default",
            "login_effective_provider": "openai",
        }
        dr.save_runtime(task, runtime)
        instruction = self.fixture.root / "followup.md"
        instruction.write_text("Continue the Login follow-up.\n", encoding="utf-8")
        new_task = dr._suspend_previous_attempt(task, instruction)
        archived = dr.read_json(
            task.task_dir / "attempts/1/runtime.json"
        )
        self.assertEqual(archived["reservation_id"], reservation["reservation_id"])
        self.assertEqual(archived["reservation_attempt"], 1)
        self.assertEqual(new_task.attempt, 2)
        runtime["attempt"] = 2
        dr.save_runtime(new_task, runtime)
        returned = dr._verify_runtime_credential(new_task, runtime)
        self.assertIs(returned, runtime)
        self.assertEqual(runtime["reservation_attempt"], 1)
        self.assertEqual(runtime["reservation_id"], reservation["reservation_id"])
        new_task.provider = "deepseek"
        with self.assertRaisesRegex(dr.RoomError, "provider changed"):
            dr._verify_runtime_credential(new_task, runtime)
        new_task.provider = dr.LOGIN_PROVIDER
        runtime["reservation_binding"]["provider"] = "deepseek"
        with self.assertRaisesRegex(dr.RoomError, "archived reservation binding"):
            dr._verify_runtime_credential(new_task, runtime)

    def test_effective_login_identity_is_persisted_without_extra_response_data(self):
        self.fixture.enable_policy()
        task = self.fixture.load()
        runtime = {}
        dr._record_thread_identity(
            runtime,
            task,
            {
                "model": "gpt-account\nmodel",
                "modelProvider": "openai",
                "rawAuth": "must-not-persist",
            },
        )
        self.assertEqual(runtime["model"], "gpt-accountmodel")
        self.assertEqual(runtime["model_provider"], "openai")
        self.assertEqual(runtime["login_effective_model"], "gpt-accountmodel")
        self.assertEqual(runtime["login_effective_provider"], "openai")
        self.assertNotIn("rawAuth", runtime)

    def test_login_cua_is_limited_to_existing_text_only_route(self):
        self.fixture.task_data.update(
            {
                "role": "qa",
                "tools": {
                    "cli": [],
                    "mcp": [dr.cua.MCP_ID],
                    "skills": [dr.cua.SKILL_ID],
                },
                "cua": {
                    "app": str(self.fixture.app),
                    "pid": 12345,
                    "window_id": 67890,
                    "launch_id": "1234567890",
                    "state_id": "ready",
                    "evidence_dir": str(self.fixture.evidence_dir),
                    "model_images": False,
                    "capabilities": ["observe"],
                },
                "resource_claims": {
                    "cua:app:com.example.login-fixture": "EXCLUSIVE",
                    "cua:window:12345:67890": "EXCLUSIVE",
                    "cua:state:ready": "EXCLUSIVE",
                },
            }
        )
        self.fixture.write_task()
        task = self.fixture.load()
        scope = dr.cua.task_scope(task)
        self.assertEqual(scope["capabilities"], frozenset({"observe"}))
        skill = self.fixture.root / dr.cua.SKILL
        skill.parent.mkdir(parents=True)
        skill.write_text("# staged CUA skill\n", encoding="utf-8")
        worker_home = dr.materialize_login_worker_home(
            task,
            template=REPO_ROOT / "config/templates/worker-login.toml",
            root=self.fixture.root,
        )
        import tomllib

        config = tomllib.loads(
            (worker_home / "config.toml").read_text(encoding="utf-8")
        )
        mcp = config["mcp_servers"][dr.cua.MCP_ID]
        self.assertIn("--text-only", mcp["args"])
        self.assertNotIn("model", config)
        task.data["cua"]["model_images"] = True
        with self.assertRaisesRegex(dr.cua.ScopeError, "text-only"):
            dr.cua.task_scope(task)


if __name__ == "__main__":
    unittest.main()
