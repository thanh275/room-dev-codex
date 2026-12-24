from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest


STAGE = Path(__file__).resolve().parents[1]
SCRIPTS = STAGE / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import devroom_worker_fallback_dispatch as dispatch_module


def canonical_sha(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True).encode("utf-8")
    ).hexdigest()


def file_sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


class FakeTask:
    def __init__(self, path):
        self.path = Path(path)
        self.task_dir = self.path.parent
        self.data = json.loads(self.path.read_text(encoding="utf-8"))
        self.task_id = self.data["task_id"]
        self.project_id = self.data["project_id"]
        self.attempt = self.data["attempt"]
        self.cwd = Path(self.data["cwd"])
        self.output_dirs = [Path(value) for value in self.data["output_dirs"]]
        self.result_path = Path(self.data["result_path"])
        self.provider = self.data.get("provider", "deepseek")
        self.root = self.path.parents[2]


class FakeAdmissionStore:
    queue = None

    def __init__(self, root):
        self.root = root

    def read_queue(self):
        return copy.deepcopy(type(self).queue)


class FakeRegistry:
    def __init__(self, boss):
        self.boss = copy.deepcopy(boss)

    def binding(self, thread_id):
        return copy.deepcopy(self.boss) if self.boss["thread_id"] == thread_id else None

    def lock(self, name, *, exclusive=True, nonblocking=False):
        return _NullLock()


class _NullLock:
    def __enter__(self):
        return None

    def __exit__(self, exc_type, exc, traceback):
        return False


class FakeController:
    ROOT = None
    AdmissionStore = FakeAdmissionStore

    def __init__(self, root):
        self.ROOT = Path(root)
        self.dispatch_calls = []

    def load_task(self, path, root=None):
        return FakeTask(path)

    def runtime_path(self, task):
        return task.task_dir / "runtime.json"

    def load_runtime(self, task):
        return json.loads((task.task_dir / "runtime.json").read_text(encoding="utf-8"))

    def _process_exit_receipt(self, runtime):
        return {"stopped": True, "processes": [], "probe_complete": True}

    def atomic_write_json(self, path, value):
        write_json(path, value)

    def dispatch(self, path):
        self.dispatch_calls.append(Path(path))
        return {"task_id": FakeTask(path).task_id, "attempt": 1, "status": "QUEUED"}


class Fixture:
    def __init__(self, root):
        self.root = Path(root)
        self.project = "project-1"
        self.source_id = "SOURCE-TASK"
        self.worktree = self.root / "runtime/staging/project-1/SOURCE-TASK"
        self.worktree.mkdir(parents=True)
        self.reports = self.root / "reports"
        self.reports.mkdir()
        self.config = self.root / "config"
        self.config.mkdir()
        self.failure_proof = self.reports / "provider-failure.json"
        write_json(
            self.failure_proof,
            {
                "provider": "deepseek",
                "capability": "provider.reasoning@1",
                "result": "unsupported",
            },
        )
        self.deepseek_probe = self.reports / "deepseek-probe.json"
        write_json(
            self.deepseek_probe,
            {
                "provider": "deepseek",
                "status": "UNSUPPORTED",
                "source_url": "https://provider.example/docs/reasoning",
                "version": "2026-12",
            },
        )
        self.openai_probe = self.reports / "openai-probe.json"
        write_json(self.openai_probe, {"provider": "openai-login", "status": "SUPPORTED"})
        self._write_capability_registry()
        self.task_dir = self.root / "tasks" / self.source_id
        self.task_dir.mkdir(parents=True)
        self.checkpoint = self.root / "PROJECTS" / self.project / "checkpoint.json"
        self.task = {
            "schema_version": 1,
            "task_id": self.source_id,
            "attempt": 1,
            "project_id": self.project,
            "project_checkpoint": str(self.checkpoint),
            "work_id": "work-1",
            "role": "builder",
            "provider": "deepseek",
            "worker": {
                "model": "deepseek-flash",
                "credential_slot": 7,
                "credential_key_id": "deepseek-key-slot-7",
            },
            "cwd": str(self.worktree),
            "worktree": str(self.worktree),
            "read_paths": [str(self.worktree / "src")],
            "write_paths": [
                str(self.worktree / "src/result.py"),
                str(self.task_dir / "result.json"),
                str(self.task_dir / "evidence"),
            ],
            "result_path": str(self.task_dir / "result.json"),
            "output_dirs": [str(self.task_dir), str(self.task_dir / "evidence")],
            "acceptance": [
                {
                    "id": "CHECK",
                    "requirement": "focused",
                    "command_argv": [
                        sys.executable,
                        "--result",
                        str(self.task_dir / "result.json"),
                        f"--evidence={self.task_dir / 'evidence/output.json'}",
                        str(self.worktree / "src/input.json"),
                    ],
                    "cwd": str(self.task_dir / "work"),
                }
            ],
            "cleanup": [],
            "shared_resources": [],
            "dependencies": [],
            "resource_requirements": {
                "cpu": 1,
                "memory_mb": 256,
                "disk_mb": 128,
            },
        }
        self.source_path = self.task_dir / "task.json"
        write_json(self.source_path, self.task)
        write_json(
            self.task_dir / "runtime.json",
            {
                "task_id": self.source_id,
                "attempt": 1,
                "status": "FAILED",
                "reservation_id": "reservation-1",
                "controller_mode": "admission",
            },
        )
        self.packet_sha = canonical_sha(self.task)
        self.boss = {
            "boss_id": "boss-0123456789abcdef",
            "thread_id": "12345678-1234-1234-1234-123456789abc",
            "project_id": self.project,
            "workspace": str(self.root),
            "checkpoint": str(self.checkpoint),
            "generation": 1,
            "status": "ACTIVE",
        }
        self.registry = FakeRegistry(self.boss)
        FakeAdmissionStore.queue = {
            "tasks": [
                {
                    "task_id": self.source_id,
                    "project_id": self.project,
                    "attempt": 1,
                    "packet_sha256": self.packet_sha,
                    "accepted": False,
                    "reservation_ids": [],
                    "worktree": str(self.worktree),
                    "write_scopes": [
                        {"absolute": str(self.worktree / "src/result.py")}
                    ],
                }
            ],
            "reservations": {
                "reservation-1": {
                    "reservation_id": "reservation-1",
                    "task_id": self.source_id,
                    "project_id": self.project,
                    "attempt": 1,
                    "state": "released",
                    "lease_state": "released",
                    "released_at": "2026-12-11T00:00:00Z",
                    "release_proof": "owned_processes_stopped",
                }
            },
        }

    def _write_capability_registry(self):
        write_json(
            self.config / "worker-capabilities.json",
            {
                "schema_version": 1,
                "providers": {
                    "deepseek": {
                        "capabilities": {
                            "provider.reasoning@1": {
                                "status": "UNSUPPORTED",
                                "empirical": False,
                                "documented": True,
                                "proof_ref": {
                                    "kind": "official_provider_docs",
                                    "id": "deepseek-probe",
                                    "path": str(self.deepseek_probe),
                                    "sha256": file_sha(self.deepseek_probe),
                                    "immutable": True,
                                    "provider": "deepseek",
                                    "capability": "provider.reasoning@1",
                                    "source_url": "https://provider.example/docs/reasoning",
                                    "version": "2026-12",
                                },
                            }
                        }
                    },
                    "openai-login": {
                        "capabilities": {
                            "provider.reasoning@1": {
                                "status": "SUPPORTED",
                                "empirical": True,
                                "documented": False,
                                "proof_ref": {
                                    "kind": "scoped_probe",
                                    "id": "openai-probe",
                                    "path": str(self.openai_probe),
                                    "sha256": file_sha(self.openai_probe),
                                    "immutable": True,
                                    "provider": "openai-login",
                                    "capability": "provider.reasoning@1",
                                    "scope": "task-capability",
                                },
                            }
                        }
                    },
                },
            },
        )

    def request(self):
        return {
            "source_task_id": self.source_id,
            "work_id": "work-1",
            "failure": {
                "category": "MODEL_CAPABILITY_LIMIT",
                "condition_key": "capability:provider.reasoning@1",
                "capability": "provider.reasoning@1",
            },
            "required_capabilities": ["provider.reasoning@1"],
            "attempts": [],
            "dependency": None,
            "fallback_login": {
                "account_id": "login-account-1",
            },
            "boss_review": {
                "decision": "APPROVED",
                "boss_id": self.boss["boss_id"],
                "thread_id": self.boss["thread_id"],
                "project_id": self.project,
                "task_id": self.source_id,
                "attempt": 1,
                "source_packet_sha256": self.packet_sha,
                "proof_ref": {
                    "kind": "official_provider_docs",
                    "id": "reviewed-provider-failure",
                    "path": str(self.failure_proof),
                    "sha256": file_sha(self.failure_proof),
                    "immutable": True,
                    "provider": "deepseek",
                    "capability": "provider.reasoning@1",
                    "source_url": "https://provider.example/docs/reasoning",
                    "version": "2026-12",
                },
            },
        }


class FallbackDispatchTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.fixture = Fixture(self.temporary.name)
        self.ctl = FakeController(self.fixture.root)

    def tearDown(self):
        self.temporary.cleanup()

    def call(self, request):
        return dispatch_module.dispatch_fallback(
            self.ctl,
            request,
            boss=self.fixture.boss,
            registry=self.fixture.registry,
            boss_lock_held=True,
        )

    def test_qualified_provider_proof_dispatches_exactly_once_then_replays(self):
        result = self.call(self.fixture.request())
        self.assertEqual(result["state"], "QUEUED")
        self.assertTrue(result["dispatched"])
        self.assertEqual(len(self.ctl.dispatch_calls), 1)
        packet_path = Path(result["task_path"])
        packet = json.loads(packet_path.read_text(encoding="utf-8"))
        self.assertEqual(packet["provider"], "openai-login")
        self.assertEqual(
            packet["worker"],
            {
                "type": "FALLBACK_LOGIN",
                "provider": "openai-login",
                "model": "default",
                "account_id": "login-account-1",
            },
        )
        self.assertNotIn("credential_slot", packet["worker"])
        self.assertNotIn("credential_key_id", packet["worker"])
        self.assertEqual(packet["fallback"]["source_packet_sha256"], self.fixture.packet_sha)
        self.assertEqual(packet["worker_type"], "FALLBACK_LOGIN")
        self.assertEqual(packet["cleanup"], [])
        self.assertEqual(
            packet["fallback"]["task_id"],
            "fallback-" + result["decision"]["successor"]["binding_sha256"][:24],
        )
        fallback_task_dir = packet_path.parent
        self.assertEqual(
            packet["output_dirs"],
            [
                str(fallback_task_dir),
                str(fallback_task_dir / "evidence"),
            ],
        )
        self.assertEqual(
            packet["result_path"],
            str(fallback_task_dir / "result.json"),
        )
        self.assertFalse(
            any(
                str(self.fixture.task_dir) in value
                for value in packet["write_paths"]
            )
        )
        self.assertEqual(
            packet["acceptance"][0]["command_argv"],
            [
                sys.executable,
                "--result",
                str(fallback_task_dir / "result.json"),
                f"--evidence={fallback_task_dir / 'evidence/output.json'}",
                str(self.fixture.worktree / "src/input.json"),
            ],
        )
        self.assertEqual(
            packet["acceptance"][0]["cwd"],
            str(fallback_task_dir / "work"),
        )

        replay = self.call(self.fixture.request())
        self.assertEqual(replay["state"], "ALREADY_DISPATCHED")
        self.assertFalse(replay["dispatched"])
        self.assertEqual(len(self.ctl.dispatch_calls), 1)

    def test_primary_packet_remaps_task_owned_outputs_and_cleanup(self):
        task = copy.deepcopy(self.fixture.task)
        task["cleanup"] = [
            {
                "path": str(self.fixture.task_dir / "scratch/task-only"),
                "artifact_id": "task-only",
                "recursive": True,
            },
            {
                "path": str(self.fixture.worktree / "scratch/source-only"),
                "artifact_id": "source-only",
                "recursive": True,
            },
        ]
        write_json(self.fixture.source_path, task)
        packet_sha = canonical_sha(task)
        FakeAdmissionStore.queue["tasks"][0]["packet_sha256"] = packet_sha
        request = self.fixture.request()
        request["boss_review"]["source_packet_sha256"] = packet_sha
        result = self.call(request)
        packet_path = Path(result["task_path"])
        packet = json.loads(packet_path.read_text(encoding="utf-8"))
        self.assertEqual(
            packet["cleanup"],
            [
                {
                    "path": str(packet_path.parent / "scratch/task-only"),
                    "artifact_id": "task-only",
                    "recursive": True,
                }
            ],
        )
        self.assertNotIn(
            str(self.fixture.worktree / "scratch/source-only"),
            json.dumps(packet),
        )

    def test_resource_wait_returns_policy_state_without_dispatch(self):
        request = self.fixture.request()
        request["failure"] = {
            "category": "resource_wait",
            "condition_key": "resource:disk",
        }
        result = self.call(request)
        self.assertEqual(result["state"], "WAIT_FOR_RESOURCE")
        self.assertFalse(result["dispatched"])
        self.assertEqual(self.ctl.dispatch_calls, [])

    def test_policy_restricted_returns_policy_stop_without_dispatch(self):
        request = self.fixture.request()
        request["failure"] = {
            "category": "policy",
            "condition_key": "policy:restricted",
        }
        request["activity_kind"] = "policy"
        result = self.call(request)
        self.assertEqual(result["state"], "POLICY_STOP")
        self.assertFalse(result["dispatched"])
        self.assertEqual(self.ctl.dispatch_calls, [])

    def test_active_writer_is_rejected(self):
        reservation = FakeAdmissionStore.queue["reservations"]["reservation-1"]
        reservation.update(
            {
                "state": "launched",
                "lease_state": "launched",
                "released_at": None,
                "release_proof": None,
            }
        )
        with self.assertRaisesRegex(
            dispatch_module.FallbackDispatchError, "unresolved writer lease"
        ):
            self.call(self.fixture.request())
        self.assertEqual(self.ctl.dispatch_calls, [])

    def test_worker_only_proof_is_rejected_without_dispatch(self):
        request = self.fixture.request()
        request["boss_review"]["decision"] = "PENDING"
        with self.assertRaisesRegex(
            dispatch_module.FallbackDispatchError, "explicitly approve"
        ):
            self.call(request)
        self.assertEqual(self.ctl.dispatch_calls, [])

    def test_capability_proof_sha_must_match_room_file(self):
        registry_path = self.fixture.config / "worker-capabilities.json"
        registry = json.loads(registry_path.read_text(encoding="utf-8"))
        registry["providers"]["openai-login"]["capabilities"][
            "provider.reasoning@1"
        ]["proof_ref"]["sha256"] = "0" * 64
        write_json(registry_path, registry)
        with self.assertRaisesRegex(
            dispatch_module.FallbackDispatchError, "does not match"
        ):
            self.call(self.fixture.request())
        self.assertEqual(self.ctl.dispatch_calls, [])

    def test_login_support_requires_scoped_probe_not_official_docs(self):
        registry_path = self.fixture.config / "worker-capabilities.json"
        registry = json.loads(registry_path.read_text(encoding="utf-8"))
        entry = registry["providers"]["openai-login"]["capabilities"][
            "provider.reasoning@1"
        ]
        entry.update({"empirical": False, "documented": True})
        entry["proof_ref"] = {
            "kind": "official_provider_docs",
            "id": "openai-docs",
            "path": str(self.fixture.openai_probe),
            "sha256": file_sha(self.fixture.openai_probe),
            "immutable": True,
            "provider": "openai-login",
            "capability": "provider.reasoning@1",
            "source_url": "https://provider.example/docs/reasoning",
            "version": "2026-12",
        }
        write_json(registry_path, registry)
        with self.assertRaisesRegex(
            dispatch_module.FallbackDispatchError,
            "login support requires an actual scoped probe",
        ):
            self.call(self.fixture.request())
        self.assertEqual(self.ctl.dispatch_calls, [])

    def test_unregistered_preflight_requires_no_writer_reservation(self):
        FakeAdmissionStore.queue = {"tasks": [], "reservations": {}}
        runtime_path = self.fixture.task_dir / "runtime.json"
        runtime_path.unlink()
        result = self.call(self.fixture.request())
        self.assertEqual(result["state"], "QUEUED")
        self.assertEqual(len(self.ctl.dispatch_calls), 1)
        packet = json.loads(Path(result["task_path"]).read_text(encoding="utf-8"))
        self.assertIs(packet["fallback"]["preflight_only"], True)
        self.assertIs(
            packet["fallback"]["source_writer_receipt"]["runtime_exists"],
            False,
        )
        self.assertIsNone(
            packet["fallback"]["source_writer_receipt"]["runtime_sha256"]
        )

    def test_missing_runtime_without_capability_preflight_fails_closed(self):
        FakeAdmissionStore.queue = {"tasks": [], "reservations": {}}
        (self.fixture.task_dir / "runtime.json").unlink()
        request = self.fixture.request()
        request["failure"] = {
            "category": "PROVIDER_API_LIMIT",
            "condition_key": "provider-api:limit",
        }
        request["boss_review"]["proof_ref"] = {
            "kind": "provider_api_limit",
            "id": "reviewed-api-limit",
            "path": str(self.fixture.failure_proof),
            "sha256": file_sha(self.fixture.failure_proof),
            "immutable": True,
            "provider": "deepseek",
        }
        with self.assertRaisesRegex(
            dispatch_module.FallbackDispatchError,
            "no terminal controller runtime receipt",
        ):
            self.call(request)
        self.assertEqual(self.ctl.dispatch_calls, [])

    def test_missing_runtime_preflight_rejects_stale_history(self):
        FakeAdmissionStore.queue = {"tasks": [], "reservations": {}}
        task = copy.deepcopy(self.fixture.task)
        task["attempt_history"] = [{"attempt": 1, "status": "FAILED"}]
        write_json(self.fixture.source_path, task)
        packet_sha = canonical_sha(task)
        request = self.fixture.request()
        request["boss_review"]["source_packet_sha256"] = packet_sha
        (self.fixture.task_dir / "runtime.json").unlink()
        with self.assertRaisesRegex(
            dispatch_module.FallbackDispatchError,
            "stale prior history",
        ):
            self.call(request)
        self.assertEqual(self.ctl.dispatch_calls, [])

    def test_missing_runtime_preflight_rejects_prior_attempts(self):
        FakeAdmissionStore.queue = {"tasks": [], "reservations": {}}
        request = self.fixture.request()
        request["attempts"] = [
            {"condition_key": "prior-model-attempt", "technical": True}
        ]
        (self.fixture.task_dir / "runtime.json").unlink()
        with self.assertRaisesRegex(
            dispatch_module.FallbackDispatchError,
            "no terminal controller runtime receipt",
        ):
            self.call(request)
        self.assertEqual(self.ctl.dispatch_calls, [])

    def test_canonical_provider_api_limit_is_eligible(self):
        request = self.fixture.request()
        request["failure"] = {
            "category": "PROVIDER_API_LIMIT",
            "condition_key": "provider-api:limit",
        }
        request["boss_review"]["proof_ref"] = {
            "kind": "provider_api_limit",
            "id": "reviewed-api-limit",
            "path": str(self.fixture.failure_proof),
            "sha256": file_sha(self.fixture.failure_proof),
            "immutable": True,
            "provider": "deepseek",
        }
        result = self.call(request)
        self.assertEqual(result["state"], "QUEUED")
        self.assertEqual(len(self.ctl.dispatch_calls), 1)

    def _synthetic_transport_request(self):
        task = copy.deepcopy(self.fixture.task)
        task["fallback_synthetic_parity"] = {
            "name": "synthetic-no-provider-transport-parity",
            "parity": True,
            "product": False,
            "provider": "none",
            "transport": "synthetic",
        }
        write_json(self.fixture.source_path, task)
        packet_sha = canonical_sha(task)
        FakeAdmissionStore.queue["tasks"][0]["packet_sha256"] = packet_sha
        request = self.fixture.request()
        request["boss_review"]["source_packet_sha256"] = packet_sha
        request["failure"] = {
            "category": "PROVIDER_TRANSPORT",
            "condition_key": "transport:synthetic-no-provider",
        }
        request["boss_review"]["proof_ref"] = {
            "kind": "known_transport_difference",
            "id": "reviewed-synthetic-transport",
            "path": str(self.fixture.failure_proof),
            "sha256": file_sha(self.fixture.failure_proof),
            "immutable": True,
            "provider": "deepseek",
            "transport": "synthetic-no-provider-transport-parity",
            "synthetic": True,
        }
        return request

    def test_exact_synthetic_transport_dispatches_login_successor(self):
        request = self._synthetic_transport_request()
        result = self.call(request)

        self.assertEqual(result["state"], "QUEUED")
        self.assertTrue(result["dispatched"])
        self.assertEqual(len(self.ctl.dispatch_calls), 1)
        packet = json.loads(Path(result["task_path"]).read_text(encoding="utf-8"))
        self.assertEqual(
            packet["fallback_synthetic_parity"],
            {
                "name": "synthetic-no-provider-transport-parity",
                "parity": True,
                "product": False,
                "provider": "none",
                "transport": "synthetic",
            },
        )
        self.assertIs(packet["fallback"]["proof_ref"]["synthetic"], True)
        self.assertIs(packet["fallback"]["review"]["proof_ref"]["synthetic"], True)
        self.assertEqual(packet["fallback"]["source_task_id"], self.fixture.source_id)
        self.assertEqual(packet["fallback"]["binding"]["work_id"], "work-1")
        self.assertEqual(packet["worker"]["type"], "FALLBACK_LOGIN")
        self.assertNotIn("product_task", packet)

        replay = self.call(request)
        self.assertEqual(replay["state"], "ALREADY_DISPATCHED")
        self.assertEqual(len(self.ctl.dispatch_calls), 1)

    def test_ordinary_synthetic_transport_stays_simulation_only(self):
        request = self.fixture.request()
        request["failure"] = {
            "category": "provider_transport",
            "condition_key": "transport:no-provider",
        }
        request["boss_review"]["proof_ref"] = {
            "kind": "known_transport_difference",
            "id": "reviewed-transport",
            "path": str(self.fixture.failure_proof),
            "sha256": file_sha(self.fixture.failure_proof),
            "immutable": True,
            "provider": "deepseek",
            "transport": "openai-login",
            "synthetic": True,
        }
        result = self.call(request)
        self.assertEqual(result["state"], "NO_FALLBACK")
        self.assertFalse(result["dispatched"])
        self.assertEqual(self.ctl.dispatch_calls, [])

    def test_synthetic_transport_rejects_active_product_or_lab_scope(self):
        request = self._synthetic_transport_request()
        task = copy.deepcopy(self.fixture.task)
        task["fallback_synthetic_parity"] = {
            "name": "synthetic-no-provider-transport-parity",
            "parity": True,
            "product": False,
            "provider": "none",
            "transport": "synthetic",
        }
        task["native"] = {"runner": "forbidden"}
        write_json(self.fixture.source_path, task)
        packet_sha = canonical_sha(task)
        FakeAdmissionStore.queue["tasks"][0]["packet_sha256"] = packet_sha
        request["boss_review"]["source_packet_sha256"] = packet_sha

        result = self.call(request)

        self.assertEqual(result["state"], "SIMULATION_ONLY")
        self.assertFalse(result["dispatched"])
        self.assertEqual(self.ctl.dispatch_calls, [])

    def test_synthetic_transport_requires_synthetic_reviewed_proof(self):
        request = self._synthetic_transport_request()
        request["boss_review"]["proof_ref"]["synthetic"] = False

        result = self.call(request)

        self.assertEqual(result["state"], "SIMULATION_ONLY")
        self.assertFalse(result["dispatched"])
        self.assertEqual(self.ctl.dispatch_calls, [])


if __name__ == "__main__":
    unittest.main()
