from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from devroom_admission import AdmissionStore  # noqa: E402
import devroom  # noqa: E402
from devroom_lab_handoff import (  # noqa: E402
    LabHandoffError,
    LabHandoffService,
    authorize_borrower_acquisition,
)
from devroom_resources import EXCLUSIVE, SHARED  # noqa: E402


RESOURCE_SNAPSHOT = {
    "cpu_total": 16,
    "cpu_count": 16,
    "cpu_available": 16,
    "cpu_busy": 0,
    "memory_total_mb": 16384,
    "memory_available_mb": 12288,
    "memory_used_mb": 4096,
    "memory_pressure": 0.05,
    "disk_total_mb": 100000,
    "disk_used_mb": 10000,
    "disk_free_mb": 90000,
    "unknowns": [],
}
KEYS = [{"id": "key-one", "provider": "deepseek", "max_concurrency": 8}]
ENVIRONMENT = "sample-lab-desktop"
LEGACY_RESERVATION = "RSV-LEGACY-S1"
LENDER_TASK = "SAMPLE-LAB-DESKTOP"
LENDER_PROJECT = "SAMPLE-LAB-DESKTOP"
BORROWER_PROJECT = "PROJECT-BORROWER"
VM_UUID = "11111111-2222-3333-4444-555555555555"
LENDER_LEDGER_RESERVATION = "RSV-LENDER-PRIOR"


def packet_digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def safe_terminal_runtime(
    *, task_id: str, reservation_id: str, attempt: int = 1
) -> dict:
    return {
        "task_id": task_id,
        "attempt": attempt,
        "status": "CLOSE_PENDING",
        "completion_status": "ACCEPTED",
        "reservation_id": reservation_id,
        "reservation_owner": "borrower-controller",
        "pid": None,
        "pid_fingerprint": None,
        "owned_processes": [],
        "process_exit_receipt": {
            "probe_complete": True,
            "stopped": True,
            "processes": [],
        },
        "request_end_receipt": {
            "state": "SERVER_EXIT_CONFIRMED",
            "thread_id": "thread-complete",
            "turn_id": "turn-complete",
        },
        "cleanup_receipt": {
            "schema_version": 1,
            "task_id": task_id,
            "plan_id": "explicit-empty-fixture",
            "proven": True,
            "applied": True,
            "results": [],
            "declaration": "explicit-empty",
        },
        "admission_release": {
            "reservation_id": reservation_id,
            "state": "released",
            "release_proof": "owned_processes_stopped",
        },
    }


class HandoffFixture:
    def __init__(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.projects = {
            LENDER_PROJECT: LENDER_TASK,
            BORROWER_PROJECT: "BORROWER-TASK",
            "PROJECT-PEER": "PEER-TASK",
            "PROJECT-DOCKER-B": "DOCKER-SHARED-B",
        }
        self.packets = {}
        self._write_registry()
        self.add_task(LENDER_PROJECT, LENDER_TASK, legacy_lender=True)
        self.add_task(BORROWER_PROJECT, "BORROWER-TASK", vm_job=True)
        self.add_task(
            "PROJECT-PEER",
            "PEER-TASK",
            shared_resources=[],
            lab_environment=None,
            vm_job=False,
        )
        self.add_task(
            "PROJECT-PEER",
            "DOCKER-SHARED-A",
            shared_resources=[],
            resource_claims={f"lab:environment:{ENVIRONMENT}": SHARED},
            vm_job=False,
        )
        self.add_task(
            "PROJECT-DOCKER-B",
            "DOCKER-SHARED-B",
            shared_resources=[],
            resource_claims={f"lab:environment:{ENVIRONMENT}": SHARED},
            vm_job=False,
        )
        self.add_task(
            BORROWER_PROJECT,
            "MANUAL-TASK",
            shared_resources=[f"lab:environment:{ENVIRONMENT}"],
            vm_job=False,
        )
        self._write_inventory()
        self.write_lender_terminal()
        self.write_borrower_queued("BORROWER-TASK")
        self.store().register_tasks(list(self.packets.values()))

    def close(self):
        self.temp.cleanup()

    def store(self):
        return AdmissionStore(
            self.root,
            clock=lambda: 1_800_000_000,
            resource_provider=lambda: copy.deepcopy(RESOURCE_SNAPSHOT),
        )

    def add_task(
        self,
        project: str,
        task_id: str,
        *,
        attempt: int = 1,
        shared_resources=None,
        resource_claims=None,
        lab_environment=ENVIRONMENT,
        legacy_lender: bool = False,
        vm_job: bool = True,
    ):
        worktree = self.root / "worktrees" / task_id
        output = self.root / "tasks" / task_id / "output"
        worktree.mkdir(parents=True, exist_ok=True)
        output.mkdir(parents=True, exist_ok=True)
        packet = {
            "task_id": task_id,
            "project_id": project,
            "attempt": attempt,
            "cwd": str(worktree),
            "worktree": str(worktree),
            "write_paths": [str(worktree)],
            "output_dirs": [str(output)],
            "shared_resources": list(shared_resources or []),
            "resource_claims": dict(resource_claims or {}),
            "provider": "deepseek",
            "resource_requirements": {
                "cpu": 1,
                "memory_mb": 256,
                "disk_mb": 100,
            },
        }
        if shared_resources is None:
            if legacy_lender or resource_claims:
                packet["shared_resources"] = []
            else:
                packet["shared_resources"] = [
                    f"lab:environment:{ENVIRONMENT}",
                    f"lab:reservation:{LEGACY_RESERVATION}",
                ]
        if lab_environment is not None:
            packet["lab_environment"] = lab_environment
        if not legacy_lender:
            packet["lab_request"] = {
                "platform": "macos",
                "arch": "arm64",
                "capabilities": [],
                "verified_only": False,
                "runner": VM_UUID if vm_job else None,
            }
        if vm_job:
            packet["lab"] = {
                "platform": "macos",
                "arch": "arm64",
                "runner": VM_UUID,
            }
            packet["vm_job"] = {
                "protocol": "devroom-vm-job-v1",
                "recipe": "macos-xcode-gui",
                "outputs": [],
            }
        write_json(self.root / "tasks" / task_id / "task.json", packet)
        registered = {**packet, "packet_sha256": packet_digest(packet)}
        self.packets[task_id] = registered
        return registered

    def write_attestation(self, task_id: str, reservation_id: str) -> None:
        packet = json.loads(
            (self.root / "tasks" / task_id / "task.json").read_text(encoding="utf-8")
        )
        write_json(
            self.root
            / "tasks"
            / "runtime"
            / "vm-jobs"
            / task_id
            / f"attempt-{packet['attempt']}"
            / "attestation.json",
            {
                "scope": {
                    "task_id": task_id,
                    "project_id": packet["project_id"],
                    "attempt": packet["attempt"],
                    "recipe": packet["vm_job"]["recipe"],
                    "uuid": packet["lab"]["runner"],
                    "packet_sha256": packet_digest(packet),
                },
                "reservation_id": reservation_id,
                "phase": "FINISHED",
                "journal_version": 2,
                "cleanup_proven": True,
                "guest_cleanup_proven": True,
                "vm_stopped": True,
            },
        )

    def write_followup(
        self,
        task_id: str = "BORROWER-TASK",
        *,
        instruction: str = "Review the exact borrowed LAB follow-up result.",
    ) -> dict:
        task_dir = self.root / "tasks" / task_id
        task_path = task_dir / "task.json"
        original = json.loads(task_path.read_text(encoding="utf-8"))
        runtime_path = task_dir / "runtime.json"
        original_runtime = json.loads(runtime_path.read_text(encoding="utf-8"))
        handoff = self.store().read_lab_handoffs(environment_id=ENVIRONMENT)[0]
        reservation_id = handoff["consumed_reservation_id"]
        reservation = self.store().read_queue()["reservations"][reservation_id]
        original_runtime["reservation_id"] = reservation_id
        original_runtime["reservation_owner"] = reservation["owner"]
        archive = task_dir / "attempts" / str(original["attempt"])
        write_json(archive / "task.json", original)
        write_json(archive / "runtime.json", original_runtime)

        instruction_bytes = instruction.encode("utf-8")
        instruction_rel = f"followups/attempt-{original['attempt'] + 1}.md"
        instruction_path = task_dir / instruction_rel
        instruction_path.parent.mkdir(parents=True, exist_ok=True)
        instruction_path.write_bytes(instruction_bytes)

        followup = {
            "base_attempt": original["attempt"],
            "attempt": original["attempt"] + 1,
            "instruction_path": instruction_rel,
            "instruction_sha256": hashlib.sha256(instruction_bytes).hexdigest(),
        }
        current = copy.deepcopy(original)
        current["attempt"] = followup["attempt"]
        current["followup"] = copy.deepcopy(followup)
        history = copy.deepcopy(original.get("followup_history") or [])
        history.append(copy.deepcopy(followup))
        current["followup_history"] = history
        current["read_paths"] = [*current.get("read_paths", []), instruction_rel]
        write_json(task_path, current)

        runtime = copy.deepcopy(original_runtime)
        attempt_history = copy.deepcopy(runtime.get("attempt_history") or [])
        attempt_history.append(
            {
                "attempt": followup["base_attempt"],
                "thread_id": original_runtime.get("thread_id"),
                "turn_id": original_runtime.get("turn_id"),
                "status": "ACCEPTED",
                "archived_task": str(archive / "task.json"),
            }
        )
        runtime.update(
            {
                "attempt": followup["attempt"],
                "previous_attempt": followup["base_attempt"],
                "status": "FOLLOWUP_PENDING",
                "attempt_history": attempt_history,
            }
        )
        write_json(runtime_path, runtime)
        return current

    def write_prior_followup(
        self,
        task_id: str = "BORROWER-TASK",
        *,
        instruction: str = "Complete work before the LAB is borrowed.",
    ) -> dict:
        task_dir = self.root / "tasks" / task_id
        task_path = task_dir / "task.json"
        original = json.loads(task_path.read_text(encoding="utf-8"))
        runtime_path = task_dir / "runtime.json"
        original_runtime = json.loads(runtime_path.read_text(encoding="utf-8"))
        archive = task_dir / "attempts" / str(original["attempt"])
        write_json(archive / "task.json", original)
        write_json(archive / "runtime.json", original_runtime)

        instruction_bytes = instruction.encode("utf-8")
        instruction_rel = f"followups/attempt-{original['attempt'] + 1}.md"
        instruction_path = task_dir / instruction_rel
        instruction_path.parent.mkdir(parents=True, exist_ok=True)
        instruction_path.write_bytes(instruction_bytes)
        followup = {
            "base_attempt": original["attempt"],
            "attempt": original["attempt"] + 1,
            "instruction_path": instruction_rel,
            "instruction_sha256": hashlib.sha256(instruction_bytes).hexdigest(),
        }

        current = copy.deepcopy(original)
        current["attempt"] = followup["attempt"]
        current["followup"] = copy.deepcopy(followup)
        current["followup_history"] = [copy.deepcopy(followup)]
        current["read_paths"] = [*current.get("read_paths", []), instruction_rel]
        write_json(task_path, current)

        runtime = copy.deepcopy(original_runtime)
        runtime.update(
            {
                "attempt": followup["attempt"],
                "previous_attempt": followup["base_attempt"],
                "status": "QUEUED",
                "attempt_history": [
                    {
                        "attempt": followup["base_attempt"],
                        "thread_id": original_runtime.get("thread_id"),
                        "turn_id": original_runtime.get("turn_id"),
                        "status": "ACCEPTED",
                        "archived_task": str(archive / "task.json"),
                    }
                ],
            }
        )
        write_json(runtime_path, runtime)
        registered = {**current, "packet_sha256": packet_digest(current)}
        self.packets[task_id] = registered
        self.store().register_task(registered)
        return current

    def write_lender_terminal(self) -> None:
        runtime = safe_terminal_runtime(
            task_id=LENDER_TASK,
            reservation_id=LENDER_LEDGER_RESERVATION,
        )
        write_json(self.root / "tasks" / LENDER_TASK / "runtime.json", runtime)
        self.write_attestation(LENDER_TASK, LENDER_LEDGER_RESERVATION)

    def write_borrower_queued(self, task_id: str) -> None:
        write_json(
            self.root / "tasks" / task_id / "runtime.json",
            {
                "task_id": task_id,
                "attempt": 1,
                "status": "QUEUED",
                "owned_processes": [],
                "pid": None,
                "pid_fingerprint": None,
                "reservation_id": None,
                "thread_id": None,
                "turn_id": None,
                "socket_path": None,
            },
        )

    def _write_registry(self):
        projects = {}
        for index, project in enumerate(self.projects, start=1):
            workspace = self.root / "projects" / project
            workspace.mkdir(parents=True, exist_ok=True)
            checkpoint = self.root / "PROJECTS" / project / "checkpoint.json"
            write_json(
                checkpoint,
                {
                    "schema_version": 1,
                    "project_id": project,
                    "canonical_path": str(workspace),
                    "next_action": "No owned LAB operation is active",
                },
            )
            projects[project] = {
                "project_id": project,
                "boss_id": f"boss-{index}",
                "thread_id": f"thread-{index}",
                "session_id": f"session-{index}",
                "workspace": str(workspace),
                "status": "ACTIVE",
                "generation": 1,
                "checkpoint": str(checkpoint),
            }
        write_json(
            self.root / "runtime/boss/registry.json",
            {"schema_version": 1, "projects": projects},
        )

    def set_status(self, project: str, status: str):
        path = self.root / "runtime/boss/registry.json"
        value = json.loads(path.read_text(encoding="utf-8"))
        value["projects"][project]["status"] = status
        write_json(path, value)

    def record(self, project: str):
        path = self.root / "runtime/boss/registry.json"
        return json.loads(path.read_text(encoding="utf-8"))["projects"][project]

    def _write_inventory(self):
        write_json(
            self.root / "lab-inventory.json",
            {
                "schema_version": 1,
                "generated_at": "2026-12-10T00:00:00Z",
                "environments": [
                    {
                        "id": ENVIRONMENT,
                        "name": "winlab existing S1",
                        "platform": "macos",
                        "arch": "arm64",
                        "capabilities": ["build", "launch", "test"],
                        "status": "AVAILABLE_VERIFIED",
                        "kind": "vm",
                        "uuid": VM_UUID,
                        "tools": {"utmctl": "utmctl"},
                    }
                ],
                "reservations": [
                    {
                        "reservation_id": LEGACY_RESERVATION,
                        "environment_id": ENVIRONMENT,
                        "owner": LENDER_TASK,
                        "purpose": "legacy whole-environment reservation",
                        "created_at": "2026-12-01T00:00:00Z",
                        "released_at": None,
                        "toolchain": "macos-arm64",
                    }
                ],
            },
        )

    def service(self, *, utmctl_status=None):
        return LabHandoffService(
            self.root,
            utmctl_status=utmctl_status or (lambda _uuid: "stopped"),
        )

    def offer(self, *, borrower_task="BORROWER-TASK", service=None):
        return (service or self.service()).offer(
            self.record(LENDER_PROJECT),
            environment_id=ENVIRONMENT,
            legacy_reservation_id=LEGACY_RESERVATION,
            borrower_project=BORROWER_PROJECT,
            borrower_task=borrower_task,
            checkpoint_note="Lender checkpoint: all owned VM operations ended.",
        )

    def handoff_id(self) -> str:
        return self.store().read_lab_handoffs(environment_id=ENVIRONMENT)[0][
            "handoff_id"
        ]

    def acquire(
        self,
        task_id="BORROWER-TASK",
        *,
        owner="controller",
        scheduled=True,
        token="auto",
        claim=EXCLUSIVE,
    ):
        handoff_id = self.handoff_id() if token == "auto" else token
        return self.store().try_acquire(
            task_id,
            keys=KEYS,
            owner=owner,
            scheduled=scheduled,
            lab_claims={f"lab:environment:{ENVIRONMENT}": claim},
            lab_handoff_id=handoff_id,
        )


class LabHandoffTests(unittest.TestCase):
    def setUp(self):
        self.fixture = HandoffFixture()

    def tearDown(self):
        self.fixture.close()

    def test_realistic_s1_offer_consume_restart_and_old_owner_denied(self):
        offered = self.fixture.offer()
        self.assertEqual("offered", offered["state"])
        self.assertEqual(LENDER_TASK, offered["lender_task"])
        self.assertEqual(1, offered["lender_attempt"])
        self.assertEqual(VM_UUID, offered["pinned_uuid"])
        restarted = self.fixture.service()
        status = restarted.status(
            self.fixture.record(BORROWER_PROJECT),
            environment_id=ENVIRONMENT,
        )
        self.assertEqual(offered["handoff_id"], status["handoffs"][0]["handoff_id"])
        self.assertEqual(
            offered["handoff_id"],
            self.fixture.offer(service=restarted)["handoff_id"],
        )

        first = self.fixture.acquire(owner="borrower-controller")
        self.assertIsNotNone(first)
        self.assertEqual(
            EXCLUSIVE,
            first["resource_claims"][f"lab:environment:{ENVIRONMENT}"],
        )
        self.assertEqual(offered["handoff_id"], first["lab_handoff_id"])
        self.assertIsNone(
            self.fixture.store().try_acquire(
                LENDER_TASK,
                keys=KEYS,
                owner="lender-controller",
            )
        )
        self.assertIsNone(
            self.fixture.store().try_acquire(
                "MANUAL-TASK",
                keys=KEYS,
                owner="manual-controller",
            )
        )
        peer = self.fixture.store().try_acquire(
            "PEER-TASK",
            keys=KEYS,
            owner="peer-controller",
            scheduled=True,
        )
        self.assertIsNotNone(peer)
        record = self.fixture.store().read_lab_handoffs(environment_id=ENVIRONMENT)[0]
        self.assertEqual("borrowed", record["state"])
        self.assertEqual(first["reservation_id"], record["consumed_reservation_id"])

    def test_direct_store_without_or_with_wrong_nonce_cannot_consume(self):
        self.fixture.offer()
        without = self.fixture.store().try_acquire(
            "BORROWER-TASK",
            keys=KEYS,
            owner="missing-token",
            lab_claims={f"lab:environment:{ENVIRONMENT}": EXCLUSIVE},
        )
        wrong = self.fixture.acquire(token="f" * 64, owner="wrong-token")
        self.assertIsNone(without)
        self.assertIsNone(wrong)
        self.assertEqual({}, self.fixture.store().read_queue()["reservations"])

    def test_repeated_offer_is_idempotent_before_runtime_conflict(self):
        offered = self.fixture.offer()
        runtime_path = self.fixture.root / "tasks/BORROWER-TASK/runtime.json"
        runtime = json.loads(runtime_path.read_text(encoding="utf-8"))
        runtime["status"] = "STARTING_SERVER"
        write_json(runtime_path, runtime)
        repeated = self.fixture.offer()
        self.assertEqual(offered["handoff_id"], repeated["handoff_id"])
        self.assertEqual(1, len(self.fixture.store().read_lab_handoffs()))

    def test_concurrent_exact_borrower_creates_only_one_reservation(self):
        self.fixture.offer()

        def acquire(index):
            return self.fixture.acquire(owner=f"controller-{index}")

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(acquire, (1, 2)))
        reservations = [value for value in results if value is not None]
        self.assertEqual(1, len(reservations))
        self.assertEqual(
            [reservations[0]["reservation_id"]],
            list(self.fixture.store().read_queue()["reservations"]),
        )

    def test_controller_acquire_path_passes_verified_nonce(self):
        self.fixture.offer()
        packet = self.fixture.packets["BORROWER-TASK"]
        task = SimpleNamespace(
            root=self.fixture.root,
            task_id="BORROWER-TASK",
            project_id=BORROWER_PROJECT,
            attempt=1,
            lab_requirement=packet["lab"],
            data=packet,
        )
        registered = next(
            item
            for item in self.fixture.store().read_queue()["tasks"]
            if item["task_id"] == "BORROWER-TASK"
        )
        with mock.patch(
            "devroom_lab_handoff._default_utmctl_status",
            return_value="stopped",
        ):
            selection, reservation = devroom._acquire_task(
                task,
                self.fixture.store(),
                KEYS,
                True,
                registered,
            )
        self.assertTrue(selection["required"])
        self.assertIsNotNone(reservation)
        self.assertEqual(
            self.fixture.handoff_id(),
            reservation["lab_handoff_id"],
        )

    def test_packet_drift_and_checkpoint_text_update(self):
        self.fixture.offer()
        checkpoint = self.fixture.root / "PROJECTS" / LENDER_PROJECT / "checkpoint.json"
        value = json.loads(checkpoint.read_text(encoding="utf-8"))
        value["next_action"] = "Unrelated safe checkpoint prose changed"
        write_json(checkpoint, value)
        registered = next(
            item
            for item in self.fixture.store().read_queue()["tasks"]
            if item["task_id"] == "BORROWER-TASK"
        )
        handoff = self.fixture.store().read_lab_handoffs(environment_id=ENVIRONMENT)[0]
        selected = {"reservation": {"reservation_id": LEGACY_RESERVATION}}
        authorize_borrower_acquisition(
            self.fixture.root,
            registered,
            environment_id=ENVIRONMENT,
            selected=selected,
            utmctl_status=lambda _uuid: "stopped",
        )
        packet_path = self.fixture.root / "tasks/BORROWER-TASK/task.json"
        packet = json.loads(packet_path.read_text(encoding="utf-8"))
        packet["attempt"] = 2
        write_json(packet_path, packet)
        with self.assertRaisesRegex(LabHandoffError, "packet changed"):
            authorize_borrower_acquisition(
                self.fixture.root,
                registered,
                environment_id=ENVIRONMENT,
                selected=selected,
                utmctl_status=lambda _uuid: "stopped",
            )
        self.assertEqual(handoff["handoff_id"], self.fixture.handoff_id())

    def test_wrong_project_forged_reservation_and_wrong_environment(self):
        with self.assertRaisesRegex(LabHandoffError, "different BOSS project"):
            self.fixture.service().offer(
                self.fixture.record("PROJECT-PEER"),
                environment_id=ENVIRONMENT,
                legacy_reservation_id=LEGACY_RESERVATION,
                borrower_project=BORROWER_PROJECT,
                borrower_task="BORROWER-TASK",
                checkpoint_note="No owned operation",
            )
        with self.assertRaisesRegex(LabHandoffError, "ambiguous|released|changed"):
            self.fixture.service().offer(
                self.fixture.record(LENDER_PROJECT),
                environment_id=ENVIRONMENT,
                legacy_reservation_id="RSV-FORGED",
                borrower_project=BORROWER_PROJECT,
                borrower_task="BORROWER-TASK",
                checkpoint_note="No owned operation",
            )
        with self.assertRaisesRegex(LabHandoffError, "exact lab environment"):
            self.fixture.service().offer(
                self.fixture.record(LENDER_PROJECT),
                environment_id="wrong-environment",
                legacy_reservation_id=LEGACY_RESERVATION,
                borrower_project=BORROWER_PROJECT,
                borrower_task="BORROWER-TASK",
                checkpoint_note="No owned operation",
            )

    def test_vm_uuid_and_power_are_revalidated(self):
        inventory_path = self.fixture.root / "lab-inventory.json"
        inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
        with self.assertRaisesRegex(LabHandoffError, "not proven stopped"):
            self.fixture.offer(
                service=self.fixture.service(utmctl_status=lambda _uuid: "running")
            )
        offered = self.fixture.offer()
        inventory["environments"][0]["uuid"] = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
        write_json(inventory_path, inventory)
        registered = next(
            item
            for item in self.fixture.store().read_queue()["tasks"]
            if item["task_id"] == "BORROWER-TASK"
        )
        with self.assertRaisesRegex(LabHandoffError, "environment drifted|UUID"):
            authorize_borrower_acquisition(
                self.fixture.root,
                registered,
                environment_id=ENVIRONMENT,
                selected=None,
                utmctl_status=lambda _uuid: "stopped",
            )
        self.assertIsNone(self.fixture.acquire(token=offered["handoff_id"]))

    def test_queued_runtime_safe_and_active_worker_denied(self):
        self.fixture.offer()
        runtime_path = self.fixture.root / "tasks/BORROWER-TASK/runtime.json"
        runtime = json.loads(runtime_path.read_text(encoding="utf-8"))
        runtime["status"] = "ACK"
        write_json(runtime_path, runtime)
        registered = next(
            item
            for item in self.fixture.store().read_queue()["tasks"]
            if item["task_id"] == "BORROWER-TASK"
        )
        with self.assertRaisesRegex(LabHandoffError, "not safely terminal"):
            authorize_borrower_acquisition(
                self.fixture.root,
                registered,
                environment_id=ENVIRONMENT,
                selected=None,
                utmctl_status=lambda _uuid: "stopped",
            )

    def test_lender_active_runtime_blocked_environment_and_paused_borrower(self):
        runtime_path = self.fixture.root / "tasks" / LENDER_TASK / "runtime.json"
        runtime = json.loads(runtime_path.read_text(encoding="utf-8"))
        runtime["status"] = "ACK"
        runtime.pop("completion_status")
        write_json(runtime_path, runtime)
        with self.assertRaisesRegex(LabHandoffError, "safely terminal"):
            self.fixture.offer()
        self.fixture.write_lender_terminal()

        inventory_path = self.fixture.root / "lab-inventory.json"
        inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
        inventory["environments"][0]["status"] = "BLOCKED"
        write_json(inventory_path, inventory)
        with self.assertRaisesRegex(LabHandoffError, "blocked or unsafe"):
            self.fixture.offer()
        inventory["environments"][0]["status"] = "AVAILABLE_VERIFIED"
        write_json(inventory_path, inventory)

        self.fixture.set_status(BORROWER_PROJECT, "PAUSED")
        with self.assertRaisesRegex(LabHandoffError, "Owner-paused"):
            self.fixture.offer()
        self.assertEqual(
            {"handoffs": []},
            self.fixture.service().status(
                self.fixture.record(BORROWER_PROJECT),
                environment_id=ENVIRONMENT,
            ),
        )

    def test_active_lender_reservation_fails_closed(self):
        self.assertIsNotNone(
            self.fixture.store().try_acquire(
                LENDER_TASK,
                keys=KEYS,
                owner="lender-controller",
                scheduled=True,
            )
        )
        with self.assertRaisesRegex(
            LabHandoffError, "active admission reservation|borrower"
        ):
            self.fixture.offer()

    def test_inventory_release_owner_uuid_and_control_drift_block_borrower(self):
        offered = self.fixture.offer()
        inventory_path = self.fixture.root / "lab-inventory.json"
        original = json.loads(inventory_path.read_text(encoding="utf-8"))

        released = copy.deepcopy(original)
        released["reservations"][0]["released_at"] = "2026-12-10T01:00:00Z"
        write_json(inventory_path, released)
        self.assertIsNone(self.fixture.acquire(token=offered["handoff_id"]))

        changed_owner = copy.deepcopy(original)
        changed_owner["reservations"][0]["owner"] = "DIFFERENT-TASK"
        write_json(inventory_path, changed_owner)
        self.assertIsNone(self.fixture.acquire(token=offered["handoff_id"]))

        pending = copy.deepcopy(original)
        pending["environments"][0]["control_pending"] = True
        write_json(inventory_path, pending)
        self.assertIsNone(self.fixture.acquire(token=offered["handoff_id"]))
        self.assertEqual(offered["handoff_id"], self.fixture.handoff_id())

    def test_shared_same_environment_peer_blocked_only_while_fenced(self):
        first = self.fixture.acquire(
            "DOCKER-SHARED-A",
            token=None,
            claim=SHARED,
        )
        second = self.fixture.acquire(
            "DOCKER-SHARED-B",
            token=None,
            claim=SHARED,
        )
        self.assertIsNotNone(first)
        self.assertIsNotNone(second)
        self.fixture.store().release(
            first["reservation_id"],
            owner=first["owner"],
            owned_processes_stopped=True,
        )
        self.fixture.store().release(
            second["reservation_id"],
            owner=second["owner"],
            owned_processes_stopped=True,
        )

        self.fixture.offer()
        self.assertIsNone(
            self.fixture.acquire(
                "DOCKER-SHARED-A",
                token=None,
                claim=SHARED,
            )
        )

    def test_return_uses_real_terminal_receipts_and_preserves_inventory(self):
        inventory_path = self.fixture.root / "lab-inventory.json"
        original_inventory = inventory_path.read_bytes()
        self.fixture.offer()
        reservation = self.fixture.acquire(owner="borrower-controller")
        with self.assertRaisesRegex(LabHandoffError, "not terminal"):
            self.fixture.service().return_environment(
                self.fixture.record(BORROWER_PROJECT),
                environment_id=ENVIRONMENT,
                borrower_task="BORROWER-TASK",
                cleanup_evidence="Worker stopped and exact environment cleaned",
            )

        released = self.fixture.store().release(
            reservation["reservation_id"],
            owner=reservation["owner"],
            owned_processes_stopped=True,
        )
        runtime_path = self.fixture.root / "tasks/BORROWER-TASK/runtime.json"
        pending_runtime = safe_terminal_runtime(
            task_id="BORROWER-TASK",
            reservation_id=reservation["reservation_id"],
        )
        pending_runtime["status"] = "STOP_PENDING"
        write_json(runtime_path, pending_runtime)
        with self.assertRaisesRegex(LabHandoffError, "STOP_PENDING"):
            self.fixture.service().return_environment(
                self.fixture.record(BORROWER_PROJECT),
                environment_id=ENVIRONMENT,
                borrower_task="BORROWER-TASK",
                cleanup_evidence="STOP_PENDING",
            )

        terminal = safe_terminal_runtime(
            task_id="BORROWER-TASK",
            reservation_id=reservation["reservation_id"],
        )
        terminal["admission_release"] = released
        write_json(runtime_path, terminal)
        self.fixture.write_attestation(
            "BORROWER-TASK", reservation["reservation_id"]
        )
        returned = self.fixture.service().return_environment(
            self.fixture.record(BORROWER_PROJECT),
            environment_id=ENVIRONMENT,
            borrower_task="BORROWER-TASK",
            cleanup_evidence="Worker stopped; admission and VM cleanup verified",
        )
        self.assertEqual("returned", returned["state"])
        self.assertEqual(original_inventory, inventory_path.read_bytes())
        self.assertEqual(
            [],
            self.fixture.store().read_lab_handoffs(environment_id=ENVIRONMENT),
        )

        self.fixture.add_task(BORROWER_PROJECT, "REUSED-TASK", vm_job=False)
        self.fixture.store().register_task(self.fixture.packets["REUSED-TASK"])
        self.fixture.write_borrower_queued("REUSED-TASK")
        reoffered = self.fixture.offer(borrower_task="REUSED-TASK")
        self.assertEqual("offered", reoffered["state"])
        history = json.loads(
            (self.fixture.root / "tasks/runtime/admission.json").read_text(
                encoding="utf-8"
            )
        )["lab_handoff_history"]
        self.assertEqual("returned", history[-1]["state"])

    def test_return_after_followup_uses_original_lease_and_vm_attestation(self):
        inventory_path = self.fixture.root / "lab-inventory.json"
        original_inventory = inventory_path.read_bytes()
        self.fixture.offer()
        reservation = self.fixture.acquire(owner="borrower-controller")
        self.fixture.write_attestation(
            "BORROWER-TASK", reservation["reservation_id"]
        )
        self.fixture.write_followup()
        released = self.fixture.store().release(
            reservation["reservation_id"],
            owner=reservation["owner"],
            owned_processes_stopped=True,
        )
        runtime = safe_terminal_runtime(
            task_id="BORROWER-TASK",
            reservation_id=reservation["reservation_id"],
            attempt=2,
        )
        runtime["admission_release"] = released
        runtime["reservation_owner"] = reservation["owner"]
        write_json(
            self.fixture.root / "tasks/BORROWER-TASK/runtime.json",
            runtime,
        )

        returned = self.fixture.service().return_environment(
            self.fixture.record(BORROWER_PROJECT),
            environment_id=ENVIRONMENT,
            borrower_task="BORROWER-TASK",
            cleanup_evidence="Follow-up stopped; original admission lease released",
        )

        self.assertEqual("returned", returned["state"])
        self.assertEqual(1, returned["borrower_attempt"])
        self.assertEqual(original_inventory, inventory_path.read_bytes())
        self.assertEqual(
            [],
            self.fixture.store().read_lab_handoffs(environment_id=ENVIRONMENT),
        )

    def test_return_after_borrow_accepts_exact_pre_borrow_history_prefix(self):
        prior = self.fixture.write_prior_followup()
        offered = self.fixture.offer()
        self.assertEqual(2, offered["borrower_attempt"])
        self.assertEqual(
            packet_digest(prior),
            offered["borrower_packet_sha256"],
        )
        reservation = self.fixture.acquire(owner="borrower-controller")
        self.fixture.write_attestation(
            "BORROWER-TASK", reservation["reservation_id"]
        )
        current = self.fixture.write_followup()
        self.assertEqual(3, current["attempt"])
        self.assertEqual(
            prior["followup_history"],
            current["followup_history"][: len(prior["followup_history"])],
        )

        released = self.fixture.store().release(
            reservation["reservation_id"],
            owner=reservation["owner"],
            owned_processes_stopped=True,
        )
        runtime = safe_terminal_runtime(
            task_id="BORROWER-TASK",
            reservation_id=reservation["reservation_id"],
            attempt=3,
        )
        runtime["admission_release"] = released
        runtime["reservation_owner"] = reservation["owner"]
        write_json(
            self.fixture.root / "tasks/BORROWER-TASK/runtime.json",
            runtime,
        )

        returned = self.fixture.service().return_environment(
            self.fixture.record(BORROWER_PROJECT),
            environment_id=ENVIRONMENT,
            borrower_task="BORROWER-TASK",
            cleanup_evidence="Post-borrow follow-up stopped; original lease released",
        )

        self.assertEqual("returned", returned["state"])
        self.assertEqual(2, returned["borrower_attempt"])
        self.assertEqual(
            reservation["reservation_id"],
            returned["consumed_reservation_id"],
        )

    def test_return_rejects_tampered_pre_borrow_history_prefix(self):
        self.fixture.write_prior_followup()
        self.fixture.offer()
        reservation = self.fixture.acquire(owner="borrower-controller")
        self.fixture.write_attestation(
            "BORROWER-TASK", reservation["reservation_id"]
        )
        self.fixture.write_followup()
        task_path = self.fixture.root / "tasks/BORROWER-TASK/task.json"
        packet = json.loads(task_path.read_text(encoding="utf-8"))
        packet["followup_history"][0]["instruction_sha256"] = "0" * 64
        write_json(task_path, packet)

        with self.assertRaisesRegex(LabHandoffError, "history prefix changed"):
            self.fixture.service().return_environment(
                self.fixture.record(BORROWER_PROJECT),
                environment_id=ENVIRONMENT,
                borrower_task="BORROWER-TASK",
                cleanup_evidence="Must preserve the pre-borrow history prefix",
            )

    def test_followup_return_rejects_archive_and_continuation_drift(self):
        for mutation, message in (
            ("archive_hash", "packet hash"),
            ("unrelated_attempt", "post-borrow|continuation history"),
            ("identity", "admission identity drifted"),
            ("wrong_project", "exact current borrower"),
        ):
            with self.subTest(mutation=mutation):
                self.fixture.close()
                self.fixture = HandoffFixture()
                self.fixture.offer()
                reservation = self.fixture.acquire(owner="borrower-controller")
                self.fixture.write_attestation(
                    "BORROWER-TASK", reservation["reservation_id"]
                )
                self.fixture.write_followup()
                released = self.fixture.store().release(
                    reservation["reservation_id"],
                    owner=reservation["owner"],
                    owned_processes_stopped=True,
                )
                runtime = safe_terminal_runtime(
                    task_id="BORROWER-TASK",
                    reservation_id=reservation["reservation_id"],
                    attempt=2,
                )
                runtime["admission_release"] = released
                write_json(
                    self.fixture.root / "tasks/BORROWER-TASK/runtime.json",
                    runtime,
                )
                project = BORROWER_PROJECT
                if mutation == "archive_hash":
                    archive_path = (
                        self.fixture.root
                        / "tasks/BORROWER-TASK/attempts/1/task.json"
                    )
                    archived = json.loads(archive_path.read_text(encoding="utf-8"))
                    archived["objective"] = "Tampered original packet"
                    write_json(archive_path, archived)
                elif mutation == "unrelated_attempt":
                    task_path = (
                        self.fixture.root / "tasks/BORROWER-TASK/task.json"
                    )
                    packet = json.loads(task_path.read_text(encoding="utf-8"))
                    packet["followup_history"] = []
                    write_json(task_path, packet)
                elif mutation == "identity":
                    task_path = (
                        self.fixture.root / "tasks/BORROWER-TASK/task.json"
                    )
                    packet = json.loads(task_path.read_text(encoding="utf-8"))
                    packet["resource_claims"] = {
                        "lab:environment:another-environment": EXCLUSIVE
                    }
                    write_json(task_path, packet)
                else:
                    project = "PROJECT-PEER"
                with self.assertRaisesRegex(LabHandoffError, message):
                    self.fixture.service().return_environment(
                        self.fixture.record(project),
                        environment_id=ENVIRONMENT,
                        borrower_task="BORROWER-TASK",
                        cleanup_evidence="Must fail closed",
                    )

    def test_followup_return_rejects_current_terminal_and_lease_drift(self):
        for mutation, message in (
            ("attempt", "runtime attempt"),
            ("cleanup", "cleanup receipt"),
            ("lease", "lease binding"),
            ("vm_receipt", "VM recipe attestation"),
            ("active", "still active"),
        ):
            with self.subTest(mutation=mutation):
                self.fixture.close()
                self.fixture = HandoffFixture()
                self.fixture.offer()
                reservation = self.fixture.acquire(owner="borrower-controller")
                self.fixture.write_attestation(
                    "BORROWER-TASK", reservation["reservation_id"]
                )
                self.fixture.write_followup()
                released = None
                if mutation != "active":
                    released = self.fixture.store().release(
                        reservation["reservation_id"],
                        owner=reservation["owner"],
                        owned_processes_stopped=True,
                    )
                runtime = safe_terminal_runtime(
                    task_id="BORROWER-TASK",
                    reservation_id=reservation["reservation_id"],
                    attempt=2,
                )
                if released is not None:
                    runtime["admission_release"] = released
                if mutation == "cleanup":
                    runtime["cleanup_receipt"]["task_id"] = "DIFFERENT-TASK"
                elif mutation == "attempt":
                    runtime["attempt"] = 1
                write_json(
                    self.fixture.root / "tasks/BORROWER-TASK/runtime.json",
                    runtime,
                )
                if mutation == "lease":
                    admission_path = (
                        self.fixture.root / "tasks/runtime/admission.json"
                    )
                    state = json.loads(admission_path.read_text(encoding="utf-8"))
                    state["reservations"][reservation["reservation_id"]][
                        "lab_handoff_id"
                    ] = "different-handoff"
                    write_json(admission_path, state)
                elif mutation == "vm_receipt":
                    (
                        self.fixture.root
                        / "tasks/runtime/vm-jobs/BORROWER-TASK/attempt-1/attestation.json"
                    ).unlink()
                with self.assertRaisesRegex(LabHandoffError, message):
                    self.fixture.service().return_environment(
                        self.fixture.record(BORROWER_PROJECT),
                        environment_id=ENVIRONMENT,
                        borrower_task="BORROWER-TASK",
                        cleanup_evidence="Must fail closed",
                    )

    def test_cancel_is_only_before_borrower_reservation(self):
        self.fixture.offer()
        cancelled = self.fixture.service().cancel(
            self.fixture.record(LENDER_PROJECT),
            environment_id=ENVIRONMENT,
            note="Borrower no longer needs the LAB",
        )
        self.assertEqual("cancelled", cancelled["state"])
        self.fixture.offer()
        self.fixture.acquire(owner="borrower-controller")
        with self.assertRaisesRegex(LabHandoffError, "cancellation is closed"):
            self.fixture.service().cancel(
                self.fixture.record(LENDER_PROJECT),
                environment_id=ENVIRONMENT,
                note="Too late",
            )


if __name__ == "__main__":
    unittest.main()
