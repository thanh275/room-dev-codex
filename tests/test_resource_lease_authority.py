from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


TASK_ROOT = Path(__file__).resolve().parent
ORIGINAL_SCRIPTS = TASK_ROOT.parent / "scripts"
STAGED_SCRIPTS = ORIGINAL_SCRIPTS
sys.path.insert(0, str(STAGED_SCRIPTS))

from devroom_admission import AdmissionError, AdmissionStore  # noqa: E402
from devroom_lab_handoff import (  # noqa: E402
    LabHandoffError,
    LabHandoffService,
    handle_boss_command,
)
from devroom_lease_authority import (  # noqa: E402
    LeaseAuthorityError,
    policy_v3_enabled,
    retire_legacy_hold,
)
from devroom_resources import EXCLUSIVE, SHARED  # noqa: E402
import devroom_lifecycle as lifecycle  # noqa: E402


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
KEYS = [{"id": "key-one", "provider": "deepseek", "max_concurrency": 32}]
LENDER_PROJECT = "LENDER"
BORROWER_PROJECT = "BORROWER"
PEER_PROJECT = "PEER"
LEGACY_ENV = "legacy-vm"
FREE_ENV = "free-vm"
DOCKER_ENV = "docker-engine"
IOS_ENV = "ios-sim"
VM_UUID = "11111111-2222-3333-4444-555555555555"
LEGACY_HOLD = "RSV-LEGACY-S1"


def write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def packet_digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def terminal_runtime(task_id: str, *, attempt: int = 1, ttl_expired: bool = False) -> dict:
    runtime = {
        "task_id": task_id,
        "attempt": attempt,
        "status": "CLOSE_PENDING",
        "completion_status": "ACCEPTED",
        "reservation_id": None,
        "reservation_owner": None,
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
            "plan_id": "gate-a-legacy-proof",
            "proven": True,
            "applied": True,
            "results": [],
        },
    }
    if ttl_expired:
        runtime["ttl_expires_at"] = "2000-01-01T00:00:00Z"
    return runtime


class Fixture:
    def __init__(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.packets: dict[str, dict] = {}
        self._write_room()
        self._write_registry()
        self._write_tasks()
        self._write_inventory()
        write_json(self.root / "tasks" / "LEGACY-TASK" / "runtime.json", terminal_runtime("LEGACY-TASK"))
        write_json(
            self.root / "tasks" / "BORROWER-TASK" / "runtime.json",
            {
                "task_id": "BORROWER-TASK",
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
        self.store().register_tasks(list(self.packets.values()))

    def close(self) -> None:
        self.temp.cleanup()

    def store(self) -> AdmissionStore:
        return AdmissionStore(
            self.root,
            clock=lambda: 1_800_000_000,
            resource_provider=lambda: copy.deepcopy(RESOURCE_SNAPSHOT),
        )

    def record(self, project: str) -> dict:
        return json.loads(
            (self.root / "runtime/boss/registry.json").read_text(encoding="utf-8")
        )["projects"][project]

    def acquire(self, task_id: str, *, owner: str | None = None, claims_map=None):
        return self.store().try_acquire(
            task_id,
            keys=KEYS,
            owner=owner or f"{task_id}-controller",
            scheduled=True,
            lab_claims=claims_map,
        )

    def release(self, reservation: dict, *, stopped: bool = True):
        return self.store().release(
            reservation["reservation_id"],
            owner=reservation["owner"],
            owned_processes_stopped=stopped,
        )

    def retire(self, **overrides):
        values = {
            "root": self.root,
            "current_record": self.record(LENDER_PROJECT),
            "environment_id": LEGACY_ENV,
            "reservation_id": LEGACY_HOLD,
            "cleanup_evidence": "Exact BOSS checkpoint, process exit, and VM stop proven",
            "status_reader": lambda _uuid: "stopped",
        }
        values.update(overrides)
        return retire_legacy_hold(**values)

    def inventory(self) -> dict:
        return json.loads((self.root / "lab-inventory.json").read_text(encoding="utf-8"))

    def offer(self):
        service = LabHandoffService(self.root, utmctl_status=lambda _uuid: "stopped")
        return service.offer(
            self.record(LENDER_PROJECT),
            environment_id=LEGACY_ENV,
            legacy_reservation_id=LEGACY_HOLD,
            borrower_project=BORROWER_PROJECT,
            borrower_task="BORROWER-TASK",
            checkpoint_note="Lender checkpoint proves no owned VM operation remains.",
        )

    def _write_room(self) -> None:
        write_json(
            self.root / "config/room.json",
            {
                "schema_version": 1,
                "scheduler": {
                    "resource_policy": {
                        "version": 3,
                        "owner_reserve": {"cpu": 0, "memory_mb": 0, "disk_mb": 0},
                    }
                },
            },
        )

    def _write_registry(self) -> None:
        projects = {}
        for index, (project, task_id) in enumerate(
            (
                (LENDER_PROJECT, "LEGACY-TASK"),
                (BORROWER_PROJECT, "BORROWER-TASK"),
                (PEER_PROJECT, "PEER-A"),
            ),
            start=1,
        ):
            workspace = self.root / "projects" / project
            workspace.mkdir(parents=True, exist_ok=True)
            checkpoint = self.root / "PROJECTS" / project / "checkpoint.json"
            write_json(
                checkpoint,
                {
                    "schema_version": 1,
                    "project_id": project,
                    "canonical_path": str(workspace),
                    "task_id": task_id,
                    "status": "ACCEPTED",
                    "next_action": "No owned workload remains.",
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

    def _task(
        self,
        task_id: str,
        project: str,
        claims_map: dict[str, str],
        *,
        lab_environment: str | None = None,
    ) -> dict:
        worktree = self.root / "worktrees" / task_id
        output = self.root / "tasks" / task_id / "output"
        worktree.mkdir(parents=True, exist_ok=True)
        output.mkdir(parents=True, exist_ok=True)
        packet = {
            "task_id": task_id,
            "project_id": project,
            "attempt": 1,
            "cwd": str(worktree),
            "worktree": str(worktree),
            "write_paths": [str(worktree)],
            "output_dirs": [str(output)],
            "shared_resources": [],
            "resource_claims": claims_map,
            "provider": "deepseek",
            "resource_requirements": {"cpu": 1, "memory_mb": 256, "disk_mb": 100},
        }
        if lab_environment is not None:
            packet["lab_environment"] = lab_environment
            packet["lab_request"] = {
                "platform": "macos",
                "arch": "arm64",
                "capabilities": [],
                "verified_only": False,
                "runner": VM_UUID if lab_environment == LEGACY_ENV else None,
            }
        write_json(self.root / "tasks" / task_id / "task.json", packet)
        registered = {**packet, "packet_sha256": packet_digest(packet)}
        self.packets[task_id] = registered
        return registered

    def _write_tasks(self) -> None:
        self._task(
            "LEGACY-TASK",
            LENDER_PROJECT,
            {f"lab:environment:{LEGACY_ENV}": EXCLUSIVE},
            lab_environment=LEGACY_ENV,
        )
        self._task(
            "BORROWER-TASK",
            BORROWER_PROJECT,
            {f"lab:environment:{LEGACY_ENV}": EXCLUSIVE},
            lab_environment=LEGACY_ENV,
        )
        self._task(
            "PEER-A",
            PEER_PROJECT,
            {f"lab:environment:{LEGACY_ENV}": EXCLUSIVE},
            lab_environment=LEGACY_ENV,
        )
        self._task(
            "PEER-B",
            PEER_PROJECT,
            {f"lab:environment:{LEGACY_ENV}": EXCLUSIVE},
            lab_environment=LEGACY_ENV,
        )
        self._task(
            "SHARED-CONSUMER",
            PEER_PROJECT,
            {f"lab:environment:{LEGACY_ENV}": SHARED},
            lab_environment=LEGACY_ENV,
        )
        self._task(
            "FREE-A",
            PEER_PROJECT,
            {f"lab:environment:{FREE_ENV}": EXCLUSIVE},
            lab_environment=FREE_ENV,
        )
        self._task(
            "FREE-B",
            PEER_PROJECT,
            {f"lab:environment:{FREE_ENV}": EXCLUSIVE},
            lab_environment=FREE_ENV,
        )
        self._task(
            "DOCKER-A",
            PEER_PROJECT,
            {
                f"lab:environment:{DOCKER_ENV}": SHARED,
                f"lab:environment:{DOCKER_ENV}:containers:alpha": EXCLUSIVE,
            },
        )
        self._task(
            "DOCKER-B",
            BORROWER_PROJECT,
            {
                f"lab:environment:{DOCKER_ENV}": SHARED,
                f"lab:environment:{DOCKER_ENV}:containers:beta": EXCLUSIVE,
            },
        )
        self._task("PORT-A", "PORT-A-PROJECT", {"host:port:5432": EXCLUSIVE})
        self._task("PORT-B", "PORT-B-PROJECT", {"host:port:5432": EXCLUSIVE})
        self._task(
            "IOS-A",
            "IOS-PROJECT",
            {f"lab:environment:{IOS_ENV}": SHARED},
        )
        self._task(
            "IOS-EXCLUSIVE",
            "IOS-X-PROJECT",
            {f"lab:environment:{IOS_ENV}": EXCLUSIVE},
        )

    def _write_inventory(self) -> None:
        write_json(
            self.root / "lab-inventory.json",
            {
                "schema_version": 1,
                "generated_at": "2026-12-10T00:00:00Z",
                "environments": [
                    {
                        "id": LEGACY_ENV,
                        "name": "legacy VM",
                        "platform": "macos",
                        "arch": "arm64",
                        "capabilities": ["build", "test"],
                        "status": "AVAILABLE_VERIFIED",
                        "kind": "vm",
                        "uuid": VM_UUID,
                        "profile": "RoomSampleUser",
                    },
                    {
                        "id": FREE_ENV,
                        "name": "scheduler free VM",
                        "platform": "macos",
                        "arch": "arm64",
                        "capabilities": ["build", "test"],
                        "status": "AVAILABLE_VERIFIED",
                        "kind": "vm",
                        "uuid": "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
                    },
                    {
                        "id": DOCKER_ENV,
                        "name": "docker engine",
                        "platform": "linux",
                        "arch": "arm64",
                        "capabilities": ["docker"],
                        "status": "AVAILABLE_VERIFIED",
                        "kind": "container-runtime",
                    },
                    {
                        "id": IOS_ENV,
                        "name": "iOS simulator",
                        "platform": "ios",
                        "arch": "arm64",
                        "capabilities": ["simulator"],
                        "status": "AVAILABLE_VERIFIED",
                        "kind": "simulator",
                    },
                    {
                        "id": "cli-vm",
                        "name": "CLI compatibility VM",
                        "platform": "macos",
                        "arch": "arm64",
                        "capabilities": ["build"],
                        "status": "AVAILABLE_VERIFIED",
                        "kind": "vm",
                        "uuid": "99999999-8888-7777-6666-555555555555",
                    },
                ],
                "reservations": [
                    {
                        "reservation_id": LEGACY_HOLD,
                        "environment_id": LEGACY_ENV,
                        "owner": "LEGACY-TASK",
                        "purpose": "legacy whole-environment reservation",
                        "created_at": "2026-12-01T00:00:00Z",
                        "released_at": None,
                        "profile": "preserve-me",
                        "cache_path": "/tmp/preserve-cache",
                        "ttl_expires_at": "2000-01-01T00:00:00Z",
                    },
                    {
                        "reservation_id": "RSV-IOS-LEGACY",
                        "environment_id": IOS_ENV,
                        "owner": "IOS-A",
                        "purpose": "legacy simulator hold",
                        "created_at": "2026-12-01T00:00:00Z",
                        "released_at": None,
                    },
                    {
                        "reservation_id": "RSV-DOCKER-LEGACY",
                        "environment_id": DOCKER_ENV,
                        "owner": "DOCKER-A",
                        "purpose": "legacy Docker lifecycle hold",
                        "created_at": "2026-12-01T00:00:00Z",
                        "released_at": None,
                    },
                ],
            },
        )


class GateALeaseAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture()

    def tearDown(self):
        self.fixture.close()

    def test_policy_v3_rejects_untyped_legacy_reserve_and_v2_remains_compatible(self):
        command = [
            sys.executable,
            str(STAGED_SCRIPTS / "devroom_lab.py"),
            "reserve",
            "--inventory",
            str(self.fixture.root / "lab-inventory.json"),
            "--environment",
            "cli-vm",
            "--owner",
            "legacy-cli",
        ]
        before = (self.fixture.root / "lab-inventory.json").read_bytes()
        rejected = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertEqual(3, rejected.returncode, rejected.stdout + rejected.stderr)
        self.assertIn("disabled under policy v3", rejected.stdout)
        self.assertEqual(before, (self.fixture.root / "lab-inventory.json").read_bytes())

        release_command = [
            sys.executable,
            str(STAGED_SCRIPTS / "devroom_lab.py"),
            "release",
            "--inventory",
            str(self.fixture.root / "lab-inventory.json"),
            "--reservation",
            LEGACY_HOLD,
            "--owner",
            "LEGACY-TASK",
        ]
        release_rejected = subprocess.run(
            release_command, capture_output=True, text=True, check=False
        )
        self.assertEqual(
            3, release_rejected.returncode, release_rejected.stdout + release_rejected.stderr
        )
        self.assertIn("forbids standalone", release_rejected.stdout)
        self.assertIsNone(self.fixture.inventory()["reservations"][0]["released_at"])

        config_path = self.fixture.root / "config/room.json"
        config = json.loads(config_path.read_text(encoding="utf-8"))
        config["scheduler"]["resource_policy"]["version"] = 2
        write_json(config_path, config)
        accepted = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertEqual(0, accepted.returncode, accepted.stdout + accepted.stderr)
        self.assertTrue(
            any(
                item.get("owner") == "legacy-cli"
                for item in self.fixture.inventory()["reservations"]
            )
        )

    def test_r07_retire_returns_exact_hold_and_direct_scheduler_lease_follows(self):
        self.assertIsNone(self.fixture.acquire("PEER-A"))
        shared = self.fixture.acquire("SHARED-CONSUMER")
        self.assertIsNotNone(shared)
        with self.assertRaisesRegex(LeaseAuthorityError, "consumer is still active"):
            self.fixture.retire()
        self.fixture.release(shared)

        receipt = self.fixture.retire()
        self.assertEqual("RETIRED", receipt["state"])
        self.assertFalse(receipt["deleted_assets"])
        reservation = self.fixture.inventory()["reservations"][0]
        self.assertEqual(receipt["release_proof"], reservation["release_proof"])
        self.assertIsNotNone(reservation["released_at"])
        direct = self.fixture.acquire("PEER-A")
        self.assertIsNotNone(direct)
        self.assertEqual(EXCLUSIVE, direct["resource_claims"][f"lab:environment:{LEGACY_ENV}"])

    def test_r09_migration_preserves_assets_and_rejects_foreign_owner(self):
        asset = self.fixture.root / "vm-data" / "profile" / "cache.bin"
        asset.parent.mkdir(parents=True)
        asset.write_bytes(b"preserve-data-cache-profile")
        before = sha256_file(asset)
        receipt = self.fixture.retire()
        self.assertEqual(before, sha256_file(asset))
        self.assertFalse(receipt["deleted_assets"])
        self.assertEqual("preserve-me", self.fixture.inventory()["reservations"][0]["profile"])

        self.fixture.close()
        self.fixture = Fixture()
        inventory_path = self.fixture.root / "lab-inventory.json"
        changed = self.fixture.inventory()
        changed["reservations"][0]["owner"] = "FOREIGN-TASK"
        write_json(inventory_path, changed)
        with self.assertRaisesRegex(
            (LeaseAuthorityError, LabHandoffError),
            "different BOSS project|not match|does not match",
        ):
            self.fixture.retire()

    def test_r10_same_vm_has_one_exclusive_writer_and_queue_advances_after_release(self):
        first = self.fixture.acquire("FREE-A")
        self.assertIsNotNone(first)
        self.assertIsNone(self.fixture.acquire("FREE-B"))
        self.fixture.release(first)
        second = self.fixture.acquire("FREE-B")
        self.assertIsNotNone(second)
        self.assertEqual(1, len(
            [
                item
                for item in self.fixture.store().read_queue()["reservations"].values()
                if item.get("state") in {"reserved", "launched"}
            ]
        ))

    def test_r11_docker_granular_claims_succeed_and_fixed_port_conflicts_fail(self):
        docker_a = self.fixture.acquire("DOCKER-A")
        self.assertIsNotNone(docker_a)
        self.assertIsNone(self.fixture.acquire("DOCKER-B"))
        self.fixture.release(docker_a)
        inventory_path = self.fixture.root / "lab-inventory.json"
        inventory = self.fixture.inventory()
        # Model the checkpoint reconciliation separately. The real engine
        # hold stays active until its owner supplies the required proof.
        for reservation in inventory["reservations"]:
            if reservation["reservation_id"] == "RSV-DOCKER-LEGACY":
                reservation["released_at"] = "2026-12-11T00:00:00+00:00"
        write_json(inventory_path, inventory)
        self.assertIsNotNone(self.fixture.acquire("DOCKER-A"))
        self.assertIsNotNone(self.fixture.acquire("DOCKER-B"))
        self.assertIsNotNone(self.fixture.acquire("IOS-A"))
        self.assertIsNone(self.fixture.acquire("IOS-EXCLUSIVE"))
        port_a = self.fixture.acquire("PORT-A")
        self.assertIsNotNone(port_a)
        self.assertIsNone(self.fixture.acquire("PORT-B"))
        live_holds = {
            item["reservation_id"]
            for item in self.fixture.inventory()["reservations"]
            if not item.get("released_at")
        }
        self.assertIn("RSV-IOS-LEGACY", live_holds)
        self.assertNotIn("RSV-DOCKER-LEGACY", live_holds)

    def test_r12_ttl_and_active_workload_never_release_ending_hold(self):
        runtime_path = self.fixture.root / "tasks/LEGACY-TASK/runtime.json"
        active = terminal_runtime("LEGACY-TASK", ttl_expired=True)
        active["status"] = "ACK"
        active.pop("completion_status")
        write_json(runtime_path, active)
        with self.assertRaisesRegex(
            (LeaseAuthorityError, LabHandoffError), "not safely terminal"
        ):
            self.fixture.retire()
        self.assertIsNone(self.fixture.inventory()["reservations"][0]["released_at"])

        write_json(runtime_path, terminal_runtime("LEGACY-TASK", ttl_expired=True))
        receipt = self.fixture.retire()
        self.assertFalse(receipt["ttl_used_as_proof"])

    def test_r12_live_fenced_handoff_remains_held_until_terminal_return(self):
        offered = self.fixture.offer()
        with self.assertRaisesRegex(LeaseAuthorityError, "live LAB handoff"):
            self.fixture.retire()
        reservation = self.fixture.store().try_acquire(
            "BORROWER-TASK",
            keys=KEYS,
            owner="borrower-controller",
            scheduled=True,
            lab_claims={f"lab:environment:{LEGACY_ENV}": EXCLUSIVE},
            lab_handoff_id=offered["handoff_id"],
        )
        self.assertIsNotNone(reservation)
        self.assertEqual(offered["handoff_id"], reservation["lab_handoff_id"])
        with self.assertRaisesRegex(LeaseAuthorityError, "live LAB handoff"):
            self.fixture.retire()

    def test_r13_close_pending_empty_tab_release_requires_terminal_and_cleanup(self):
        cleanup = {
            "schema_version": 1,
            "task_id": "TAB-TASK",
            "plan_id": "explicit-empty-tab",
            "proven": True,
            "applied": True,
            "results": [
                {
                    "owner_task_id": "TAB-TASK",
                    "state": "ALREADY_ABSENT",
                    "path": "/tmp/owned.log",
                }
            ],
        }
        self.assertFalse(
            lifecycle.reservation_release_allowed(
                task_id="TAB-TASK",
                status="CLOSE_PENDING",
                terminal_closed=True,
                cleanup_receipt=cleanup,
            )
        )
        self.assertTrue(
            lifecycle.reservation_release_allowed(
                task_id="TAB-TASK",
                status="STOPPED",
                terminal_closed=True,
                cleanup_receipt=cleanup,
            )
        )

    def test_r14_restart_preserves_identity_and_never_grants_duplicate(self):
        first = self.fixture.acquire("FREE-A", owner="controller-one")
        restarted = self.fixture.store()
        active = [
            item
            for item in restarted.read_queue()["reservations"].values()
            if item.get("state") in {"reserved", "launched"}
        ]
        self.assertEqual([first["reservation_id"]], [item["reservation_id"] for item in active])
        self.assertIsNone(
            restarted.try_acquire(
                "FREE-A",
                keys=KEYS,
                owner="controller-two",
                scheduled=True,
            )
        )
        self.assertEqual(1, len(restarted.read_queue()["reservations"]))

    def test_r15_heartbeat_loss_keeps_live_workload_until_stop_proof(self):
        reservation = self.fixture.acquire("FREE-A")
        self.assertIsNotNone(reservation)
        with self.assertRaisesRegex(AdmissionError, "explicit proof"):
            self.fixture.release(reservation, stopped=False)
        current = self.fixture.store().read_queue()["reservations"][reservation["reservation_id"]]
        self.assertEqual("reserved", current["state"])
        released = self.fixture.release(reservation, stopped=True)
        self.assertEqual("released", released["state"])

    def test_r16_wait_owner_releases_unneeded_lease_and_preserves_checkpoint(self):
        checkpoint = self.fixture.root / "PROJECTS/PEER/checkpoint.json"
        before = checkpoint.read_bytes()
        reservation = self.fixture.acquire("FREE-A")
        self.assertIsNotNone(reservation)
        self.fixture.release(reservation)
        self.assertEqual(before, checkpoint.read_bytes())
        self.assertEqual(
            [],
            [
                item
                for item in self.fixture.store().read_queue()["reservations"].values()
                if item.get("state") in {"reserved", "launched"}
            ],
        )

    def test_retirement_blocks_control_pending_and_wrong_checkpoint_owner(self):
        inventory_path = self.fixture.root / "lab-inventory.json"
        inventory = self.fixture.inventory()
        inventory["environments"][0]["control_pending"] = True
        write_json(inventory_path, inventory)
        with self.assertRaisesRegex(LeaseAuthorityError, "pending control"):
            self.fixture.retire()

        inventory["environments"][0]["control_pending"] = False
        write_json(inventory_path, inventory)
        with self.assertRaisesRegex(LeaseAuthorityError, "different BOSS project|not match"):
            self.fixture.retire(current_record=self.fixture.record(BORROWER_PROJECT))

    def test_boss_cli_route_is_exact_and_idempotent(self):
        with mock.patch(
            "devroom_lab_handoff._default_utmctl_status",
            return_value="stopped",
        ):
            first = handle_boss_command(
                self.fixture.root,
                self.fixture.record(LENDER_PROJECT),
                action="lab-retire",
                environment_id=LEGACY_ENV,
                legacy_reservation_id=LEGACY_HOLD,
                cleanup_evidence="Exact lifecycle and VM stop proof",
            )
            second = handle_boss_command(
                self.fixture.root,
                self.fixture.record(LENDER_PROJECT),
                action="lab-retire",
                environment_id=LEGACY_ENV,
                legacy_reservation_id=LEGACY_HOLD,
                cleanup_evidence="Exact lifecycle and VM stop proof",
            )
        self.assertEqual(first["retirement_id"], second["retirement_id"])
        self.assertEqual("RETIRED", second["state"])

    def test_policy_detection_uses_the_room_config(self):
        self.assertTrue(policy_v3_enabled(self.fixture.root))
        self.assertFalse(policy_v3_enabled(self.fixture.root / "unconfigured"))

    def test_existing_lab_handoff_suite_passes_with_staged_modules(self):
        with tempfile.TemporaryDirectory() as temporary:
            mirror = Path(temporary)
            scripts = mirror / "scripts"
            tests = mirror / "tests"
            scripts.mkdir()
            tests.mkdir()
            for source in ORIGINAL_SCRIPTS.glob("*.py"):
                os.symlink(source, scripts / source.name)
            for source in STAGED_SCRIPTS.glob("*.py"):
                destination = scripts / source.name
                if destination.exists() or destination.is_symlink():
                    destination.unlink()
                shutil.copy2(source, destination)
            test_source = TASK_ROOT / "test_devroom_lab_handoff.py"
            shutil.copy2(test_source, tests / test_source.name)
            completed = subprocess.run(
                [sys.executable, "-m", "unittest", "-v", test_source.name],
                cwd=tests,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
