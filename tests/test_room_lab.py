from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import devroom as controller  # noqa: E402
import devroom_admission as admission  # noqa: E402
import devroom_lab  # noqa: E402
import devroom_resources  # noqa: E402


def fixture() -> dict:
    return {
        "schema_version": 1,
        "generated_at": "2026-12-09T00:00:00+00:00",
        "environments": [
            {
                "id": "ios-untested",
                "name": "iPad untested",
                "platform": "ios",
                "arch": "arm64",
                "capabilities": ["build", "install", "launch", "test", "uninstall"],
                "status": "AVAILABLE_UNTESTED",
                "priority": 20,
            },
            {
                "id": "ios-verified",
                "name": "iPad verified",
                "platform": "ios",
                "arch": "arm64",
                "capabilities": ["build", "install", "launch", "test", "uninstall"],
                "status": "AVAILABLE_VERIFIED",
                "priority": 30,
            },
            {
                "id": "ios-x86",
                "name": "Intel simulator",
                "platform": "ios",
                "arch": "x86_64",
                "capabilities": ["build", "install"],
                "status": "AVAILABLE_VERIFIED",
                "priority": 1,
            },
            {
                "id": "android-blocked",
                "name": "Broken AVD",
                "platform": "android",
                "arch": "arm64",
                "capabilities": ["build", "install", "test"],
                "status": "BLOCKED",
                "priority": 1,
            },
        ],
        "reservations": [],
    }


def docker_fixture() -> dict:
    data = fixture()
    data["environments"].append(
        {
            "id": "docker-fixture",
            "kind": "container-runtime",
            "name": "Docker fixture",
            "platform": "linux",
            "arch": "arm64",
            "capabilities": ["build", "run", "test"],
            "status": "AVAILABLE_VERIFIED",
            "priority": 1,
        }
    )
    return data


class SelectionTests(unittest.TestCase):
    def test_filters_exact_platform_arch_and_all_capabilities(self) -> None:
        matches = devroom_lab.select_environments(
            fixture(),
            platform_name="ios",
            architecture="arm64",
            capabilities=["install", "launch", "test"],
        )

        self.assertEqual(["ios-verified", "ios-untested"], [item["id"] for item in matches])

    def test_verified_wins_even_when_untested_has_lower_priority(self) -> None:
        data = fixture()
        data["environments"][0]["priority"] = 1
        matches = devroom_lab.select_environments(
            data,
            platform_name="ios",
            architecture="aarch64",
        )

        self.assertEqual("ios-verified", matches[0]["id"])
        self.assertEqual("AVAILABLE_VERIFIED", matches[0]["effective_status"])

    def test_blocked_and_busy_are_not_selected(self) -> None:
        data = fixture()
        reservation, created = devroom_lab.reserve_environment(
            data,
            environment_id="ios-verified",
            owner="worker-a",
            purpose="fixture",
        )
        self.assertTrue(created)
        self.assertTrue(reservation["reservation_id"].startswith("RSV-"))

        matches = devroom_lab.select_environments(
            data, platform_name="ios", architecture="arm64"
        )

        self.assertEqual(["ios-untested"], [item["id"] for item in matches])
        self.assertEqual(
            "BUSY",
            devroom_lab.effective_status(
                data["environments"][1], devroom_lab.active_reservations(data)
            ),
        )

    def test_verified_only_fails_truthfully(self) -> None:
        data = fixture()
        data["environments"][1]["status"] = "BLOCKED"
        matches = devroom_lab.select_environments(
            data,
            platform_name="ios",
            architecture="arm64",
            verified_only=True,
        )

        self.assertEqual([], matches)

    def test_cli_accepts_inventory_after_subcommand(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "inventory.json"
            path.write_text(json.dumps(fixture()), encoding="utf-8")
            result = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/devroom_lab.py"),
                    "select",
                    "--inventory",
                    str(path),
                    "--platform",
                    "ios",
                    "--arch",
                    "arm64",
                    "--capability",
                    "install",
                ],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(
            "ios-verified", json.loads(result.stdout)["selected"]["id"]
        )

    def test_busy_selection_exposes_only_safe_holder_metadata(self) -> None:
        data = docker_fixture()
        reservation, _ = devroom_lab.reserve_environment(
            data,
            environment_id="docker-fixture",
            owner="owner-live",
            purpose="private purpose is not projected",
        )

        self.assertEqual(
            [],
            devroom_lab.select_environments(
                data, platform_name="linux", architecture="arm64"
            ),
        )
        matches = devroom_lab.select_environments(
            data,
            platform_name="linux",
            architecture="arm64",
            include_busy=True,
        )

        self.assertEqual("BUSY", matches[0]["effective_status"])
        self.assertEqual(
            {
                "reservation_id": reservation["reservation_id"],
                "environment_id": "docker-fixture",
                "owner": "owner-live",
                "created_at": reservation["created_at"],
            },
            matches[0]["reservation"],
        )
        self.assertNotIn("purpose", matches[0]["reservation"])


class ReservationTests(unittest.TestCase):
    def test_reservation_id_is_stable_and_repeat_is_idempotent(self) -> None:
        data = fixture()
        first, created = devroom_lab.reserve_environment(
            data, environment_id="ios-untested", owner="worker-a"
        )
        self.assertTrue(created)

        expected = devroom_lab.stable_reservation_id("ios-untested", "worker-a")
        self.assertEqual(expected, first["reservation_id"])
        repeated, created_again = devroom_lab.reserve_environment(
            data, environment_id="ios-untested", owner="worker-a"
        )
        self.assertFalse(created_again)
        self.assertEqual(expected, repeated["reservation_id"])
        self.assertEqual(1, len(data["reservations"]))

    def test_conflicting_owner_is_rejected_then_release_allows_reserve(self) -> None:
        data = fixture()
        reservation, _ = devroom_lab.reserve_environment(
            data, environment_id="ios-untested", owner="worker-a"
        )
        with self.assertRaises(devroom_lab.ReservationConflictError):
            devroom_lab.reserve_environment(
                data, environment_id="ios-untested", owner="worker-b"
            )

        released, changed = devroom_lab.release_reservation(
            data,
            reservation_id=reservation["reservation_id"],
            owner="worker-a",
        )
        self.assertTrue(changed)
        self.assertIsNotNone(released["released_at"])

        next_reservation, created = devroom_lab.reserve_environment(
            data, environment_id="ios-untested", owner="worker-b"
        )
        self.assertTrue(created)
        self.assertEqual("worker-b", next_reservation["owner"])

    def test_released_reservation_is_reactivated_without_duplicate_id(self) -> None:
        data = fixture()
        first, _ = devroom_lab.reserve_environment(
            data, environment_id="ios-untested", owner="worker-a"
        )
        devroom_lab.release_reservation(
            data,
            reservation_id=first["reservation_id"],
            owner="worker-a",
        )
        second, changed = devroom_lab.reserve_environment(
            data, environment_id="ios-untested", owner="worker-a"
        )

        self.assertTrue(changed)
        self.assertEqual(first["reservation_id"], second["reservation_id"])
        self.assertIsNone(second["released_at"])
        self.assertEqual(1, len(data["reservations"]))
        devroom_lab.validate_inventory(data)

    def test_blocked_environment_cannot_be_reserved(self) -> None:
        with self.assertRaises(devroom_lab.EnvironmentUnavailableError):
            devroom_lab.reserve_environment(
                fixture(), environment_id="android-blocked", owner="worker-a"
            )


class InventoryValidationTests(unittest.TestCase):
    def test_duplicate_ids_are_rejected(self) -> None:
        data = fixture()
        data["environments"][1]["id"] = data["environments"][0]["id"]
        with self.assertRaisesRegex(devroom_lab.InventoryError, "duplicate environment id"):
            devroom_lab.validate_inventory(data)

    def test_unknown_status_is_rejected(self) -> None:
        data = fixture()
        data["environments"][0]["status"] = "AVAILABLE"
        with self.assertRaisesRegex(devroom_lab.InventoryError, "unsupported"):
            devroom_lab.validate_inventory(data)

    def test_atomic_json_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "inventory.json"
            data = fixture()
            devroom_lab.atomic_write_json(path, data)
            loaded = json.loads(path.read_text(encoding="utf-8"))

            self.assertEqual(data, loaded)
            validate_copy = copy.deepcopy(loaded)
            devroom_lab.validate_inventory(validate_copy)


class DockerResourceClaimTests(unittest.TestCase):
    def test_shared_namespaces_are_distinct_and_every_fixed_value_is_exclusive(self) -> None:
        first, first_namespace = devroom_resources.docker_resources(
            {
                "ports": [42424],
                "containers": ["fixture-api"],
                "compose_projects": ["fixture-compose"],
                "networks": ["fixture-network"],
                "volumes": ["fixture-volume"],
                "databases": ["fixture-db"],
                "images": ["python:3.13-alpine"],
            },
            environment_id="docker-linux-arm64",
            project_id="project-a",
            task_id="TASK-A",
            attempt=1,
        )
        second, second_namespace = devroom_resources.docker_resources(
            {},
            environment_id="docker-linux-arm64",
            project_id="project-b",
            task_id="TASK-B",
            attempt=1,
        )
        engine = "lab:environment:docker-linux-arm64"

        self.assertNotEqual(first_namespace, second_namespace)
        self.assertEqual(devroom_resources.SHARED, first[engine])
        self.assertEqual(devroom_resources.SHARED, second[engine])
        self.assertEqual([], devroom_resources.conflicts(first, second))
        for claim in (
            "host:port:42424",
            f"{engine}:containers:fixture-api",
            f"{engine}:compose_projects:fixture-compose",
            f"{engine}:networks:fixture-network",
            f"{engine}:volumes:fixture-volume",
            f"{engine}:databases:fixture-db",
            f"{engine}:images:python:3.13-alpine",
        ):
            self.assertEqual(devroom_resources.EXCLUSIVE, first[claim])

    def test_exclusive_engine_and_shared_fixed_names_conflict(self) -> None:
        engine = "lab:environment:docker-linux-arm64"
        shared, _ = devroom_resources.docker_resources(
            {},
            environment_id="docker-linux-arm64",
            project_id="project-a",
            task_id="TASK-A",
            attempt=1,
        )
        exclusive, _ = devroom_resources.docker_resources(
            {"mode": "exclusive"},
            environment_id="docker-linux-arm64",
            project_id="project-b",
            task_id="TASK-B",
            attempt=1,
        )
        fixed_a, _ = devroom_resources.docker_resources(
            {"volumes": ["database-data"]},
            environment_id="docker-linux-arm64",
            project_id="project-a",
            task_id="TASK-A",
            attempt=1,
        )
        fixed_b, _ = devroom_resources.docker_resources(
            {"volumes": ["database-data"]},
            environment_id="docker-linux-arm64",
            project_id="project-b",
            task_id="TASK-B",
            attempt=1,
        )

        self.assertEqual([engine], devroom_resources.conflicts(shared, exclusive))
        self.assertEqual(
            [f"{engine}:volumes:database-data"],
            devroom_resources.conflicts(fixed_a, fixed_b),
        )

    def test_invalid_docker_fields_and_names_fail_closed(self) -> None:
        arguments = {
            "environment_id": "docker-linux-arm64",
            "project_id": "project-a",
            "task_id": "TASK-A",
            "attempt": 1,
        }
        for raw in (
            {"containers": ["Uppercase"]},
            {"ports": [True]},
            {"images": ["registry.invalid/image:bad tag"]},
            {"unknown": []},
            {"mode": "isolated"},
        ):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    devroom_resources.docker_resources(raw, **arguments)


class DockerAdmissionTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(temporary_directory.cleanup)
        self.root = Path(temporary_directory.name).resolve()
        self.inventory_path = self.root / "lab-inventory.json"
        devroom_lab.atomic_write_json(self.inventory_path, docker_fixture())
        self.store = admission.AdmissionStore(
            self.root,
            resource_provider=lambda: {
                "cpu_count": 16.0,
                "cpu_available": 16.0,
                "load_1": 0.0,
                "memory_total_mb": 32768.0,
                "memory_available_mb": 32768.0,
                "memory_pressure": 0.0,
                "disk_free_mb": 100000.0,
            },
        )

    def task(self, task_id: str, project_id: str, docker: dict | None = None):
        task_dir = self.root / "tasks" / task_id
        cwd = self.root / "worktrees" / task_id
        output = task_dir / "output"
        cwd.mkdir(parents=True)
        output.mkdir(parents=True)
        data = {
            "schema_version": 1,
            "task_id": task_id,
            "project_id": project_id,
            "attempt": 1,
            "role": "builder",
            "cwd": str(cwd),
            "worktree": str(cwd),
            "output_dirs": [str(output)],
            "result_path": str(output / "result.json"),
            "dependencies": [],
            "worker": {"model": "deepseek-flash", "credential_slot": 1},
            "provider": "deepseek",
            "resource_requirements": {"cpu": 1, "memory_mb": 256},
            "lab": {
                "platform": "linux",
                "arch": "arm64",
                "capabilities": ["test"],
                "docker": docker or {},
            },
            "read_paths": [str(self.root)],
            "write_paths": [str(cwd)],
            "acceptance": [{"id": "fixture", "command_argv": ["true"]}],
        }
        return controller.TaskContext(task_dir / "task.json", data, self.root)

    def register(self, *tasks):
        records = [controller._admission_task_record(task) for task in tasks]
        self.store.register_tasks(records)
        return records

    def acquire(self, task):
        registered = next(
            item
            for item in self.store.read_queue()["tasks"]
            if item["task_id"] == task.task_id
        )
        return controller._acquire_task(
            task,
            self.store,
            ["fixture-key"],
            False,
            registered,
        )

    def test_shared_docker_tasks_acquire_together_with_unique_namespaces(self) -> None:
        first = self.task("DOCKER-A", "project-a")
        second = self.task("DOCKER-B", "project-b")
        self.register(first, second)

        first_selection, first_reservation = self.acquire(first)
        second_selection, second_reservation = self.acquire(second)

        self.assertIsNotNone(first_reservation)
        self.assertIsNotNone(second_reservation)
        self.assertEqual(
            devroom_resources.SHARED,
            first_selection["resource_claims"]["lab:environment:docker-fixture"],
        )
        self.assertNotEqual(
            first_selection["selected"]["docker_isolation"]["namespace"],
            second_selection["selected"]["docker_isolation"]["namespace"],
        )
        for reservation in (first_reservation, second_reservation):
            self.store.release(
                reservation["reservation_id"],
                owner=reservation["owner"],
                owned_processes_stopped=True,
            )

    def test_fixed_volume_and_exclusive_engine_overlap_wait_on_exact_claims(self) -> None:
        first = self.task("DOCKER-FIXED-A", "project-a", {"volumes": ["test-db"]})
        second = self.task("DOCKER-FIXED-B", "project-b", {"volumes": ["test-db"]})
        maintenance = self.task("DOCKER-ENGINE", "project-c", {"mode": "exclusive"})
        self.register(first, second, maintenance)

        _, reservation = self.acquire(first)
        self.assertIsNotNone(reservation)
        _, second_reservation = self.acquire(second)
        _, maintenance_reservation = self.acquire(maintenance)

        self.assertIsNone(second_reservation)
        self.assertIsNone(maintenance_reservation)
        queue = self.store.read_queue()
        tasks = {item["task_id"]: item for item in queue["tasks"]}
        self.assertIn(
            "resource lab:environment:docker-fixture:volumes:test-db "
            "is active for DOCKER-FIXED-A",
            tasks["DOCKER-FIXED-B"]["block_reasons"],
        )
        self.assertIn(
            "resource lab:environment:docker-fixture is active for DOCKER-FIXED-A",
            tasks["DOCKER-ENGINE"]["block_reasons"],
        )
        self.store.release(
            reservation["reservation_id"],
            owner=reservation["owner"],
            owned_processes_stopped=True,
        )

    def test_valid_legacy_busy_holder_blocks_without_creating_admission_claim(self) -> None:
        inventory = docker_fixture()
        holder, _ = devroom_lab.reserve_environment(
            inventory,
            environment_id="docker-fixture",
            owner="owner-live",
            purpose="legacy whole-engine lease",
        )
        devroom_lab.atomic_write_json(self.inventory_path, inventory)
        task = self.task("DOCKER-NEW", "project-a")
        self.register(task)

        selection, reservation = self.acquire(task)

        self.assertIsNone(reservation)
        self.assertTrue(selection["busy"])
        self.assertEqual("BUSY", selection["selected"]["status"])
        self.assertEqual(
            holder["reservation_id"],
            selection["selected"]["reservation"]["reservation_id"],
        )
        self.assertEqual(
            "owner-live", selection["selected"]["reservation"]["owner"]
        )
        self.assertIn("holder=owner-live", selection["reason"])
        self.assertIn(
            "scope=lab:environment:docker-fixture", selection["reason"]
        )
        self.assertIn("condition=active whole-environment reservation", selection["reason"])
        self.assertEqual({}, self.store.read_queue()["reservations"])

    def test_release_retains_active_reservation_until_all_docker_residue_is_gone(self) -> None:
        task = self.task("DOCKER-RELEASE", "project-a", {"networks": ["fixed-network"]})
        self.register(task)
        selection, reservation = self.acquire(task)
        self.assertIsNotNone(reservation)
        runtime = {
            "schema_version": 1,
            "task_id": task.task_id,
            "attempt": task.attempt,
            "status": "READY_FOR_REVIEW",
            "reservation_id": reservation["reservation_id"],
            "reservation_owner": reservation["owner"],
            "lab_selection": selection,
            "cleanup_receipt": {
                "task_id": task.task_id,
                "proven": True,
                "applied": True,
                "declaration": "explicit-empty",
                "results": [],
            },
        }

        def network_residue(command, **kwargs):
            present = (
                command[1] == "network"
                and "name=^fixed\\-network$" in command
            )
            return mock.Mock(returncode=0, stdout="network-id\n" if present else "")

        with (
            mock.patch.object(
                controller,
                "_process_exit_receipt",
                return_value={"probe_complete": True, "stopped": True, "processes": []},
            ),
            mock.patch.object(controller.subprocess, "run", side_effect=network_residue),
        ):
            self.assertIsNone(controller._release_v3_reservation(task, runtime))

        pending = controller.load_runtime(task)
        self.assertEqual("STOP_PENDING", pending["status"])
        self.assertEqual(
            "docker_task_resources_not_verified_removed",
            pending["release_blocked"],
        )
        self.assertIn(
            "network:name=^fixed\\-network$",
            pending["docker_resource_residue"],
        )
        active = self.store.read_queue()["reservations"][reservation["reservation_id"]]
        self.assertEqual("reserved", active["state"])

        with (
            mock.patch.object(
                controller,
                "_process_exit_receipt",
                return_value={"probe_complete": True, "stopped": True, "processes": []},
            ),
            mock.patch.object(
                controller.subprocess,
                "run",
                return_value=mock.Mock(returncode=0, stdout=""),
            ),
        ):
            released = controller._release_v3_reservation(task, runtime)

        self.assertEqual("released", released["state"])
        self.assertNotIn("docker_resource_residue", controller.load_runtime(task))


class DockerLifecycleTests(unittest.TestCase):
    def runtime(self) -> dict:
        return {
            "lab_selection": {
                "selected": {
                    "docker_isolation": {
                        "namespace": "room-fixture",
                        "compose_project": "room-fixture",
                        "fixed_resources": {
                            "containers": ["fixed-container"],
                            "compose_projects": ["fixed-compose"],
                            "networks": ["fixed-network"],
                            "volumes": ["fixed-volume"],
                        },
                    }
                }
            }
        }

    def test_quiescence_checks_container_network_and_volume_namespaces(self) -> None:
        commands = []

        def empty(command, **kwargs):
            commands.append(command)
            return mock.Mock(returncode=0, stdout="")

        with mock.patch.object(controller.subprocess, "run", side_effect=empty):
            self.assertTrue(controller._docker_quiescence(self.runtime()))

        self.assertTrue(any(command[:3] == ["docker", "ps", "-aq"] for command in commands))
        self.assertTrue(
            any(command[:4] == ["docker", "network", "ls", "-q"] for command in commands)
        )
        self.assertTrue(
            any(command[:4] == ["docker", "volume", "ls", "-q"] for command in commands)
        )
        self.assertTrue(
            any(
                "name=^room-fixture([_.-].*)?$" in command
                for command in commands
                if command[1] == "network"
            )
        )

    def test_namespaced_volume_residue_blocks_and_is_reported(self) -> None:
        def residue(command, **kwargs):
            present = (
                command[1] == "volume"
                and "name=^room-fixture([_.-].*)?$" in command
            )
            return mock.Mock(returncode=0, stdout="volume-id\n" if present else "")

        with mock.patch.object(controller.subprocess, "run", side_effect=residue):
            found = controller._docker_resource_residue(self.runtime())

        self.assertIn(
            "volume:name=^room-fixture([_.-].*)?$",
            found,
        )

    def test_docker_probe_failure_is_not_treated_as_quiescence(self) -> None:
        with mock.patch.object(
            controller.subprocess,
            "run",
            return_value=mock.Mock(returncode=1, stdout=""),
        ):
            self.assertFalse(controller._docker_quiescence(self.runtime()))


if __name__ == "__main__":
    unittest.main()
