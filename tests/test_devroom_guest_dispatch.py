from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOM = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOM / "scripts"))
import devroom_guest_dispatch as guest
import devroom as controller  # noqa: E402


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


class TaskProxy:
    def __init__(self, root: Path, data: dict):
        self.root = root
        self.data = data
        self.task_id = data["task_id"]
        self.attempt = data["attempt"]
        self.project_id = data["project_id"]
        self.provider = data["provider"]
        self.cwd = Path(data["cwd"])
        self.path = root / "tasks" / self.task_id / "task.json"
        self.task_dir = self.path.parent


class GuestRoom:
    def __init__(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup = self.temp.cleanup
        self.root = Path(self.temp.name) / "room"
        self.root.mkdir()
        (self.root / "config").mkdir()
        (self.root / "scripts").mkdir()
        (self.root / "tasks/runtime").mkdir(parents=True)
        self.set_policy()

    def set_policy(self, *, enabled: bool = True, runner: str = guest.UBUNTU_RUNNER):
        write_json(
            self.root / "config/room.json",
            {
                "schema_version": 1,
                "workers": {
                    "guest_worker": {
                        "schema_version": 1,
                        "enabled": enabled,
                        "runner": runner,
                        "recipe": guest.VM_JOB_RECIPE,
                    }
                },
            },
        )
        (self.root / "config/room.json").chmod(0o644)

    def task(
        self,
        task_id: str,
        *,
        marker: object = None,
        runner: str = guest.UBUNTU_RUNNER,
        command_argv: list[str] | None = None,
    ) -> TaskProxy:
        command_argv = command_argv or [sys.executable, "-c", "pass"]
        cwd = self.root / "work" / task_id
        cwd.mkdir(parents=True)
        task_dir = self.root / "tasks" / task_id
        evidence = task_dir / "evidence"
        evidence.mkdir(parents=True)
        (evidence / "probe.txt").write_text("guest probe\n", encoding="utf-8")
        data = {
            "schema_version": 1,
            "task_id": task_id,
            "attempt": 1,
            "project_id": "fixture-project",
            "role": "builder",
            "provider": "deepseek",
            "cwd": str(cwd),
            "worktree": str(cwd),
            "read_paths": [str(cwd)],
            "write_paths": [str(cwd), str(task_dir)],
            "cleanup": [],
            "worker": {"type": "deepseek", "model": "deepseek-flash", "credential_slot": 1},
            "lab": {
                "platform": "linux",
                "arch": "arm64",
                "runner": runner,
                "environment": guest.UBUNTU_ENVIRONMENT,
            },
            "lab_environment": guest.UBUNTU_ENVIRONMENT,
            "vm_job": {
                "protocol": guest.VM_JOB_PROTOCOL,
                "recipe": guest.VM_JOB_RECIPE,
                "outputs": [],
            },
            "guest_worker": (
                {
                    "runner": guest.UBUNTU_RUNNER,
                    "environment": guest.UBUNTU_ENVIRONMENT,
                    "recipe": guest.VM_JOB_RECIPE,
                    "transport": "vm_job",
                }
                if marker is None
                else marker
            ),
            "acceptance": [
                {
                    "id": "CHECK",
                    "requirement": "offline probe",
                    "command_argv": command_argv,
                    "cwd": str(cwd),
                }
            ],
            "result_path": str(evidence / "result.json"),
            "output_dirs": [str(task_dir)],
            "tools": {"cli": [], "skills": [], "mcp": []},
            "remaining_issues": [],
            "next_action": "BOSS review",
        }
        write_json(task_dir / "task.json", data)
        return TaskProxy(self.root, data)

    def write_result(self, task: TaskProxy, *, status: str = "READY_FOR_REVIEW") -> Path:
        evidence = task.task_dir / "evidence" / "probe.txt"
        result_path = Path(task.data["result_path"])
        write_json(
            result_path,
            {
                "schema_version": 1,
                "task_id": task.task_id,
                "attempt": task.attempt,
                "status": status,
                "summary": "offline guest result",
                "changed_files": [],
                "commit": None,
                "tests": [
                    {
                        "check_id": "CHECK",
                        "command_argv": task.data["acceptance"][0]["command_argv"],
                        "exit_code": 0,
                        "status": "PASS",
                        "evidence_path": str(evidence),
                    }
                ],
                "tools_used": [],
                "remaining_issues": [],
                "next_action": "BOSS review",
            },
        )
        return result_path

    def install_mock_vm_job(self) -> None:
        script = self.root / "scripts/devroom_vm_job.py"
        script.write_text(
            """\
import json
import os
from pathlib import Path
import sys

if len(sys.argv) != 3 or sys.argv[1] != "serve-scheduled":
    raise SystemExit(64)
packet_path = Path(sys.argv[2])
packet = json.loads(packet_path.read_text(encoding="utf-8"))
admission = json.loads(
    (packet_path.parents[2] / "tasks/runtime/admission.json").read_text(encoding="utf-8")
)
reservation = next(
    item for item in admission["reservations"].values()
    if item.get("state") == "launched" and item.get("task_id") == packet["task_id"]
)
evidence = packet_path.parent / "evidence/probe.txt"
result = {
    "schema_version": 1,
    "task_id": packet["task_id"],
    "attempt": packet["attempt"],
    "status": "READY_FOR_REVIEW",
    "summary": "mock Ubuntu VM workload",
    "changed_files": [],
    "commit": None,
    "tests": [{
        "check_id": packet["acceptance"][0]["id"],
        "command_argv": packet["acceptance"][0]["command_argv"],
        "exit_code": 0,
        "status": "PASS",
        "evidence_path": str(evidence),
    }],
    "tools_used": ["mock-vm-job"],
    "remaining_issues": [],
    "next_action": "BOSS review",
}
Path(packet["result_path"]).write_text(json.dumps(result, indent=2) + "\\n", encoding="utf-8")
(packet_path.parent / "vm-invoked.json").write_text(
    json.dumps({"reservation_id": reservation["reservation_id"]}) + "\\n",
    encoding="utf-8",
)
""",
            encoding="utf-8",
        )
        script.chmod(0o644)


class GuestDispatchTests(unittest.TestCase):
    def test_registry_is_authoritative_for_admission(self):
        room = GuestRoom()
        self.addCleanup(room.addCleanup)
        config = room.root / "config/room.json"
        write_json(config, {"workers": {"guest_worker": {
            "schema_version": 1, "enabled": True, "capability_registry": guest.CAPABILITY_REGISTRY,
        }}})
        path = room.root / guest.CAPABILITY_REGISTRY
        registry = {
            "schema_version": 1, "guest_default_enabled": False,
            "routing": {guest.UBUNTU_ENVIRONMENT: {
                "recipe": guest.VM_JOB_RECIPE, "runner": guest.UBUNTU_RUNNER,
                "providers": {"deepseek": {"dispatch": "VERIFIED_SCOPED", "task_ids": []}},
            }},
            "guest": {guest.UBUNTU_ENVIRONMENT: {"historical_status": "BLOCKED_BWRAP_LOOPBACK"}},
        }
        write_json(path, registry)
        task = room.task("REGISTRY-CHECK")
        self.assertEqual(guest.route_for_task(task)["policy"]["capability_registry"], guest.CAPABILITY_REGISTRY)
        capability = registry["routing"][guest.UBUNTU_ENVIRONMENT]["providers"]["deepseek"]
        capability["oracle_ids"] = ["pdx-ubuntu-c-smoke-v1"]
        write_json(path, registry)
        with self.assertRaisesRegex(guest.GuestDispatchError, "needs an oracle"):
            guest.route_for_task(task)
        task.data["vm_job"]["workload"] = {"oracle_id": "pdx-ubuntu-c-smoke-v1"}
        self.assertEqual(guest.route_for_task(task)["recipe"], guest.VM_JOB_RECIPE)
        capability["dispatch"] = "DISABLED"
        write_json(path, registry)
        with self.assertRaisesRegex(guest.GuestDispatchError, "no dispatch capability"):
            guest.route_for_task(task)

    def test_policy_denial_and_marker_fail_closed(self):
        fixture = GuestRoom()
        self.addCleanup(fixture.temp.cleanup)
        task = fixture.task("POLICY")
        self.assertEqual(guest.route_for_task(task)["recipe"], guest.VM_JOB_RECIPE)

        fixture.set_policy(enabled=False)
        with self.assertRaisesRegex(guest.GuestDispatchError, "not enabled"):
            guest.route_for_task(task)

        fixture.set_policy(runner="wrong-runner")
        with self.assertRaisesRegex(guest.GuestDispatchError, "does not name Ubuntu"):
            guest.route_for_task(task)

        fixture.set_policy()
        task.data["guest_worker"]["runner"] = "wrong-runner"
        with self.assertRaisesRegex(guest.GuestDispatchError, "does not name Ubuntu"):
            guest.route_for_task(task)
        task.data.pop("guest_worker")
        with self.assertRaisesRegex(guest.GuestDispatchError, "requires the guest_worker"):
            guest.route_for_task(task)

    def test_real_mocked_launch_waits_for_launched_and_persists_receipt(self):
        fixture = GuestRoom()
        self.addCleanup(fixture.temp.cleanup)
        task = fixture.task("LAUNCH")
        fixture.install_mock_vm_job()
        reservation_id = "reservation-1"
        admission_path = fixture.root / "tasks/runtime/admission.json"
        state = {
            "schema_version": 1,
            "tasks": {},
            "reservations": {
                reservation_id: {
                    "reservation_id": reservation_id,
                    "task_id": task.task_id,
                    "project_id": task.project_id,
                    "attempt": task.attempt,
                    "state": "reserved",
                    "resource_claims": {
                        f"lab:environment:{guest.UBUNTU_ENVIRONMENT}": "EXCLUSIVE"
                    },
                }
            },
        }
        write_json(admission_path, state)
        route = guest.route_for_task(task)
        launched = guest.spawn_supervisor(task, task.path, reservation_id, wait_seconds=5)
        try:
            self.assertIsInstance(launched["pid"], int)
            self.assertTrue(launched["pid_fingerprint"])
            self.assertTrue(
                guest.process_is_owned(
                    launched["pid"], launched["pid_fingerprint"]
                )
            )
            self.assertIn("serve-scheduled", launched["vm_job_argv"])
            self.assertFalse((task.task_dir / "vm-invoked.json").exists())

            time.sleep(0.2)
            self.assertFalse((task.task_dir / "vm-invoked.json").exists())
            state["reservations"][reservation_id]["state"] = "launched"
            write_json(admission_path, state)

            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                receipt_path = task.task_dir / guest.SUPERVISOR_RECEIPT
                if receipt_path.is_file():
                    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
                    if receipt.get("state") == "COMPLETED":
                        break
                time.sleep(0.05)
            else:
                self.fail("mock guest supervisor did not complete")
        finally:
            if guest.process_is_owned(
                launched["pid"], launched["pid_fingerprint"]
            ):
                os.kill(launched["pid"], 15)
        self.assertTrue((task.task_dir / "vm-invoked.json").is_file())
        result = json.loads(Path(task.data["result_path"]).read_text(encoding="utf-8"))
        self.assertEqual(result["task_id"], task.task_id)
        runtime = {
            "controller_mode": guest.CONTROLLER_MODE,
            "guest_worker": route,
            "reservation_id": reservation_id,
        }
        recovered = guest.receipt_for_runtime(task, runtime)
        self.assertIsNotNone(recovered)
        self.assertEqual(recovered["exit_code"], 0)
        self.assertEqual(recovered["job_key"], guest.job_key(task.task_id, 1, reservation_id))

    def test_dispatch_policy_denial_does_not_fall_back_to_host(self):
        fixture = GuestRoom()
        self.addCleanup(fixture.temp.cleanup)
        task = fixture.task("DENIED")
        fixture.set_policy(enabled=False)
        with mock.patch.object(controller, "ROOT", fixture.root), mock.patch.object(
            controller, "materialize_worker_home"
        ) as host_home, mock.patch.object(controller, "start_server") as host_server:
            with self.assertRaisesRegex(controller.RoomError, "not enabled"):
                controller.dispatch(task.path)
        host_home.assert_not_called()
        host_server.assert_not_called()

    def test_status_watch_accept_and_stop_use_guest_lifecycle(self):
        fixture = GuestRoom()
        self.addCleanup(fixture.temp.cleanup)
        task = fixture.task("STATUS")
        fixture.write_result(task)
        runtime = {
            "schema_version": 1,
            "task_id": task.task_id,
            "attempt": task.attempt,
            "worker_id": task.task_id.lower(),
            "model": "deepseek-flash",
            "model_provider": "deepseek",
            "cwd": task.data["cwd"],
            "output_dirs": task.data["output_dirs"],
            "status": "GUEST_RUNNING",
            "controller_mode": guest.CONTROLLER_MODE,
            "guest_worker": guest.route_for_task(task),
            "reservation_id": "reservation-guest",
            "result_baseline": {"exists": False},
        }
        write_json(task.task_dir / "runtime.json", runtime)
        write_json(task.task_dir / "vm-job" / "attempt-1" / "receipt.json", {"status": "PASS"})
        supervisor = {"state": "COMPLETED", "job_key": "test-guest-job", "exit_code": 0}
        empty_admission = {
            "state": "AVAILABLE",
            "task": None,
            "reservation": None,
        }
        with mock.patch.object(controller, "ROOT", fixture.root), mock.patch.object(
            controller, "_status_admission_receipt", return_value=empty_admission
        ), mock.patch.object(guest, "receipt_for_runtime", return_value=supervisor), mock.patch.object(
            controller, "_release_v3_reservation", return_value={"state": "released"}
        ), mock.patch.object(controller.AdmissionStore, "mark_accepted", return_value={}):
            line, status = controller.status_summary(task.task_id)
            self.assertIn("status=READY_FOR_REVIEW", line)
            self.assertEqual(status["state"], "READY_FOR_REVIEW")
            self.assertFalse(status["tui"])

            event, wait_state = controller.watch_room(
                root=fixture.root,
                timeout=2,
                task_ids=[task.task_id],
            )
            self.assertEqual(wait_state, "EVENT")
            self.assertEqual(event["type"], "READY_FOR_REVIEW")
            self.assertEqual(event["thread_id"], "NO_THREAD")

            accepted = controller.accept_task(task.task_id)
            self.assertEqual(accepted["decision"], "ACCEPTED")
            self.assertTrue((task.task_dir / "guest-checkpoint.json").is_file())
            self.assertEqual(controller.load_runtime(controller.task_context(
                task.task_id, root=fixture.root
            ))["status"], "ACCEPTED")

        stop_task = fixture.task("STOP-GUEST")
        stop_runtime = dict(runtime)
        stop_runtime.update(task_id=stop_task.task_id, cwd=stop_task.data["cwd"])
        stop_runtime.pop("reservation_id")
        write_json(stop_task.task_dir / "runtime.json", stop_runtime)
        with mock.patch.object(controller, "ROOT", fixture.root):
            stopped = controller.stop_task(stop_task.task_id)
        self.assertEqual(stopped["status"], "STOPPED")
        self.assertEqual(stopped["completion_status"], "STOPPED")


if __name__ == "__main__":
    unittest.main()
