from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


ROOM_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOM_ROOT / "scripts"
WORKTREE = Path(__file__).resolve().parent
sys.path[:0] = [str(WORKTREE), str(SCRIPTS)]

import devroom_vm_guest_workload as workload
import devroom_vm_job as vm_job


def digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def make_packet(
    source: bytes = b"bounded source\n",
    *,
    declared_output: str | None = None,
    worker_type: str = "PRIMARY_DEEPSEEK",
    oracle_id: str | None = None,
) -> dict:
    outputs = [workload.RESULT_ARTIFACT]
    if declared_output is not None:
        outputs.append(workload.OUTPUT_ARTIFACT)
    workload_block = {
        "prompt": "Make one bounded change and report the exact turn exit.",
        "timeout_seconds": 90,
    }
    if declared_output is not None:
        workload_block["declared_output"] = declared_output
    if oracle_id is not None:
        workload_block["oracle_id"] = oracle_id
    return {
        "schema_version": 1,
        "task_id": "TASK-WORKLOAD-1",
        "project_id": "PROJECT-WORKLOAD-1",
        "attempt": 1,
        "role": "developer",
        "provider": "deepseek",
        "worker": {
            "type": worker_type,
            "model": "deepseek-flash",
        },
        "lab": {
            "runner": workload.UBUNTU_UUID,
            "environment": workload.UBUNTU_ENVIRONMENT,
        },
        "vm_job": {
            "protocol": vm_job.PROTOCOL,
            "recipe": workload.RECIPE,
            "expires_at": "2099-01-01T00:00:00Z",
            "outputs": outputs,
            "pinned_inputs": [
                {
                    "name": "task-source.txt",
                    "path": "task-source.txt",
                    "sha256": digest(source),
                }
            ],
            "workload": workload_block,
        },
        "acceptance": [
            {
                "id": "CHECK-1",
                "requirement": "Focused offline regression passes",
                "command_argv": ["python", "-m", "unittest", "focused.py"],
                "cwd": "/task/root",
            }
        ],
    }


def make_room(root: Path, packet: dict, *, source: bytes) -> None:
    task = root / "tasks" / packet["task_id"]
    task.mkdir(parents=True)
    (task / "task-source.txt").write_bytes(source)
    scripts = root / "scripts"
    scripts.mkdir()
    (scripts / "deepseek_credential.py").write_text(
        "raise SystemExit(0)\n",
        encoding="utf-8",
    )
    runtime = root / "tasks" / "runtime"
    runtime.mkdir()
    admission = {
        "schema_version": 1,
        "tasks": {
            packet["task_id"]: {
                "task_id": packet["task_id"],
                "project_id": packet["project_id"],
                "attempt": packet["attempt"],
                "packet_sha256": digest(
                    json.dumps(packet, sort_keys=True).encode("utf-8")
                ),
                "lab_environment": workload.UBUNTU_ENVIRONMENT,
                "provider": "deepseek",
            }
        },
        "reservations": {
            "RES-1": {
                "reservation_id": "RES-1",
                "task_id": packet["task_id"],
                "project_id": packet["project_id"],
                "attempt": packet["attempt"],
                "state": "launched",
                "provider": "deepseek",
                "key_id": "key-selected-1",
                "resource_claims": {workload.UBUNTU_CLAIM: "EXCLUSIVE"},
            }
        },
    }
    (runtime / "admission.json").write_text(
        json.dumps(admission),
        encoding="utf-8",
    )


class FakeRun:
    def __init__(self, guest_job: str | None = None):
        self.guest_job = guest_job
        self.calls: list[tuple[tuple, dict]] = []

    def __call__(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        if workload.GUEST_MKDIR in args:
            self.guest_job = f"{workload.GUEST_ROOT}/jobs/{args[-1]}"
            return subprocess.CompletedProcess(
                args,
                0,
                (json.dumps({"path": self.guest_job}) + "\n").encode(),
                b"",
            )
        if workload.GUEST_RECEIVER in args:
            payload = kwargs.get("data", b"")
            return subprocess.CompletedProcess(
                args,
                0,
                (
                    json.dumps(
                        {
                            "bytes": len(payload),
                            "sha256": digest(payload),
                        },
                        sort_keys=True,
                    )
                    + "\n"
                ).encode(),
                b"",
            )
        if workload.GUEST_CLEANUP in args:
            return subprocess.CompletedProcess(
                args,
                0,
                (
                    json.dumps(
                        {"path": self.guest_job, "removed": True},
                        sort_keys=True,
                    )
                    + "\n"
                ).encode(),
                b"",
            )
        raise AssertionError(f"unexpected QGA command: {args!r}")


def guest_receipt(
    packet: dict,
    reservation_id: str,
    *,
    output: bytes | None = None,
    timed_out: bool = False,
    exit_code: int = 0,
    oracle_status: str = "PASS",
) -> dict:
    request = workload.validate_packet(packet)
    declared = None
    if request.declared_output is not None and output is not None:
        declared = {
            "name": request.declared_output,
            "bytes": len(output),
            "sha256": digest(output),
            "data_base64": base64.b64encode(output).decode("ascii"),
        }
    oracle = None
    if request.oracle_id is not None:
        prefix = [
            "codex",
            "sandbox",
            "--cd",
            "<workspace>",
            "-P",
            ":workspace",
            "--",
        ]
        compile_check = {
            "id": "compile",
            "command_argv": prefix
            + ["/usr/bin/cc", "-Wall", "-Werror", "main.c", "-o", "pdx-smoke"],
            "exit_code": 0,
            "timed_out": False,
            "stdout": "",
            "stderr": "",
        }
        run_check = {
            "id": "run",
            "command_argv": prefix + ["./pdx-smoke"],
            "exit_code": 0 if oracle_status == "PASS" else 1,
            "timed_out": False,
            "stdout": (
                workload.ORACLE_MARKER + "\n"
                if oracle_status == "PASS"
                else "wrong marker\n"
            ),
            "stderr": "",
        }
        oracle = {
            "id": workload.VM_WORKLOAD_ORACLE,
            "status": oracle_status,
            "sandbox_mode": "workspace-write",
            "apparmor_profile": ":workspace",
            "credentials_removed": True,
            "checks": [compile_check, run_check],
        }
    return {
        "schema_version": 1,
        "state": "timed_out" if timed_out else "succeeded",
        "scope": request.guest_document(reservation_id)["scope"],
        "cli_version": workload.CODEX_VERSION,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "turn_completed": not timed_out,
        "event_summary": {
            "count": 3,
            "thread_ids": ["thread-1"],
            "turn_ids": ["turn-1"],
            "truncated": False,
        },
        "declared_output": declared,
        "oracle": oracle,
    }


class WorkloadValidationTests(unittest.TestCase):
    def test_primary_deepseek_packet_is_normalized(self):
        packet = make_packet(declared_output="src/result.txt")
        request = workload.validate_packet(packet)

        self.assertEqual(request.worker_type, "PRIMARY_DEEPSEEK")
        self.assertEqual(request.provider, "deepseek")
        self.assertEqual(request.model, "deepseek-flash")
        self.assertEqual(request.declared_output, "src/result.txt")
        self.assertEqual(request.acceptance, packet["acceptance"])

    def test_fallback_and_unapproved_outputs_fail_closed(self):
        with self.assertRaisesRegex(workload.WorkloadError, "PRIMARY_DEEPSEEK"):
            workload.validate_packet(make_packet(worker_type="FALLBACK_LOGIN"))

        packet = make_packet()
        packet["vm_job"]["workload"]["declared_output"] = "output.txt"
        with self.assertRaisesRegex(workload.WorkloadError, "OUTPUTS_MISMATCH"):
            workload.validate_packet(packet)

    def test_guest_program_is_standard_library_only_and_compiles(self):
        compile(workload.GUEST_VERSION_HELPER, "<guest-version>", "exec")
        compile(workload.GUEST_PROBE, "<guest-probe>", "exec")
        compile(workload.GUEST_MKDIR, "<guest-mkdir>", "exec")
        compile(workload.GUEST_RECEIVER, "<guest-receiver>", "exec")
        compile(workload.GUEST_CLEANUP, "<guest-cleanup>", "exec")
        compile(workload.GUEST_SAFE_PATH, "<guest-safe-path>", "exec")
        compile(workload.GUEST_WORKLOAD, "<guest-workload>", "exec")

    def test_codex_banner_is_normalized(self):
        namespace = {}
        exec(workload.GUEST_VERSION_HELPER, namespace)
        self.assertEqual(
            namespace["normalized_codex_version"]("codex-cli 0.175.0\n"),
            "0.175.0",
        )
        with self.assertRaisesRegex(ValueError, "version_mismatch"):
            namespace["normalized_codex_version"]("0.175.0")

    def test_sensitive_output_names_are_rejected(self):
        for name in (".env", "keys/api-key.txt", "auth.json"):
            packet = make_packet(declared_output=name)
            with self.assertRaisesRegex(
                workload.WorkloadError,
                "DECLARED_OUTPUT_SENSITIVE",
            ):
                workload.validate_packet(packet)

    def test_guest_workspace_path_rejects_links(self):
        namespace = {}
        exec(workload.GUEST_SAFE_PATH, namespace)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            workspace = root / "workspace"
            workspace.mkdir()
            outside = root / "outside"
            outside.mkdir()
            (outside / "result.txt").write_text("outside\n", encoding="utf-8")
            (workspace / "link").symlink_to(outside, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "intermediate_symlink"):
                namespace["safe_workspace_path"](
                    workspace,
                    "link/result.txt",
                    output=True,
                )

            target = root / "hardlink-target.txt"
            target.write_text("hard link\n", encoding="utf-8")
            os.link(target, workspace / "result.txt")
            with self.assertRaisesRegex(ValueError, "unsafe_output_file"):
                namespace["safe_workspace_path"](
                    workspace,
                    "result.txt",
                    output=True,
                )


class AdmissionAndPipelineTests(unittest.TestCase):
    def test_selected_key_is_bound_to_exact_launched_reservation(self):
        packet = make_packet()
        request = workload.validate_packet(packet)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            make_room(root, packet, source=b"bounded source\n")
            self.assertEqual(
                workload.selected_key_id(root, request, "RES-1"),
                "key-selected-1",
            )
            admission_path = root / "tasks/runtime/admission.json"
            admission = json.loads(admission_path.read_text(encoding="utf-8"))
            admission["reservations"]["RES-1"]["state"] = "reserved"
            admission_path.write_text(json.dumps(admission), encoding="utf-8")
            with self.assertRaisesRegex(workload.WorkloadError, "BINDING_MISMATCH"):
                workload.selected_key_id(root, request, "RES-1")

    def test_helper_stdout_pipes_directly_and_is_not_returned(self):
        marker = "dummy-key-material-1234567890"
        helper = [
            sys.executable,
            "-c",
            (
                "import sys; "
                "sys.stdout.write('dummy-' + 'key-' + 'material-' + '1234567890')"
            ),
        ]
        guest = [
            sys.executable,
            "-c",
            (
                "import json,sys; "
                "value=sys.stdin.readline().rstrip('\\n'); "
                "print(json.dumps({'length':len(value)}))"
            ),
        ]
        delivered = workload._credential_pipeline(helper, guest, timeout=5)

        self.assertEqual(delivered["helper_exit"], 0)
        self.assertEqual(delivered["guest_exit"], 0)
        self.assertEqual(
            json.loads(delivered["stdout"]),
            {"length": len(marker)},
        )
        self.assertNotIn(marker, " ".join(helper))
        self.assertNotIn(marker.encode(), delivered["stdout"])

    def test_transfer_rejects_over_limit_before_qga(self):
        context = {"run_utm": mock.Mock()}
        with self.assertRaisesRegex(workload.WorkloadError, "TRANSFER_TOO_LARGE"):
            workload._transfer_bytes(
                context,
                f"{workload.GUEST_ROOT}/jobs/" + "a" * 32 + "/x",
                b"x" * 9,
                limit=8,
            )
        context["run_utm"].assert_not_called()


class ExecuteTests(unittest.TestCase):
    def _context(self, root: Path, packet: dict):
        attempt = root / "attempt"
        attempt.mkdir()
        source_path = root / "tasks" / packet["task_id"] / "task-source.txt"
        return {
            "packet": packet,
            "uuid": workload.UBUNTU_UUID,
            "task_dir": root / "tasks" / packet["task_id"],
            "room_root": root,
            "lab_environment": workload.UBUNTU_ENVIRONMENT,
            "attempt_dir": attempt,
            "inputs": {"task-source.txt": source_path},
            "reservation_id": "RES-1",
        }

    def test_validated_turn_and_output_are_persisted(self):
        source = b"bounded source\n"
        output = b"declared output\n"
        packet = make_packet(source, declared_output="result.txt")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            make_room(root, packet, source=source)
            context = self._context(root, packet)
            fake_run = FakeRun(f"{workload.GUEST_ROOT}/jobs/" + "a" * 32)
            context["run_utm"] = fake_run
            receipt = guest_receipt(packet, "RES-1", output=output)

            with (
                mock.patch.object(workload, "_boot_fence", return_value=None),
                mock.patch.object(
                    workload,
                    "_credential_pipeline",
                    return_value={
                        "helper_exit": 0,
                        "guest_exit": 0,
                        "timed_out": False,
                        "stdout": json.dumps(receipt).encode(),
                        "stderr_present": False,
                    },
                ),
            ):
                result = workload.execute(context)

            self.assertTrue(result["passed"])
            self.assertEqual(result["cleanup"], "PASS")
            result_path = context["attempt_dir"] / workload.RESULT_ARTIFACT
            output_path = context["attempt_dir"] / workload.OUTPUT_ARTIFACT
            self.assertEqual(output_path.read_bytes(), output)
            persisted = json.loads(result_path.read_text(encoding="utf-8"))
            self.assertEqual(persisted["codex"]["exit_code"], 0)
            self.assertTrue(persisted["codex"]["turn_completed"])
            self.assertEqual(persisted["declared_output"]["sha256"], digest(output))
            self.assertEqual(persisted["acceptance"], packet["acceptance"])
            self.assertEqual(persisted["acceptance_evidence"], [])
            self.assertIsNone(persisted["oracle"])

    def test_cancellation_requires_validated_exit(self):
        source = b"bounded source\n"
        packet = make_packet(source)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            make_room(root, packet, source=source)
            context = self._context(root, packet)
            context["run_utm"] = FakeRun(
                f"{workload.GUEST_ROOT}/jobs/" + "b" * 32
            )
            receipt = guest_receipt(
                packet,
                "RES-1",
                timed_out=True,
                exit_code=-15,
            )

            with (
                mock.patch.object(workload, "_boot_fence", return_value=None),
                mock.patch.object(
                    workload,
                    "_credential_pipeline",
                    return_value={
                        "helper_exit": 0,
                        "guest_exit": 0,
                        "timed_out": False,
                        "stdout": json.dumps(receipt).encode(),
                        "stderr_present": False,
                    },
                ),
            ):
                result = workload.execute(context)

            self.assertFalse(result["passed"])
            self.assertEqual(result["state"], "CANCELLED_VALIDATED")
            persisted = json.loads(
                (context["attempt_dir"] / workload.RESULT_ARTIFACT).read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(persisted["codex"]["exit_code"], -15)
            self.assertEqual(persisted["cleanup"], "PASS")

    def test_strict_oracle_receipt_is_required_for_pass(self):
        source = b"bounded source\n"
        packet = make_packet(
            source,
            oracle_id=workload.VM_WORKLOAD_ORACLE,
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            make_room(root, packet, source=source)
            context = self._context(root, packet)
            context["run_utm"] = FakeRun()
            receipt = guest_receipt(packet, "RES-1")

            with (
                mock.patch.object(workload, "_boot_fence", return_value=None),
                mock.patch.object(
                    workload,
                    "_credential_pipeline",
                    return_value={
                        "helper_exit": 0,
                        "guest_exit": 0,
                        "timed_out": False,
                        "stdout": json.dumps(receipt).encode(),
                        "stderr_present": False,
                    },
                ),
            ):
                result = workload.execute(context)

            self.assertTrue(result["passed"])
            persisted = json.loads(
                (context["attempt_dir"] / workload.RESULT_ARTIFACT).read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(persisted["oracle"]["status"], "PASS")
            self.assertEqual(
                [check["id"] for check in persisted["oracle"]["checks"]],
                ["compile", "run"],
            )
            self.assertEqual(
                persisted["acceptance_evidence"][0]["status"],
                "PASS",
            )

    def test_oracle_failure_does_not_become_model_pass(self):
        source = b"bounded source\n"
        packet = make_packet(
            source,
            oracle_id=workload.VM_WORKLOAD_ORACLE,
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            make_room(root, packet, source=source)
            context = self._context(root, packet)
            context["run_utm"] = FakeRun()
            receipt = guest_receipt(packet, "RES-1", oracle_status="FAILED")

            with (
                mock.patch.object(workload, "_boot_fence", return_value=None),
                mock.patch.object(
                    workload,
                    "_credential_pipeline",
                    return_value={
                        "helper_exit": 0,
                        "guest_exit": 0,
                        "timed_out": False,
                        "stdout": json.dumps(receipt).encode(),
                        "stderr_present": False,
                    },
                ),
            ):
                result = workload.execute(context)

            self.assertFalse(result["passed"])
            self.assertEqual(result["state"], "ORACLE_FAILED")
            persisted = json.loads(
                (context["attempt_dir"] / workload.RESULT_ARTIFACT).read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(
                persisted["acceptance_evidence"][0]["status"],
                "FAILED",
            )

    def test_false_oracle_pass_is_rejected(self):
        source = b"bounded source\n"
        packet = make_packet(
            source,
            oracle_id=workload.VM_WORKLOAD_ORACLE,
        )
        request = workload.validate_packet(packet)
        receipt = guest_receipt(packet, "RES-1")
        receipt["oracle"]["checks"][1]["stdout"] = "wrong marker\n"
        with self.assertRaisesRegex(
            workload.WorkloadError,
            "GUEST_ORACLE_FALSE_PASS",
        ):
            workload._validate_guest_receipt(receipt, request, "RES-1")

    def test_transport_timeout_without_guest_exit_is_uncertain(self):
        source = b"bounded source\n"
        packet = make_packet(source)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            make_room(root, packet, source=source)
            context = self._context(root, packet)
            context["run_utm"] = FakeRun(
                f"{workload.GUEST_ROOT}/jobs/" + "c" * 32
            )
            with (
                mock.patch.object(workload, "_boot_fence", return_value=None),
                mock.patch.object(
                    workload,
                    "_credential_pipeline",
                    return_value={
                        "helper_exit": 0,
                        "guest_exit": -15,
                        "timed_out": True,
                        "stdout": b"",
                        "stderr_present": False,
                    },
                ),
            ):
                result = workload.execute(context)

            self.assertFalse(result["passed"])
            self.assertEqual(result["state"], "UNCERTAIN")
            self.assertEqual(result["error_code"], "GUEST_PROCESS_EXIT_UNVERIFIED")


class RunnerIntegrationTests(unittest.TestCase):
    def test_control_vm_uses_existing_power_and_publication_paths(self):
        source = b"bounded source\n"
        packet = make_packet(source)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            make_room(root, packet, source=source)
            task_dir = root / "tasks" / packet["task_id"]
            public = task_dir / "vm-job" / "attempt-1"
            public.mkdir(parents=True)
            private = (
                root
                / "tasks/runtime/vm-jobs"
                / packet["task_id"]
                / "attempt-1"
            )
            private.mkdir(parents=True)
            job = vm_job.Job(root, packet)
            state = {"started": False, "stops": 0}

            def run(*args, **kwargs):
                operation = args[0]
                if operation == "status":
                    payload = b"started\n" if state["started"] else b"stopped\n"
                    return subprocess.CompletedProcess(args, 0, payload, b"")
                if operation == "start":
                    state["started"] = True
                    return subprocess.CompletedProcess(args, 0, b"", b"")
                if operation == "stop":
                    state["started"] = False
                    state["stops"] += 1
                    return subprocess.CompletedProcess(args, 0, b"", b"")
                raise AssertionError(args)

            def execute(context):
                payload = b'{"state":"SUCCEEDED"}\n'
                path = Path(context["attempt_dir"]) / workload.RESULT_ARTIFACT
                path.write_bytes(payload)
                return {
                    "passed": True,
                    "cleanup": "PASS",
                    "artifacts": {
                        workload.RESULT_ARTIFACT: {
                            "bytes": len(payload),
                            "sha256": digest(payload),
                        }
                    },
                }

            with mock.patch.object(vm_job, "is_stopped", lambda run, uuid: not state["started"]):
                receipt = vm_job.control_vm(
                    job,
                    os.open(private, os.O_RDONLY),
                    os.open(public, os.O_RDONLY),
                    run,
                    execute,
                    "RES-1",
                )

            self.assertEqual(receipt["status"], "PASS")
            self.assertEqual(state["stops"], 1)
            self.assertEqual(
                (public / workload.RESULT_ARTIFACT).read_bytes(),
                b'{"state":"SUCCEEDED"}\n',
            )

    def test_serve_scheduled_has_no_worker_challenge(self):
        source = b"bounded source\n"
        packet = make_packet(source)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            task_dir = root / "tasks" / packet["task_id"]
            task_dir.mkdir(parents=True)
            job = vm_job.Job(root, packet)
            with (
                mock.patch.object(vm_job, "reservation", return_value="RES-1"),
                mock.patch.object(vm_job, "publish_worker_result") as project_result,
                mock.patch.object(
                    vm_job,
                    "control_vm",
                    return_value={"status": "PASS"},
                ) as control,
            ):
                code = vm_job.serve_scheduled(job, lambda context: {})

            self.assertEqual(code, 0)
            control.assert_called_once()
            project_result.assert_called_once()
            self.assertEqual(control.call_args.args[-1], "RES-1")
            attempt = task_dir / "vm-job" / "attempt-1"
            self.assertFalse((attempt / "grant.json").exists())
            self.assertFalse((attempt / "request.json").exists())

    def test_scheduled_replay_preserves_original_receipt(self):
        packet = make_packet()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            job = vm_job.Job(root, packet)
            job.task_dir.mkdir(parents=True)
            job.private.mkdir(parents=True)
            receipt = {"scope": job.scope(), "status": "PASS"}
            path = job.private / "receipt.json"
            path.write_text(json.dumps(receipt))
            with (
                mock.patch.object(vm_job, "control_vm") as control,
                mock.patch.object(vm_job, "reservation") as reservation,
                mock.patch.object(vm_job, "publish_worker_result") as project_result,
            ):
                self.assertEqual(vm_job.serve_scheduled(job, lambda context: {}), 0)
            control.assert_not_called()
            reservation.assert_not_called()
            project_result.assert_called_once()
            self.assertEqual(json.loads(path.read_bytes()), receipt)


if __name__ == "__main__":
    unittest.main()
