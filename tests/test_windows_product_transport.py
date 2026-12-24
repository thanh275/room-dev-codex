from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
from types import SimpleNamespace
import struct
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import zipfile


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
if SCRIPTS.is_dir():
    sys.path.insert(0, str(SCRIPTS))

import devroom_vm_job as vm
import devroom_vm_product as product
import devroom_vm_windows_product as bridge


def pe_arm64():
    payload = bytearray(136)
    payload[:2] = b"MZ"
    struct.pack_into("<I", payload, 0x3C, 0x80)
    payload[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", payload, 0x84, 0xAA64)
    return bytes(payload)


def result(*, returncode=0, stdout=b"", stderr=b""):
    return type("ProcessResult", (), {
        "returncode": returncode,
        "stdout": stdout,
        "stderr": stderr,
    })()


def transfer_packet(*, expires=None):
    return {
        "task_id": "WINDOWS-PRODUCT-TRANSPORT",
        "project_id": "project-product",
        "attempt": 1,
        "role": "qa",
        "provider": "deepseek",
        "lab": {"runner": vm.WINDOWS_UUID},
        "vm_job": {
            "protocol": product.VM_JOB_PROTOCOL,
            "recipe": bridge.TRANSFER_RECIPE,
            "expires_at": expires or (
                datetime.now(timezone.utc) + timedelta(minutes=30)
            ).isoformat(),
            "outputs": ["product-summary.json"],
            "product_transport": {
                "kind": bridge.TRANSPORT_KIND,
                "schema_version": bridge.TRANSPORT_SCHEMA,
            },
            "pinned_inputs": [{
                "name": bridge.APPROVED_PRODUCT_NAME,
                "path": "inputs/derived/" + bridge.APPROVED_PRODUCT_NAME,
                "sha256": bridge.APPROVED_PRODUCT_SHA256,
            }],
        },
    }


def synthetic_observer_packet(*, expires=None):
    return {
        "task_id": "WINDOWS-SESSION1-OBSERVER",
        "project_id": "project-synthetic-observer",
        "attempt": 1,
        "role": "qa",
        "provider": "deepseek",
        "lab": {"runner": vm.WINDOWS_UUID},
        "vm_job": {
            "protocol": product.VM_JOB_PROTOCOL,
            "recipe": bridge.WINDOWS_SESSION1_OBSERVER_RECIPE,
            "expires_at": expires or (
                datetime.now(timezone.utc) + timedelta(minutes=30)
            ).isoformat(),
            "outputs": ["observer-result.json"],
        },
    }


def observer_result(*, status="PASS"):
    value = {
        "schema_version": 1,
        "component": bridge.OBSERVER_COMPONENT,
        "status": status,
        "error": None,
        "observer_session_id": 1,
        "target_session_id": 1,
        "pid_match": True,
        "path_match": True,
        "sha256_match": True,
        "creation_time_match": True,
        "visible_window_count": 1,
        "window_handle": "0x0000000000012345",
        "window_same_process": True,
        "uia_root_available": True,
        "uia_process_match": True,
        "timeout_ms": bridge.OBSERVER_TIMEOUT_MS,
    }
    if status != "PASS":
        value["error"] = "OBSERVER_EXACT_BINDING_INCOMPLETE"
    return value


class ExactTransportPacketTest(unittest.TestCase):
    def test_packet_is_backend_free_and_hard_bound_to_winlab_zip(self):
        packet = transfer_packet()
        self.assertNotIn("product_manifest", packet["vm_job"])
        self.assertNotIn("oracle", packet["vm_job"])
        manifest = bridge.validate_transport_packet(
            packet,
            expected_uuid=vm.WINDOWS_UUID,
            expected_env=vm.WINDOWS_ENV,
        )
        self.assertEqual(bridge.TRANSFER_RECIPE, "windows-electron-arm64-artifact-transfer")
        self.assertEqual(bridge.APPROVED_PRODUCT_BYTES, 144_204_917)
        self.assertEqual(
            bridge.APPROVED_PRODUCT_SHA256,
            "717fc80943535e6c0778a4bff853f7301182158b6b111779e6dd3e7c7ecce3af",
        )
        self.assertEqual(manifest["recipe"]["id"], "windows-electron-arm64")
        self.assertEqual(manifest["artifact"]["size"], bridge.APPROVED_PRODUCT_BYTES)
        self.assertEqual(manifest["artifact"]["executable_member"], bridge.APPROVED_EXECUTABLE)

    def test_dynamic_reservation_is_not_forecast_into_packet_digest(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        (root / "tasks" / "runtime").mkdir(parents=True)
        packet = transfer_packet()
        serialized = json.dumps(packet, sort_keys=True)
        self.assertNotIn("reservation", serialized)
        job = vm.Job(root, packet)
        row = {
            "project_id": packet["project_id"],
            "attempt": 1,
            "lab_environment": vm.WINDOWS_ENV,
            "packet_sha256": job.digest,
        }
        dynamic_id = "lease-created-after-admission"
        lease = {
            "state": "launched",
            "task_id": packet["task_id"],
            "project_id": packet["project_id"],
            "attempt": 1,
            "resource_claims": {"lab:environment:utm-winlab": "EXCLUSIVE"},
        }
        (root / "tasks" / "runtime" / "admission.json").write_text(
            json.dumps({
                "tasks": {packet["task_id"]: row},
                "reservations": {dynamic_id: lease},
            })
        )
        self.assertEqual(vm.reservation(job), dynamic_id)
        changed = deepcopy(packet)
        changed["vm_job"]["pinned_inputs"][0]["sha256"] = "0" * 64
        with self.assertRaisesRegex(vm.JobError, "ADMISSION_PACKET_MISMATCH"):
            vm.reservation(vm.Job(root, changed))

    def test_exact_contract_rejects_caller_scope_extra_fields_and_bad_pin(self):
        packet = transfer_packet()
        mutations = (
            (("lab", "runner"), vm.UBUNTU_UUID, "PRODUCT_RUNNER_MISMATCH"),
            (("role",), "developer", "PRODUCT_CALLER_ROLE_NOT_ELIGIBLE"),
            (("vm_job", "recipe"), "windows-electron-arm64", "WINDOWS_PRODUCT_RECIPE_MISMATCH"),
            (("vm_job", "outputs"), ["capture.png"], "WINDOWS_PRODUCT_OUTPUT_MISMATCH"),
            (("vm_job", "pinned_inputs"), [], "WINDOWS_PRODUCT_SINGLE_PIN_REQUIRED"),
        )
        for path, value, expected in mutations:
            candidate = deepcopy(packet)
            target = candidate
            for part in path[:-1]:
                target = target[part]
            target[path[-1]] = value
            with self.assertRaisesRegex(bridge.ProductTransportError, expected):
                bridge.validate_transport_packet(
                    candidate,
                    expected_uuid=vm.WINDOWS_UUID,
                    expected_env=vm.WINDOWS_ENV,
                )
        extra = deepcopy(packet)
        extra["vm_job"]["owner_live"] = True
        with self.assertRaisesRegex(
            bridge.ProductTransportError, "WINDOWS_PRODUCT_VM_JOB_SHAPE"
        ):
            bridge.validate_transport_packet(
                extra,
                expected_uuid=vm.WINDOWS_UUID,
                expected_env=vm.WINDOWS_ENV,
            )
        wrong_sha = deepcopy(packet)
        wrong_sha["vm_job"]["pinned_inputs"][0]["sha256"] = "f" * 64
        with self.assertRaisesRegex(
            bridge.ProductTransportError, "WINDOWS_PRODUCT_SHA256_MISMATCH"
        ):
            bridge.validate_transport_packet(
                wrong_sha,
                expected_uuid=vm.WINDOWS_UUID,
                expected_env=vm.WINDOWS_ENV,
            )

    def test_frozen_scope_can_validate_after_expiry_but_new_start_cannot(self):
        expired = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
        packet = transfer_packet(expires=expired)
        bridge.validate_transport_packet(
            packet,
            expected_uuid=vm.WINDOWS_UUID,
            expected_env=vm.WINDOWS_ENV,
            require_fresh=False,
        )
        with self.assertRaisesRegex(bridge.ProductTransportError, "WINDOWS_PRODUCT_EXPIRED"):
            bridge.validate_transport_packet(
                packet,
                expected_uuid=vm.WINDOWS_UUID,
                expected_env=vm.WINDOWS_ENV,
                require_fresh=True,
            )

    def test_fixed_chunk_plan_never_exceeds_four_mib(self):
        plan = bridge.chunk_plan(bridge.APPROVED_PRODUCT_BYTES)
        self.assertEqual(plan[0], bridge.Chunk(0, 0, 1024 * 1024))
        self.assertEqual(plan[-1].offset + plan[-1].size, 144_204_917)
        self.assertTrue(all(chunk.size <= bridge.MAX_CHUNK_BYTES for chunk in plan))
        with self.assertRaisesRegex(bridge.ProductTransportError, "INVALID_PRODUCT_CHUNK_BYTES"):
            bridge.chunk_plan(20, chunk_bytes=bridge.MAX_CHUNK_BYTES + 1)

    def test_legacy_product_windows_and_arm_linux_targets_still_resolve(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        vm.Job(root, transfer_packet()).validate()

        windows = {
            "task_id": "WINDOWS-UIA",
            "project_id": "project-regression",
            "attempt": 1,
            "role": "qa",
            "provider": "deepseek",
            "lab": {"runner": vm.WINDOWS_UUID},
            "vm_job": {
                "recipe": "windows-uia",
                "protocol": vm.PROTOCOL,
                "expires_at": (
                    datetime.now(timezone.utc) + timedelta(minutes=20)
                ).isoformat(),
            },
        }
        vm.Job(root, windows).validate()

        linux = deepcopy(windows)
        linux["task_id"] = "ARM-LINUX"
        linux["lab"]["runner"] = vm.UBUNTU_UUID
        linux["vm_job"]["recipe"] = "ubuntu-qga-c"
        vm.Job(root, linux).validate()

        legacy_product = self.generic_product_packet()
        with self.assertRaisesRegex(vm.JobError, "PRODUCT_ADAPTER_NOT_VERIFIED"):
            vm.Job(root, legacy_product).validate()

    def generic_product_packet(self):
        recipe = product.PRODUCT_RECIPES["windows-electron-arm64"]
        expires = (datetime.now(timezone.utc) + timedelta(minutes=20)).isoformat()
        return {
            "task_id": "PRODUCT-REGRESSION",
            "project_id": "project-regression",
            "attempt": 1,
            "role": "qa",
            "provider": "deepseek",
            "lab": {"runner": vm.WINDOWS_UUID},
            "vm_job": {
                "protocol": product.VM_JOB_PROTOCOL,
                "recipe": recipe.recipe_id,
                "expires_at": expires,
                "outputs": ["product-summary.json"],
                "product_manifest": {
                    "schema_version": 1,
                    "recipe": {
                        "id": recipe.recipe_id,
                        "version": recipe.version,
                        "sha256": recipe.identity,
                    },
                    "artifact": {
                        "format": "zip",
                        "name": "product.zip",
                        "size": 1,
                        "sha256": "0" * 64,
                        "executable_member": "Product/electron.exe",
                    },
                    "caller": {
                        "task_id": "PRODUCT-REGRESSION",
                        "project_id": "project-regression",
                        "attempt": 1,
                        "role": "qa",
                        "reservation_id": "lease-product",
                        "vm_uuid": vm.WINDOWS_UUID,
                        "expires_at": expires,
                    },
                    "runtime": {
                        "profile_id": "profile-clean",
                        "workspace_id": "workspace-clean",
                        "isolation": "guest-profile",
                        "gui_session": "session-1",
                    },
                    "oracle": {
                        "kind": "synthetic",
                        "fixture_id": "fixture-product",
                        "backend_id": "backend-product",
                        "approved": True,
                        "login_required": False,
                    },
                },
            },
        }


class FakeQgaMethodTest(unittest.TestCase):
    def test_real_windows_method_wraps_create_workspace_and_has_no_shadow(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        calls = []

        def fake_run(*argv, **_kwargs):
            calls.append(argv)
            return result(stdout=b"")

        context = {
            "packet": transfer_packet(),
            "uuid": vm.WINDOWS_UUID,
            "attempt_dir": str(root),
            "inputs": {},
            "run_utm": fake_run,
            "packet_sha256": "a" * 64,
        }
        session = bridge.WindowsQgaBridge(context)
        self.assertNotIsInstance(type(session).workspace, str)
        self.assertTrue(session.workspace_path.startswith("C:\\Users\\Public\\Documents\\PDX-WP-"))
        session.create_workspace()
        self.assertEqual(len(calls), 1)
        command = calls[0]
        self.assertEqual(command[:4], ("exec", "--hide", vm.WINDOWS_UUID, "--cmd"))
        self.assertIn("New-Item -ItemType Directory", command[-1])
        self.assertIn(".pdx-owner", command[-1])

    def test_qga_json_stdout_is_capped(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        context = {
            "packet": transfer_packet(),
            "uuid": vm.WINDOWS_UUID,
            "attempt_dir": temporary.name,
            "inputs": {},
            "run_utm": lambda *_args, **_kwargs: result(
                stdout=b"x" * (bridge.MAX_GUEST_JSON + 1)
            ),
            "packet_sha256": "b" * 64,
        }
        session = bridge.WindowsQgaBridge(context)
        with self.assertRaisesRegex(
            bridge.ProductTransportError, "WINDOWS_PRODUCT_GUEST_OUTPUT_TOO_LARGE"
        ):
            session._json_call("oversized", "Write-Output oversized")

    def test_rendered_initialize_and_resumed_status_bind_exact_constants(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        bodies = []
        status_calls = 0
        expected_bytes = 8192
        expected_sha = "a" * 64

        def fake_run(*argv, **_kwargs):
            nonlocal status_calls
            body = argv[-1]
            bodies.append(body)
            job_match = re.search(r"\$jobId='([^']+)'", body)
            job_id = job_match.group(1)
            if "$partLength=0" in body:
                cursor = (0, 4096)[status_calls]
                status_calls += 1
                return result(stdout=json.dumps({
                    "status": "OK",
                    "cursor": cursor,
                    "job_id": job_id,
                }).encode())
            if "$item=Get-Item" in body:
                return result(stdout=json.dumps({
                    "status": "COMMITTED",
                    "cursor": 4096,
                    "job_id": job_id,
                }).encode())
            if "INITIALIZED" in body:
                return result(stdout=json.dumps({
                    "status": "INITIALIZED",
                    "job_id": job_id,
                }).encode())
            raise AssertionError("unexpected rendered PowerShell")

        context = {
            "packet": transfer_packet(),
            "uuid": vm.WINDOWS_UUID,
            "attempt_dir": temporary.name,
            "inputs": {},
            "run_utm": fake_run,
            "packet_sha256": "d" * 64,
        }
        session = bridge.WindowsQgaBridge(context)
        with patch.object(bridge, "CHUNK_BYTES", 4096):
            session.initialize(expected_bytes, expected_sha)
            first = session.reconcile(expected_bytes, expected_sha)
            resumed = session.reconcile(expected_bytes, expected_sha)
            session.commit(bridge.Chunk(0, 0, 4096), b"x" * 4096)

        self.assertEqual(first["cursor"], 0)
        self.assertEqual(resumed["cursor"], 4096)
        status_bodies = [body for body in bodies if "$partLength=0" in body]
        initialize_bodies = [body for body in bodies if "INITIALIZED" in body]
        commit_bodies = [body for body in bodies if "$item=Get-Item" in body]
        self.assertEqual(len(status_bodies), 2)
        self.assertEqual(len(initialize_bodies), 1)
        self.assertEqual(len(commit_bodies), 1)
        for body in bodies:
            self.assertNotRegex(body, r"__[A-Z0-9_]+__")
            self.assertNotRegex(body, r"(?i)\$input\b")
        for body in initialize_bodies + status_bodies:
            self.assertIn(f"$expectedBytes={expected_bytes}", body)
            self.assertIn(f"$expectedSha='{expected_sha}'", body)
        for body in status_bodies:
            self.assertIn("$chunkBytes=4096", body)
            self.assertNotRegex(body, r"\$chunkBytes=__")
        self.assertIn("$chunkStream=", commit_bodies[0])

    def test_exact_cleanup_requires_process_scan_then_inherited_workspace_cleanup(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        calls = []

        def fake_run(*argv, **_kwargs):
            calls.append(argv)
            body = argv[-1]
            if "PROCESS_CLEAN" in body:
                return result(stdout=b"PROCESS_CLEAN\n")
            if "LAB_CLEAN" in body:
                return result(stdout=b"LAB_CLEAN\n")
            return result()

        context = {
            "packet": transfer_packet(),
            "uuid": vm.WINDOWS_UUID,
            "attempt_dir": temporary.name,
            "inputs": {},
            "run_utm": fake_run,
            "packet_sha256": "c" * 64,
        }
        session = bridge.WindowsQgaBridge(context)
        self.assertEqual(session.cleanup_transport(), "PASS")
        self.assertEqual(len(calls), 2)
        self.assertIn("Get-CimInstance Win32_Process", calls[0][-1])
        self.assertIn(".pdx-owner", calls[1][-1])


class ScriptedTransportTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.private = self.root / "private"
        self.private.mkdir()

    def fake_identity(self, payload, *, chunk_bytes=4096):
        return {
            "job_id": "pdx-product-" + "a" * 32,
            "workspace": "C:\\Users\\Public\\Documents\\PDX-WP-TEST",
            "bytes": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "chunk_bytes": chunk_bytes,
        }

    def write_source(self, payload):
        path = self.root / "source.bin"
        path.write_bytes(payload)
        return path

    def test_host_snapshot_is_bounded_and_detects_source_mutation(self):
        payload = b"A" * 9000
        digest = hashlib.sha256(payload).hexdigest()
        packet = {
            "vm_job": {
                "pinned_inputs": [{
                    "name": "small-product.zip",
                    "path": "inputs/small-product.zip",
                    "sha256": digest,
                }],
            },
        }
        task_dir = self.root / "task"
        (task_dir / "inputs").mkdir(parents=True)
        source = task_dir / "inputs/small-product.zip"
        source.write_bytes(payload)
        with patch.multiple(
            bridge,
            APPROVED_PRODUCT_NAME="small-product.zip",
            APPROVED_PRODUCT_BYTES=len(payload),
            APPROVED_PRODUCT_SHA256=digest,
        ):
            inputs = bridge.snapshot_product_input(
                task_dir,
                self.private,
                packet,
                chunk_bytes=4096,
            )
            snapshot = inputs["small-product.zip"]
            self.assertEqual(snapshot.read_bytes(), payload)
            source.write_bytes(b"B" * len(payload))
            self.assertEqual(snapshot.read_bytes(), payload)

    def test_reconnect_advances_from_first_checkpoint_without_resubmission(self):
        payload = b"0123456789abcdefghij" * 500
        identity = self.fake_identity(payload)
        journal = bridge.TransportJournal(self.private, identity)
        remote = {"cursor": 0, "chunks": {}, "uploads": 0}

        class Session:
            job_id = identity["job_id"]
            workspace_path = identity["workspace"]

            def __init__(self, instance):
                self.instance = instance

            def reconcile(self, expected_bytes, expected_sha256):
                return {"status": "OK", "cursor": remote["cursor"], "job_id": self.job_id}

            def upload(self, chunk, data):
                remote["uploads"] += 1
                remote["chunks"][chunk.index] = data
                return result()

            def commit(self, chunk, data):
                if remote["chunks"].get(chunk.index) != data:
                    raise bridge.ProductTransportError("CHUNK_CHANGED")
                remote["cursor"] = chunk.offset + chunk.size
                return {"status": "COMMITTED", "cursor": remote["cursor"], "job_id": self.job_id}

            def finalize(self, expected_bytes, expected_sha256):
                return {
                    "status": "READY",
                    "bytes": expected_bytes,
                    "sha256": expected_sha256,
                    "job_id": self.job_id,
                }

        sessions = []

        def factory(instance):
            session = Session(instance)
            sessions.append(session)
            return session

        final = bridge.transfer_chunks(
            journal,
            factory,
            self.write_source(payload),
            expected_bytes=len(payload),
            expected_sha256=identity["sha256"],
            chunk_bytes=4096,
            reconnect_after_first=True,
        )
        self.assertEqual(final["status"], "READY")
        self.assertEqual([session.instance for session in sessions], [1, 2])
        state = journal.load()
        self.assertEqual(state["cursor"], len(payload))
        self.assertEqual(
            state["reconnects"],
            [{"at_cursor": 4096, "wrapper_instance": 2}],
        )
        self.assertEqual(remote["uploads"], 3)

    def test_restart_skips_only_committed_whole_chunks_before_cursor(self):
        payload = b"r" * (4096 * 3)
        identity = self.fake_identity(payload)
        journal = bridge.TransportJournal(self.private, identity)
        journal.initialize()
        journal.record_cursor(8192)
        remote = {"cursor": 8192, "uploads": []}

        class Session:
            job_id = identity["job_id"]
            workspace_path = identity["workspace"]

            def reconcile(self, expected_bytes, expected_sha256):
                return {"status": "OK", "cursor": remote["cursor"], "job_id": self.job_id}

            def upload(self, chunk, data):
                remote["uploads"].append(chunk.index)
                return result()

            def commit(self, chunk, data):
                remote["cursor"] = chunk.offset + chunk.size
                return {
                    "status": "COMMITTED",
                    "cursor": remote["cursor"],
                    "job_id": self.job_id,
                }

            def finalize(self, expected_bytes, expected_sha256):
                return {
                    "status": "READY",
                    "bytes": expected_bytes,
                    "sha256": expected_sha256,
                    "job_id": self.job_id,
                }

        final = bridge.transfer_chunks(
            journal,
            lambda _instance: Session(),
            self.write_source(payload),
            expected_bytes=len(payload),
            expected_sha256=identity["sha256"],
            chunk_bytes=4096,
            reconnect_after_first=False,
        )
        self.assertEqual(final["status"], "READY")
        self.assertEqual(remote["uploads"], [2])
        self.assertEqual(journal.load()["cursor"], len(payload))

    def test_restart_rejects_cursor_inside_a_chunk_without_upload(self):
        payload = b"a" * (4096 * 3)
        identity = self.fake_identity(payload)
        journal = bridge.TransportJournal(self.private, identity)
        journal.initialize()
        calls = {"upload": 0, "commit": 0}

        class Session:
            job_id = identity["job_id"]
            workspace_path = identity["workspace"]

            def reconcile(self, expected_bytes, expected_sha256):
                return {"status": "OK", "cursor": 6144, "job_id": self.job_id}

            def upload(self, chunk, data):
                calls["upload"] += 1
                return result()

            def commit(self, chunk, data):
                calls["commit"] += 1
                raise AssertionError("ambiguous cursor must not commit")

            def finalize(self, expected_bytes, expected_sha256):
                raise AssertionError("ambiguous cursor must not finalize")

        with self.assertRaisesRegex(
            bridge.ProductTransportError, "WINDOWS_PRODUCT_CURSOR_MISMATCH"
        ):
            bridge.transfer_chunks(
                journal,
                lambda _instance: Session(),
                self.write_source(payload),
                expected_bytes=len(payload),
                expected_sha256=identity["sha256"],
                chunk_bytes=4096,
                reconnect_after_first=False,
            )
        self.assertEqual(calls, {"upload": 0, "commit": 0})
        self.assertEqual(journal.load()["cursor"], 0)

    def test_ambiguous_upload_reconciles_existing_chunk_without_unconditional_resend(self):
        payload = b"a" * 4096
        identity = self.fake_identity(payload)
        journal = bridge.TransportJournal(self.private, identity)
        state = {"cursor": 0, "upload_calls": 0, "commit_calls": 0, "chunk": None}

        class Session:
            job_id = identity["job_id"]
            workspace_path = identity["workspace"]

            def reconcile(self, expected_bytes, expected_sha256):
                return {"status": "OK", "cursor": state["cursor"], "job_id": self.job_id}

            def upload(self, chunk, data):
                state["upload_calls"] += 1
                state["chunk"] = data
                return result(returncode=1)

            def commit(self, chunk, data):
                state["commit_calls"] += 1
                if data != state["chunk"]:
                    raise AssertionError("ambiguous upload must not be sent again")
                state["cursor"] = chunk.offset + chunk.size
                return {"status": "COMMITTED", "cursor": state["cursor"], "job_id": self.job_id}

            def finalize(self, expected_bytes, expected_sha256):
                return {
                    "status": "READY",
                    "bytes": expected_bytes,
                    "sha256": expected_sha256,
                    "job_id": self.job_id,
                }

        bridge.transfer_chunks(
            journal,
            lambda _instance: Session(),
            self.write_source(payload),
            expected_bytes=len(payload),
            expected_sha256=identity["sha256"],
            chunk_bytes=4096,
            reconnect_after_first=False,
        )
        self.assertEqual(state["upload_calls"], 1)
        self.assertEqual(state["commit_calls"], 1)

    def test_corruption_is_not_retried_and_does_not_advance_cursor(self):
        payload = b"corrupt-me" * 1000
        identity = self.fake_identity(payload)
        journal = bridge.TransportJournal(self.private, identity)
        calls = {"upload": 0, "commit": 0}

        class Session:
            job_id = identity["job_id"]
            workspace_path = identity["workspace"]

            def reconcile(self, expected_bytes, expected_sha256):
                return {"status": "OK", "cursor": 0, "job_id": self.job_id}

            def upload(self, chunk, data):
                calls["upload"] += 1
                return result()

            def commit(self, chunk, data):
                calls["commit"] += 1
                raise bridge.ProductTransportError("WINDOWS_PRODUCT_CHUNK_HASH_MISMATCH")

            def finalize(self, expected_bytes, expected_sha256):
                raise AssertionError("finalize must not run after corruption")

        with self.assertRaisesRegex(
            bridge.ProductTransportError, "WINDOWS_PRODUCT_CHUNK_HASH_MISMATCH"
        ):
            bridge.transfer_chunks(
                journal,
                lambda _instance: Session(),
                self.write_source(payload),
                expected_bytes=len(payload),
                expected_sha256=identity["sha256"],
                chunk_bytes=4096,
                reconnect_after_first=False,
            )
        self.assertEqual(calls, {"upload": 1, "commit": 1})
        self.assertEqual(journal.load()["cursor"], 0)

    def test_commit_timeout_reconciles_once_and_never_resubmits(self):
        payload = b"timeout-" * 1000
        identity = self.fake_identity(payload)
        journal = bridge.TransportJournal(self.private, identity)
        calls = {"upload": 0, "commit": 0, "reconcile": 0}

        class Session:
            job_id = identity["job_id"]
            workspace_path = identity["workspace"]

            def reconcile(self, expected_bytes, expected_sha256):
                calls["reconcile"] += 1
                return {"status": "OK", "cursor": 0, "job_id": self.job_id}

            def upload(self, chunk, data):
                calls["upload"] += 1
                return result()

            def commit(self, chunk, data):
                calls["commit"] += 1
                raise bridge.TransportAmbiguous("SYNTHETIC_COMMIT_TIMEOUT")

            def finalize(self, expected_bytes, expected_sha256):
                raise AssertionError("timed out transfer must not finalize")

        with self.assertRaisesRegex(
            bridge.TransportAmbiguous, "WINDOWS_PRODUCT_COMMIT_CURSOR_MISMATCH"
        ):
            bridge.transfer_chunks(
                journal,
                lambda _instance: Session(),
                self.write_source(payload),
                expected_bytes=len(payload),
                expected_sha256=identity["sha256"],
                chunk_bytes=4096,
                reconnect_after_first=False,
            )
        self.assertEqual(calls, {"upload": 1, "commit": 1, "reconcile": 2})
        self.assertEqual(journal.load()["cursor"], 0)


class AdapterCleanupTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.task_dir = self.root / "tasks" / "PRODUCT-QA"
        self.private = self.root / "private"
        (self.task_dir / "inputs").mkdir(parents=True)
        self.private.mkdir()
        self.payload, self.packet = self.make_archive()
        source = self.task_dir / "inputs" / bridge.APPROVED_PRODUCT_NAME
        source.write_bytes(self.payload)
        self.source = source
        self.context = {
            "packet": self.packet,
            "uuid": vm.WINDOWS_UUID,
            "lab_environment": vm.WINDOWS_ENV,
            "attempt_dir": str(self.private),
            "inputs": {bridge.APPROVED_PRODUCT_NAME: source},
            "reservation_id": "runtime-reservation-created-after-admission",
        }

    def make_archive(self):
        path = self.root / "synthetic.zip"
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr(bridge.APPROVED_EXECUTABLE, pe_arm64())
            archive.writestr("resources/app.asar", b"transport-only")
        payload = path.read_bytes()
        digest = hashlib.sha256(payload).hexdigest()
        packet = transfer_packet()
        packet["task_id"] = "PRODUCT-QA"
        packet["vm_job"]["pinned_inputs"][0]["path"] = (
            "inputs/" + bridge.APPROVED_PRODUCT_NAME
        )
        packet["vm_job"]["pinned_inputs"][0]["sha256"] = digest
        return payload, packet

    def patched_constants(self):
        return patch.multiple(
            bridge,
            APPROVED_PRODUCT_BYTES=len(self.payload),
            APPROVED_PRODUCT_SHA256=hashlib.sha256(self.payload).hexdigest(),
            CHUNK_BYTES=max(4096, min(8192, len(self.payload))),
        )

    def bridge_factory(self, *, fail_commit=False, bad_final=False, cleanup="PASS"):
        remote = {"cursor": 0, "cleanup_calls": 0, "uploads": 0}

        class FakeBridge:
            def __init__(self, context, *, reconnect_instance=1):
                self.context = context
                self.reconnect_instance = reconnect_instance
                self.job_id = "pdx-product-" + hashlib.sha256(
                    (context["packet"]["task_id"] + str(context["packet"]["attempt"])).encode()
                ).hexdigest()[:32]
                self.workspace_path = "C:\\Users\\Public\\Documents\\PDX-WP-TEST"
                self.reservation_id = context["reservation_id"]
                self.actions = []

            def ready(self):
                return True

            def create_workspace(self):
                self.actions.append({"case": "workspace", "exit": 0})

            def initialize(self, expected_bytes, expected_sha256):
                return {"status": "INITIALIZED", "job_id": self.job_id}

            def upload(self, chunk, data):
                remote["uploads"] += 1
                remote["last_chunk"] = data
                return result()

            def commit(self, chunk, data):
                if fail_commit:
                    raise bridge.ProductTransportError("SYNTHETIC_COMMIT_MUTATION")
                if data != remote.get("last_chunk"):
                    raise bridge.ProductTransportError("CHUNK_MISMATCH")
                remote["cursor"] = chunk.offset + chunk.size
                return {"status": "COMMITTED", "cursor": remote["cursor"], "job_id": self.job_id}

            def reconcile(self, expected_bytes, expected_sha256):
                return {"status": "OK", "cursor": remote["cursor"], "job_id": self.job_id}

            def finalize(self, expected_bytes, expected_sha256):
                return {
                    "status": "READY",
                    "bytes": expected_bytes,
                    "sha256": "0" * 64 if bad_final else expected_sha256,
                    "job_id": self.job_id,
                }

            def cleanup_transport(self):
                remote["cleanup_calls"] += 1
                self.actions.append({"case": "cleanup", "exit": 0 if cleanup == "PASS" else 1})
                return cleanup

        return FakeBridge, remote

    def test_transfer_only_success_publishes_summary_and_dynamic_reservation(self):
        factory, remote = self.bridge_factory()
        with self.patched_constants():
            checks = bridge.execute_windows_product(self.context, bridge_factory=factory)
        self.assertTrue(checks["passed"])
        self.assertTrue(checks["transport_passed"])
        self.assertFalse(checks["product_live"])
        self.assertEqual(checks["cleanup"], "PASS")
        self.assertEqual(set(checks["artifacts"]), {"product-summary.json"})
        self.assertEqual(set(checks), {
            "actions",
            "artifacts",
            "cleanup",
            "passed",
            "product_live",
            "product_passed",
            "transport_passed",
            "workspace_created",
        })
        metadata = product.query_product_capability(self.packet)
        self.assertEqual(metadata["route"], bridge.TRANSPORT_KIND)
        self.assertEqual(
            metadata["capabilities"]["artifact-transfer"],
            "EXACT_CASE_ONLY",
        )
        self.assertEqual(metadata["capabilities"]["startup"], "NOT_CLAIMED")
        self.assertEqual(remote["cleanup_calls"], 1)
        self.assertFalse((self.private / bridge.APPROVED_PRODUCT_NAME).exists())
        summary = json.loads((self.private / "product-summary.json").read_text())
        self.assertEqual(summary["cleanup"], "PASS")
        self.assertEqual(summary["status"], "TRANSFER_PASS")
        self.assertEqual(
            summary["reservation_id"],
            "runtime-reservation-created-after-admission",
        )

    def test_content_hash_mismatch_fails_without_publishable_result(self):
        factory, _remote = self.bridge_factory(bad_final=True)
        with self.patched_constants():
            checks = bridge.execute_windows_product(self.context, bridge_factory=factory)
        self.assertFalse(checks["passed"])
        self.assertEqual(checks["cleanup"], "PASS")
        self.assertEqual(checks["error"], "WINDOWS_PRODUCT_CONTENT_HASH_MISMATCH")
        self.assertNotIn("artifacts", checks)

    def test_mutation_error_and_cleanup_are_reported_separately(self):
        factory, remote = self.bridge_factory(fail_commit=True)
        with self.patched_constants():
            checks = bridge.execute_windows_product(self.context, bridge_factory=factory)
        self.assertFalse(checks["passed"])
        self.assertEqual(checks["error"], "SYNTHETIC_COMMIT_MUTATION")
        self.assertEqual(checks["cleanup"], "PASS")
        self.assertEqual(remote["cleanup_calls"], 1)

        pending_factory, _pending_remote = self.bridge_factory(
            fail_commit=True,
            cleanup="PENDING",
        )
        with self.patched_constants():
            pending = bridge.execute_windows_product(
                self.context,
                bridge_factory=pending_factory,
            )
        self.assertEqual(pending["error"], "SYNTHETIC_COMMIT_MUTATION")
        self.assertEqual(pending["cleanup"], "PENDING")
        self.assertFalse(pending["passed"])

    def test_real_adapter_route_with_simulated_qga_process_layer(self):
        payload = b"simulated-qga-" * 800
        with zipfile.ZipFile(self.root / "route.zip", "w", zipfile.ZIP_STORED) as archive:
            archive.writestr(bridge.APPROVED_EXECUTABLE, pe_arm64())
            archive.writestr("resources/app.asar", payload)
        archive_bytes = (self.root / "route.zip").read_bytes()
        digest = hashlib.sha256(archive_bytes).hexdigest()
        self.source.write_bytes(archive_bytes)
        self.packet["vm_job"]["pinned_inputs"][0]["sha256"] = digest
        simulated = {"cursor": 0, "latest_chunk": None, "pushes": 0}

        def fake_qga(*argv, data=None, **_kwargs):
            if argv[0] == "file":
                simulated["pushes"] += 1
                simulated["latest_chunk"] = data
                return result()
            body = argv[-1]
            job_match = re.search(r"\$jobId='([^']+)'", body)
            job_id = job_match.group(1) if job_match else "pdx-product-simulated"
            if "PDX_READY" in body:
                return result(stdout=b"PDX_READY\n")
            if "New-Item -ItemType Directory" in body:
                return result()
            if "INITIALIZED" in body:
                return result(stdout=json.dumps({
                    "status": "INITIALIZED",
                    "job_id": job_id,
                }).encode())
            if "$partLength=0" in body:
                return result(stdout=json.dumps({
                    "status": "OK",
                    "cursor": simulated["cursor"],
                    "job_id": job_id,
                }).encode())
            if "$item=Get-Item" in body:
                index = int(re.search(r"\$index=(\d+)", body).group(1))
                offset = int(re.search(r"\$offset=(\d+)", body).group(1))
                size = int(re.search(r"\$expectedBytes=(\d+)", body).group(1))
                expected = re.search(r"\$expectedSha='([0-9a-f]{64})'", body).group(1)
                if hashlib.sha256(simulated["latest_chunk"]).hexdigest() != expected:
                    return result(returncode=34)
                simulated["cursor"] = offset + size
                return result(stdout=json.dumps({
                    "status": "COMMITTED",
                    "cursor": simulated["cursor"],
                    "job_id": job_id,
                    "index": index,
                }).encode())
            if "status='READY'" in body:
                expected = re.search(r"\$expectedSha='([0-9a-f]{64})'", body).group(1)
                return result(stdout=json.dumps({
                    "status": "READY",
                    "bytes": len(archive_bytes),
                    "sha256": expected,
                    "job_id": job_id,
                }).encode())
            if "PROCESS_CLEAN" in body:
                return result(stdout=b"PROCESS_CLEAN\n")
            if "LAB_CLEAN" in body:
                return result(stdout=b"LAB_CLEAN\n")
            return result(returncode=99)

        self.context["run_utm"] = fake_qga
        with patch.multiple(
            bridge,
            APPROVED_PRODUCT_BYTES=len(archive_bytes),
            APPROVED_PRODUCT_SHA256=digest,
            CHUNK_BYTES=4096,
        ):
            checks = bridge.execute_windows_product(self.context)
        self.assertTrue(checks["passed"], checks)
        self.assertEqual(checks["cleanup"], "PASS")
        self.assertGreaterEqual(simulated["pushes"], 2)
        self.assertEqual(simulated["cursor"], len(archive_bytes))
        summary = json.loads((self.private / "product-summary.json").read_text())
        self.assertEqual(summary["reservation_id"], self.context["reservation_id"])


class SyntheticSession1ObserverPacketTest(unittest.TestCase):
    def test_packet_is_backend_and_argv_free_and_uses_the_exclusive_windows_target(self):
        packet = synthetic_observer_packet()
        accepted = bridge.validate_windows_session1_synthetic_packet(
            packet,
            expected_uuid=vm.WINDOWS_UUID,
            expected_env=vm.WINDOWS_ENV,
        )
        self.assertEqual(accepted["recipe"], bridge.WINDOWS_SESSION1_OBSERVER_RECIPE)
        self.assertEqual(accepted["caller_argv"], "rejected")
        self.assertEqual(accepted["gui_session"], "session-1")
        serialized = json.dumps(packet, sort_keys=True)
        self.assertNotIn("product_manifest", serialized)
        self.assertNotIn("pinned_inputs", serialized)

        for key, value in (
            ("command", "calc.exe"),
            ("argv", ["--arbitrary"]),
            ("pid", 123),
            ("product_manifest", {}),
        ):
            changed = deepcopy(packet)
            changed["vm_job"][key] = value
            with self.assertRaisesRegex(
                bridge.ProductTransportError,
                "WINDOWS_SESSION1_OBSERVER_VM_JOB_SHAPE",
            ):
                bridge.validate_windows_session1_synthetic_packet(
                    changed,
                    expected_uuid=vm.WINDOWS_UUID,
                    expected_env=vm.WINDOWS_ENV,
                )

    def test_controller_treats_observer_as_qualification_not_product_and_has_no_inputs(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        packet = synthetic_observer_packet()
        job = vm.Job(root, packet)
        job.validate()
        self.assertTrue(job.is_windows_session1_synthetic)
        self.assertFalse(job.is_product)
        self.assertEqual(vm.snapshot_inputs(job, root / "private"), {})

    def test_observer_packet_stays_bound_to_fresh_winlab_and_one_result(self):
        packet = synthetic_observer_packet()
        for mutation, expected in (
            (lambda value: value["lab"].update(runner=vm.UBUNTU_UUID), "PRODUCT_RUNNER_MISMATCH"),
            (
                lambda value: value["vm_job"].update(outputs=["capture.png"]),
                "WINDOWS_SESSION1_OBSERVER_OUTPUT_MISMATCH",
            ),
            (
                lambda value: value["vm_job"].update(recipe="windows-uia"),
                "WINDOWS_SESSION1_OBSERVER_RECIPE_MISMATCH",
            ),
        ):
            changed = deepcopy(packet)
            mutation(changed)
            with self.assertRaisesRegex(bridge.ProductTransportError, expected):
                bridge.validate_windows_session1_synthetic_packet(
                    changed,
                    expected_uuid=vm.WINDOWS_UUID,
                    expected_env=vm.WINDOWS_ENV,
                )

        expired = synthetic_observer_packet(
            expires=(datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
        )
        bridge.validate_windows_session1_synthetic_packet(
            expired,
            expected_uuid=vm.WINDOWS_UUID,
            expected_env=vm.WINDOWS_ENV,
            require_fresh=False,
        )
        with self.assertRaisesRegex(bridge.ProductTransportError, "WINDOWS_PRODUCT_EXPIRED"):
            bridge.validate_windows_session1_synthetic_packet(
                expired,
                expected_uuid=vm.WINDOWS_UUID,
                expected_env=vm.WINDOWS_ENV,
            )


class SyntheticSession1ObserverAdapterTest(unittest.TestCase):
    def context(self, root, **changes):
        value = {
            "packet": synthetic_observer_packet(),
            "uuid": vm.WINDOWS_UUID,
            "lab_environment": vm.WINDOWS_ENV,
            "attempt_dir": str(root),
            "inputs": {},
            "run_utm": lambda *_args, **_kwargs: result(),
            "reservation_id": "runtime-observer-reservation",
        }
        value.update(changes)
        return value

    def test_workspace_grants_only_the_interactive_user_and_inherited_narrow_acl(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        calls = []

        def fake_run(*argv, **_kwargs):
            calls.append(argv)
            return result()

        observer = bridge.WindowsSession1SyntheticObserver(
            self.context(temporary.name, run_utm=fake_run)
        )
        observer.create_workspace()
        self.assertEqual(len(calls), 1)
        body = calls[0][-1]
        self.assertIn("$uSid", body)
        self.assertIn("(OI)(CI)M", body)
        self.assertIn(".pdx-owner", body)
        self.assertNotIn("Everyone", body)

    def test_prepare_uses_only_fixed_sources_and_builds_both_programs(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        observer = bridge.WindowsSession1SyntheticObserver(self.context(temporary.name))
        pushed = []
        built = []
        launched = []
        hashed = []
        events = []
        compiled_digest = "c" * 64
        identity = {
            "schema_version": 1,
            "component": bridge.OBSERVER_FIXTURE_COMPONENT,
            "pid": 4321,
            "process_creation_time": "2026-12-11T00:00:00.000000Z",
            "guest_executable": (
                observer.path + "\\" + bridge.OBSERVER_FIXTURE_EXE_NAME
            ),
            "window_title": bridge._fixture_window_title(observer.path),
        }
        def push(name, payload):
            pushed.append((name, payload))
            events.append(("push", name))

        def build(names, output, gui):
            built.append((names, output, gui))
            events.append(("build", output))

        def guest_hash(remote, label):
            hashed.append((remote, label))
            events.append(("hash", remote))
            return compiled_digest

        with patch.object(observer, "_push_fixed", side_effect=push):
            with patch.object(observer, "build", side_effect=build):
                with patch.object(observer, "_guest_file_sha256", side_effect=guest_hash):
                    with patch.object(
                        observer,
                        "launch_fixture",
                        side_effect=lambda: (launched.append(True), events.append(("launch", None))),
                    ):
                        with patch.object(observer, "_await_fixture_identity", return_value=identity):
                            request = observer.prepare("runtime-observer-reservation")

        self.assertEqual(launched, [True])
        self.assertEqual(
            [item[1] for item in built],
            [bridge.OBSERVER_FIXTURE_EXE_NAME, bridge.OBSERVER_OBSERVER_EXE_NAME],
        )
        self.assertTrue(all(item[2] is True for item in built))
        self.assertEqual(
            [name for name, _payload in pushed],
            [
                bridge.OBSERVER_FIXTURE_SOURCE_NAME,
                bridge.OBSERVER_OBSERVER_SOURCE_NAME,
                bridge.OBSERVER_REQUEST_NAME,
            ],
        )
        self.assertEqual(pushed[0][1], bridge.OBSERVER_FIXTURE_SOURCE.encode("utf-8"))
        self.assertEqual(pushed[1][1], bridge.OBSERVER_SOURCE.encode("utf-8"))
        self.assertEqual(
            set(request),
            {
                "schema_version",
                "component",
                "target_pid",
                "process_creation_time",
                "guest_executable",
                "executable_sha256",
                "window_title",
                "timeout_ms",
            },
        )
        self.assertNotIn("command", request)
        self.assertNotIn("argv", request)
        self.assertEqual(request["target_pid"], 4321)
        self.assertEqual(request["executable_sha256"], compiled_digest)
        self.assertEqual(observer.fixture_sha256, compiled_digest)
        self.assertEqual(
            observer.fixture_source_sha256,
            hashlib.sha256(bridge.OBSERVER_FIXTURE_SOURCE.encode("utf-8")).hexdigest(),
        )
        self.assertNotEqual(observer.fixture_source_sha256, compiled_digest)
        self.assertEqual(
            hashed,
            [(
                observer.path + "\\" + bridge.OBSERVER_FIXTURE_EXE_NAME,
                "observer-fixture-executable-hash",
            )],
        )
        hash_event = (
            "hash",
            observer.path + "\\" + bridge.OBSERVER_FIXTURE_EXE_NAME,
        )
        self.assertLess(events.index(hash_event), events.index(("launch", None)))

    def test_compiled_fixture_hash_must_be_canonical_lowercase_sha256(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        observer = bridge.WindowsSession1SyntheticObserver(self.context(temporary.name))
        with patch.object(
            observer,
            "exact",
            return_value=b"A" * 64,
        ):
            with self.assertRaisesRegex(
                bridge.ProductTransportError,
                "WINDOWS_PRODUCT_OBSERVER_SHA256_INVALID",
            ):
                observer._guest_file_sha256(
                    observer.path + "\\" + bridge.OBSERVER_FIXTURE_EXE_NAME,
                    "observer-fixture-executable-hash",
                )

    def test_launch_and_cleanup_are_scoped_to_two_fixed_scheduled_tasks(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        bodies = []
        observer = bridge.WindowsSession1SyntheticObserver(self.context(temporary.name))
        with patch.object(observer, "exact", side_effect=lambda label, body, **kwargs: bodies.append((label, body))):
            observer.launch_fixture()
            observer.launch_observer()
        self.assertEqual(
            [label for label, _body in bodies],
            ["session1-synthetic-fixture-start", "session1-passive-observer-start"],
        )
        self.assertIn(observer.fixture_task_name, bodies[0][1])
        self.assertIn("fixture.exe", bodies[0][1])
        self.assertIn(observer.name, bodies[1][1])
        self.assertIn("qa.exe", bodies[1][1])

        cleanup_bodies = []
        with patch.object(
            observer,
            "ps",
            return_value=result(stdout=b"LAB_CLEAN\n"),
        ) as ps:
            self.assertEqual(observer.cleanup(), "PASS")
        cleanup_bodies.append(ps.call_args.args[1])
        body = cleanup_bodies[0]
        self.assertIn(observer.fixture_task_name, body)
        self.assertIn(observer.name, body)
        self.assertIn("fixture.exe", body)
        self.assertIn("qa.exe", body)
        self.assertIn(".pdx-owner", body)

    def test_result_requires_session_one_pid_path_digest_hwnd_and_uia(self):
        accepted = bridge._validated_observer_result(observer_result())
        self.assertEqual(accepted["window_handle"], "0x0000000000012345")
        changed = observer_result()
        changed["target_session_id"] = 0
        with self.assertRaisesRegex(
            bridge.ProductTransportError,
            "WINDOWS_PRODUCT_OBSERVER_RESULT_INVALID",
        ):
            bridge._validated_observer_result(changed)
        changed = observer_result()
        changed["window_handle"] = "0x0000000000000000"
        with self.assertRaisesRegex(
            bridge.ProductTransportError,
            "WINDOWS_PRODUCT_OBSERVER_RESULT_INVALID",
        ):
            bridge._validated_observer_result(changed)
        for key in ("path_match", "sha256_match"):
            changed = observer_result()
            changed[key] = False
            with self.assertRaisesRegex(
                bridge.ProductTransportError,
                "WINDOWS_PRODUCT_OBSERVER_RESULT_INVALID",
            ):
                bridge._validated_observer_result(changed)

    def test_fixture_identity_rejects_path_mismatch(self):
        value = {
            "schema_version": 1,
            "component": bridge.OBSERVER_FIXTURE_COMPONENT,
            "pid": 4321,
            "process_creation_time": "2026-12-11T00:00:00.000000Z",
            "guest_executable": "C:\\unexpected\\fixture.exe",
            "window_title": "expected",
        }
        with self.assertRaisesRegex(
            bridge.ProductTransportError,
            "WINDOWS_PRODUCT_OBSERVER_FIXTURE_IDENTITY_MISMATCH",
        ):
            bridge._validated_fixture_identity(
                value,
                expected_executable="C:\\expected\\fixture.exe",
                expected_title="expected",
            )

    def test_observe_rejects_sftp_bytes_not_matching_guest_hash(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        observer = bridge.WindowsSession1SyntheticObserver(self.context(temporary.name))
        payload = json.dumps(observer_result(), sort_keys=True).encode("utf-8")
        guest_digest = hashlib.sha256(payload).hexdigest()
        artifact_digest = "b" * 64

        def fetch(name):
            (Path(temporary.name) / name).write_bytes(payload)
            return {
                "bytes": len(payload),
                "sha256": artifact_digest,
                "path": str(Path(temporary.name) / name),
            }

        with patch.object(observer, "launch_observer"):
            with patch.object(
                observer,
                "ps",
                return_value=result(stdout=b"OBSERVER_RESULT_READY\n"),
            ):
                with patch.object(
                    observer,
                    "_guest_file_sha256",
                    return_value=guest_digest,
                ):
                    with patch.object(observer, "fetch", side_effect=fetch):
                        with self.assertRaisesRegex(
                            bridge.ProductTransportError,
                            "WINDOWS_PRODUCT_OBSERVER_RESULT_CHANGED",
                        ):
                            observer.observe()

    def test_adapter_passes_without_product_claims_and_releases_exact_reservation(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        calls = []

        class FakeObserver:
            def __init__(self, context):
                self.context = context
                self.actions = [{"case": "fixed", "exit": 0}]
                self.fixture_source_sha256 = "b" * 64
                self.fixture_sha256 = "c" * 64

            def ready(self):
                calls.append("ready")
                return True

            def create_workspace(self):
                calls.append("workspace")

            def prepare(self, reservation_id):
                calls.append(("prepare", reservation_id))
                return {"fixed": True}

            def observe(self):
                calls.append("observe")
                return bridge._validated_observer_result(observer_result()), {
                    "bytes": 1,
                    "sha256": "a" * 64,
                    "path": str(Path(temporary.name) / "observer-result.json"),
                }

            def cleanup(self):
                calls.append("cleanup")
                return "PASS"

        checks = bridge.execute_windows_session1_synthetic_observer(
            self.context(temporary.name),
            observer_factory=FakeObserver,
        )
        self.assertTrue(checks["passed"])
        self.assertEqual(checks["cleanup"], "PASS")
        self.assertFalse(checks["product_live"])
        self.assertFalse(checks["product_passed"])
        self.assertFalse(checks["production_eligible"])
        self.assertEqual(checks["fixture_source_sha256"], "b" * 64)
        self.assertEqual(checks["fixture_executable_sha256"], "c" * 64)
        self.assertEqual(
            calls,
            [
                "ready",
                "workspace",
                ("prepare", "runtime-observer-reservation"),
                "observe",
                "cleanup",
            ],
        )

    def test_adapter_fails_closed_before_guest_io_for_caller_execution_fields(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        packet = synthetic_observer_packet()
        packet["vm_job"]["command"] = "calc.exe"
        called = []

        def factory(context):
            called.append(context)
            raise AssertionError("observer must not be created")

        checks = bridge.execute_windows_session1_synthetic_observer(
            self.context(temporary.name, packet=packet),
            observer_factory=factory,
        )
        self.assertFalse(checks["passed"])
        self.assertEqual(
            checks["error"],
            "WINDOWS_SESSION1_OBSERVER_VM_JOB_SHAPE",
        )
        self.assertEqual(called, [])

    def test_controller_forwards_the_exclusive_reservation_and_stops_after_cleanup(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        packet = synthetic_observer_packet()
        job = vm.Job(root, packet)
        (root / "tasks" / job.task_id).mkdir(parents=True)
        (root / "tasks" / "runtime").mkdir(parents=True)
        job.private.mkdir(parents=True)
        public = job.task_dir / "vm-job" / "attempt-1"
        public.mkdir(parents=True)
        reservation_id = "runtime-synthetic-observer"
        (root / "tasks" / "runtime" / "admission.json").write_text(json.dumps({
            "tasks": {
                job.task_id: {
                    "project_id": packet["project_id"],
                    "attempt": 1,
                    "lab_environment": vm.WINDOWS_ENV,
                    "packet_sha256": job.digest,
                },
            },
            "reservations": {
                reservation_id: {
                    "state": "launched",
                    "task_id": job.task_id,
                    "project_id": packet["project_id"],
                    "attempt": 1,
                    "resource_claims": {
                        "lab:environment:utm-winlab": "EXCLUSIVE",
                    },
                },
            },
        }))
        power = {"state": "stopped"}
        commands = []

        def run_utm(*argv, **_kwargs):
            commands.append(argv)
            if argv[0] == "start":
                power["state"] = "started"
            elif argv[0] == "stop":
                power["state"] = "stopped"
            return result(stdout=power["state"].encode())

        seen = {}

        def adapter(context):
            seen.update(context)
            return {
                "passed": False,
                "cleanup": "PASS",
                "error": "SYNTHETIC_OBSERVER_NOT_RUN_OFFLINE",
            }

        with patch.object(vm.time, "sleep"):
            with vm.locked(job) as private:
                with vm.open_dir(
                    job.task_dir,
                    ("vm-job", "attempt-1"),
                    create=True,
                ) as public_fd:
                    receipt = vm.control_vm(
                        job,
                        private,
                        public_fd,
                        run_utm,
                        adapter,
                        reservation_id,
                    )
        self.assertEqual(seen["reservation_id"], reservation_id)
        self.assertEqual(seen["inputs"], {})
        self.assertEqual(receipt["status"], "CAPABILITY_FAILED")
        self.assertTrue(receipt["release_cleanup_proven"])
        self.assertEqual(
            [command[0] for command in commands],
            ["status", "status", "start", "status", "stop", "status"],
        )
        self.assertEqual(power["state"], "stopped")


class ControllerIntegrationTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.task_id = "PRODUCT-JOB"
        self.task_dir = self.root / "tasks" / self.task_id
        (self.task_dir / "inputs").mkdir(parents=True)
        (self.root / "tasks" / "runtime").mkdir(parents=True)
        self.payload = b"controller-snapshot-only"
        self.digest = hashlib.sha256(self.payload).hexdigest()
        self.source = self.task_dir / "inputs" / bridge.APPROVED_PRODUCT_NAME
        self.source.write_bytes(self.payload)
        self.packet = transfer_packet()
        self.packet["task_id"] = self.task_id
        self.packet["vm_job"]["pinned_inputs"][0]["path"] = (
            "inputs/" + bridge.APPROVED_PRODUCT_NAME
        )
        self.packet["vm_job"]["pinned_inputs"][0]["sha256"] = self.digest
        self.job = vm.Job(self.root, self.packet)
        self.power = "stopped"

    def write_admission(self, reservation_id="runtime-reservation"):
        row = {
            "project_id": self.packet["project_id"],
            "attempt": 1,
            "lab_environment": vm.WINDOWS_ENV,
            "packet_sha256": self.job.digest,
        }
        lease = {
            "state": "launched",
            "task_id": self.task_id,
            "project_id": self.packet["project_id"],
            "attempt": 1,
            "resource_claims": {"lab:environment:utm-winlab": "EXCLUSIVE"},
        }
        (self.root / "tasks" / "runtime" / "admission.json").write_text(
            json.dumps({
                "tasks": {self.task_id: row},
                "reservations": {reservation_id: lease},
            })
        )
        return reservation_id

    def run_utm(self, *argv, **_kwargs):
        if argv[0] == "start":
            self.power = "started"
        elif argv[0] == "stop":
            self.power = "stopped"
        return result(stdout=self.power.encode())

    def control(self, adapter, removal_id="runtime-reservation"):
        with vm.locked(self.job) as private:
            with vm.open_dir(
                self.job.task_dir,
                ("vm-job", "attempt-1"),
                create=True,
            ) as public:
                return vm.control_vm(
                    self.job,
                    private,
                    public,
                    self.run_utm,
                    adapter,
                    removal_id,
                )

    def stream_adapter(self, context):
        snapshot = context["inputs"][bridge.APPROVED_PRODUCT_NAME]
        self.assertEqual(snapshot.read_bytes(), self.payload)
        self.assertEqual(context["reservation_id"], "runtime-reservation")
        self.source.write_bytes(b"mutated-source")
        self.assertEqual(snapshot.read_bytes(), self.payload)
        summary = Path(context["attempt_dir"]) / "product-summary.json"
        summary.write_bytes(b'{"status":"TRANSFER_PASS"}\n')
        body = summary.read_bytes()
        return {
            "passed": True,
            "cleanup": "PASS",
            "transport_passed": True,
            "artifacts": {
                "product-summary.json": {
                    "bytes": len(body),
                    "sha256": hashlib.sha256(body).hexdigest(),
                },
            },
        }

    def test_control_vm_streams_pin_and_passes_dynamic_reservation_to_adapter(self):
        self.write_admission()
        with patch.object(vm.time, "sleep"):
            with patch.multiple(
                bridge,
                APPROVED_PRODUCT_BYTES=len(self.payload),
                APPROVED_PRODUCT_SHA256=self.digest,
            ):
                self.job.validate()
                receipt = self.control(self.stream_adapter)
        self.assertEqual(receipt["status"], "PASS", receipt)
        self.assertEqual(
            (self.task_dir / "vm-job" / "attempt-1" / "product-summary.json").read_bytes(),
            b'{"status":"TRANSFER_PASS"}\n',
        )
        self.assertEqual(set(receipt["published"]), {"product-summary.json"})
        self.assertFalse(
            (self.task_dir / "vm-job" / "attempt-1" / bridge.APPROVED_PRODUCT_NAME).exists()
        )

    def test_adapter_failure_with_cleanup_can_release_but_pending_cleanup_cannot(self):
        self.write_admission()
        with patch.object(vm.time, "sleep"):
            with patch.multiple(
                bridge,
                APPROVED_PRODUCT_BYTES=len(self.payload),
                APPROVED_PRODUCT_SHA256=self.digest,
            ):
                clean = self.control(lambda _context: {
                    "passed": False,
                    "cleanup": "PASS",
                    "error": "SYNTHETIC_ADAPTER_FAILURE",
                })
                task = SimpleNamespace(root=self.root, data=self.packet)
                self.assertTrue(
                    vm.release_allowed(task, "runtime-reservation", run=self.run_utm)
                )
        self.assertEqual(clean["status"], "CAPABILITY_FAILED")

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        (root / "tasks" / "runtime").mkdir(parents=True)
        payload = b"pending-cleanup"
        digest = hashlib.sha256(payload).hexdigest()
        packet = transfer_packet()
        packet["task_id"] = "PRODUCT-PENDING"
        packet["vm_job"]["pinned_inputs"][0]["sha256"] = digest
        job = vm.Job(root, packet)
        task_dir = root / "tasks" / "PRODUCT-PENDING"
        (task_dir / "inputs" / "derived").mkdir(parents=True)
        (task_dir / "inputs" / "derived" / bridge.APPROVED_PRODUCT_NAME).write_bytes(payload)
        row = {
            "project_id": packet["project_id"],
            "attempt": 1,
            "lab_environment": vm.WINDOWS_ENV,
            "packet_sha256": job.digest,
        }
        lease = {
            "state": "launched",
            "task_id": "PRODUCT-PENDING",
            "project_id": packet["project_id"],
            "attempt": 1,
            "resource_claims": {"lab:environment:utm-winlab": "EXCLUSIVE"},
        }
        (root / "tasks" / "runtime" / "admission.json").write_text(
            json.dumps({"tasks": {"PRODUCT-PENDING": row}, "reservations": {"pending": lease}})
        )
        power = {"state": "stopped"}
        commands = []

        def run(*argv, **_kwargs):
            commands.append(argv)
            if argv[0] == "start":
                power["state"] = "started"
            elif argv[0] == "stop":
                power["state"] = "stopped"
            return result(stdout=power["state"].encode())

        with patch.object(vm.time, "sleep"):
            with patch.multiple(
                bridge,
                APPROVED_PRODUCT_BYTES=len(payload),
                APPROVED_PRODUCT_SHA256=digest,
            ):
                job.validate()
                with vm.locked(job) as private:
                    with vm.open_dir(job.task_dir, ("vm-job", "attempt-1"), create=True) as public:
                        pending = vm.control_vm(
                            job,
                            private,
                            public,
                            run,
                            lambda _context: {"passed": True, "cleanup": "PENDING"},
                            "pending",
                        )
            self.assertEqual(pending["status"], "CLEANUP_PENDING")
            pending_task = SimpleNamespace(root=root, data=packet)
            self.assertFalse(vm.release_allowed(pending_task, "pending", run=run))
            self.assertNotIn("exec", [command[0] for command in commands])

    def test_windows_shutdown_is_requested_after_verified_cleanup(self):
        self.write_admission()
        commands = []
        power = {"state": "stopped"}

        def run(*argv, **_kwargs):
            commands.append(argv)
            if argv[0] == "start":
                power["state"] = "started"
            elif argv[0] == "exec":
                self.assertEqual(
                    argv,
                    (
                        "exec",
                        "--hide",
                        vm.WINDOWS_UUID,
                        "--cmd",
                        *vm.WINDOWS_GUEST_SHUTDOWN_COMMAND,
                    ),
                )
                power["state"] = "stopping"
            elif argv[0] == "stop":
                power["state"] = "stopped"
            return result(stdout=power["state"].encode())

        def control(adapter):
            with vm.locked(self.job) as private:
                with vm.open_dir(
                    self.job.task_dir,
                    ("vm-job", "attempt-1"),
                    create=True,
                ) as public:
                    return vm.control_vm(
                        self.job,
                        private,
                        public,
                        run,
                        adapter,
                        "runtime-reservation",
                    )

        with patch.object(vm.time, "sleep"):
            with patch.multiple(
                bridge,
                APPROVED_PRODUCT_BYTES=len(self.payload),
                APPROVED_PRODUCT_SHA256=self.digest,
            ):
                clean = control(self.stream_adapter)

        self.assertEqual(clean["status"], "PASS")
        self.assertEqual(
            sum(command[0] == "exec" for command in commands),
            1,
        )
        self.assertIn(
            (
                "exec",
                "--hide",
                vm.WINDOWS_UUID,
                "--cmd",
                *vm.WINDOWS_GUEST_SHUTDOWN_COMMAND,
            ),
            commands,
        )

    def test_expired_frozen_scope_can_release_only_with_stopped_cleanup_proof(self):
        expired = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
        packet = transfer_packet(expires=expired)
        packet["task_id"] = "PRODUCT-EXPIRED"
        packet["vm_job"]["pinned_inputs"][0]["sha256"] = self.digest
        root = self.root
        job = vm.Job(root, packet)
        task_dir = root / "tasks" / "PRODUCT-EXPIRED"
        (task_dir / "inputs" / "derived").mkdir(parents=True)
        (task_dir / "inputs" / "derived" / bridge.APPROVED_PRODUCT_NAME).write_bytes(self.payload)
        row = {
            "project_id": packet["project_id"],
            "attempt": 1,
            "lab_environment": vm.WINDOWS_ENV,
            "packet_sha256": job.digest,
        }
        lease = {
            "state": "launched",
            "task_id": "PRODUCT-EXPIRED",
            "project_id": packet["project_id"],
            "attempt": 1,
            "resource_claims": {"lab:environment:utm-winlab": "EXCLUSIVE"},
        }
        (root / "tasks" / "runtime" / "admission.json").write_text(
            json.dumps({"tasks": {"PRODUCT-EXPIRED": row}, "reservations": {"expired": lease}})
        )
        with patch.multiple(
            bridge,
            APPROVED_PRODUCT_BYTES=len(self.payload),
            APPROVED_PRODUCT_SHA256=self.digest,
        ):
            with self.assertRaisesRegex(vm.JobError, "WINDOWS_PRODUCT_EXPIRED"):
                job.validate()
            job.validate(require_fresh=False)
            with vm.locked(job) as private:
                vm.write_document(private, "attestation.json", {
                    "scope": job.scope(),
                    "reservation_id": "expired",
                    "phase": "FINISHED",
                    "journal_version": 2,
                    "guest_cleanup_proven": True,
                    "cleanup_proven": True,
                    "vm_stopped": True,
                })
            task = SimpleNamespace(root=root, data=packet)
            self.assertTrue(vm.release_allowed(task, "expired", run=self.run_utm))
            self.assertTrue((job.private / "terminal-fence.json").exists())


class WindowsPowerReconciliationTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        (self.root / "tasks" / "runtime").mkdir(parents=True)
        self.packet = transfer_packet()
        self.job = vm.Job(self.root, self.packet)
        self.task_dir = self.root / "tasks" / self.packet["task_id"]
        (self.task_dir / "inputs").mkdir(parents=True)
        self.reservation_id = "runtime-windows-transfer"
        self.power = "stopped"
        self.calls = []
        row = {
            "project_id": self.packet["project_id"],
            "attempt": self.packet["attempt"],
            "lab_environment": vm.WINDOWS_ENV,
            "packet_sha256": self.job.digest,
        }
        lease = {
            "state": "launched",
            "task_id": self.packet["task_id"],
            "project_id": self.packet["project_id"],
            "attempt": self.packet["attempt"],
            "resource_claims": {"lab:environment:utm-winlab": "EXCLUSIVE"},
        }
        (self.root / "tasks" / "runtime" / "admission.json").write_text(
            json.dumps({
                "tasks": {self.packet["task_id"]: row},
                "reservations": {self.reservation_id: lease},
            })
        )

    def run_utm(self, *argv, **_kwargs):
        self.calls.append(argv)
        return result(stdout=self.power.encode())

    def receipt(self):
        summary = b'{"status":"TRANSFER_PASS","cleanup":"PASS"}\n'
        artifact = {
            "bytes": len(summary),
            "sha256": hashlib.sha256(summary).hexdigest(),
        }
        return {
            "oracles": {
                "actions": [
                    {"case": "guest-agent-ready", "exit": 1},
                    {"case": "guest-agent-ready", "exit": 0},
                    {"case": "workspace", "exit": 0},
                    {"case": "windows-product-initialize", "exit": 0},
                    {"case": "windows-product-reconcile", "exit": 0},
                    {"case": "windows-product-commit-000000", "exit": 0},
                    {"case": "windows-product-process-scan", "exit": 0},
                    {"case": "guest-cleanup", "exit": 0},
                ],
                "artifacts": {"product-summary.json": artifact},
                "cleanup": "PASS",
                "passed": True,
                "product_live": False,
                "product_passed": False,
                "transport_passed": True,
                "workspace_created": True,
            },
            "published": {"product-summary.json": artifact},
            "release_cleanup_proven": False,
            "reservation_id": self.reservation_id,
            "scope": self.job.scope(),
            "status": "CLEANUP_PENDING",
            "transport_completed": True,
        }

    def write_state(self, *, receipt=None, attestation=None):
        receipt = self.receipt() if receipt is None else receipt
        attestation = attestation or {
            "scope": self.job.scope(),
            "reservation_id": self.reservation_id,
            "phase": "FINISHED",
            "journal_version": 2,
            "recorded_at": time.time() - 50,
            "guest_cleanup_proven": True,
            "cleanup_proven": False,
            "vm_stopped": False,
        }
        with vm.locked(self.job) as private:
            vm.write_document(private, "receipt.json", receipt)
            vm.write_document(private, "attestation.json", attestation)
        with vm.open_dir(
            self.job.task_dir,
            ("vm-job", "attempt-1"),
            create=True,
        ) as public:
            vm.write_document(public, "receipt.json", receipt)
        return receipt, attestation

    def test_finished_windows_transfer_reconciles_only_fresh_stopped_power(self):
        self.write_state()
        with patch.object(vm.time, "sleep"):
            self.assertEqual(
                vm.reconcile_start(self.job, run=self.run_utm),
                0,
            )
        with vm.open_dir(self.job.private) as private:
            checked = vm.read_document(private, "attestation.json")
        self.assertEqual(checked["phase"], "FINISHED")
        self.assertTrue(checked["guest_cleanup_proven"])
        self.assertTrue(checked["cleanup_proven"])
        self.assertTrue(checked["vm_stopped"])
        self.assertTrue(checked["reconciled_guest_shutdown"])
        self.assertEqual(
            vm.release_allowed(
                SimpleNamespace(root=self.root, data=self.packet),
                self.reservation_id,
                run=self.run_utm,
            ),
            True,
        )
        self.assertEqual([call[0] for call in self.calls], ["status", "status", "status"])

    def test_windows_reconciliation_rejects_wrong_receipt_identity(self):
        wrong_scope = self.receipt()
        wrong_scope["scope"] = {
            **wrong_scope["scope"],
            "attempt": 2,
        }
        self.write_state(receipt=wrong_scope)
        with patch.object(vm.time, "sleep"):
            with self.assertRaisesRegex(
                vm.JobError,
                "WINDOWS_RECONCILIATION_RECEIPT_IDENTITY_MISMATCH",
            ):
                vm.reconcile_start(self.job, run=self.run_utm)

    def test_windows_reconciliation_rejects_still_started_power(self):
        _, original = self.write_state()
        self.power = "started"
        with patch.object(vm.time, "sleep"):
            with self.assertRaisesRegex(vm.JobError, "VM_POWER_NOT_STOPPED"):
                vm.reconcile_start(self.job, run=self.run_utm)
        with vm.open_dir(self.job.private) as private:
            unchanged = vm.read_document(private, "attestation.json")
        self.assertEqual(unchanged, original)
        self.assertNotIn("reconciled_guest_shutdown", unchanged)

    def test_windows_reconciliation_respects_settling_and_cleanup_proof(self):
        settling = {
            "scope": self.job.scope(),
            "reservation_id": self.reservation_id,
            "phase": "FINISHED",
            "journal_version": 2,
            "recorded_at": time.time(),
            "guest_cleanup_proven": True,
            "cleanup_proven": False,
            "vm_stopped": False,
        }
        self.write_state(attestation=settling)
        with patch.object(vm.time, "sleep"):
            with self.assertRaisesRegex(
                vm.JobError,
                "POWER_OPERATION_STILL_SETTLING",
            ):
                vm.reconcile_start(self.job, run=self.run_utm)

        uncertain = {
            **settling,
            "recorded_at": time.time() - 50,
            "guest_cleanup_proven": False,
        }
        self.write_state(attestation=uncertain)
        with patch.object(vm.time, "sleep"):
            with self.assertRaisesRegex(
                vm.JobError,
                "NO_SAFE_START_RECONCILIATION",
            ):
                vm.reconcile_start(self.job, run=self.run_utm)

    def test_guest_shutdown_requires_cleanup_and_never_claims_power_from_success(self):
        self.power = "started"
        with vm.locked(self.job) as private:
            vm.write_document(private, "attestation.json", {
                "scope": self.job.scope(),
                "reservation_id": self.reservation_id,
                "phase": "GUEST_EXECUTION",
                "journal_version": 2,
            })
            with self.assertRaisesRegex(
                vm.JobError,
                "WINDOWS_GUEST_CLEANUP_NOT_PROVEN",
            ):
                vm.request_windows_guest_shutdown(
                    self.job,
                    private,
                    cleanup_proven=False,
                    reservation_id=self.reservation_id,
                    run=self.run_utm,
                )
            self.assertEqual(self.calls, [])

            shutdown = vm.request_windows_guest_shutdown(
                self.job,
                private,
                cleanup_proven=True,
                reservation_id=self.reservation_id,
                run=self.run_utm,
            )
        self.assertEqual(shutdown.returncode, 0)
        self.assertEqual(
            self.calls,
            [(
                "exec",
                "--hide",
                vm.WINDOWS_UUID,
                "--cmd",
                *vm.WINDOWS_GUEST_SHUTDOWN_COMMAND,
            )],
        )
        self.assertEqual(self.power, "started")


if __name__ == "__main__":
    unittest.main()
