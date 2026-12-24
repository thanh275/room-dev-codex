from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import binascii
import contextlib
import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile
import time
from types import ModuleType
from types import SimpleNamespace
import unittest
from unittest import mock
import zlib


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))

# The closure staging intentionally contains only the native route sources.  A
# minimal test-only module keeps the VM module importable while every simulator
# syscall is replaced by a deterministic fake.
pg_stub = ModuleType("devroom_vm_pg_lab")
pg_stub.ARCHIVE_BYTES = 0
pg_stub.ARCHIVE_SHA256 = "0" * 64
pg_stub.ARCHIVE_NAME = "archive.tar"
pg_stub.ARCHIVE_URL = "https://invalid.example/archive.tar"
pg_stub.EXPECTED_TASK_ID = "PG-TEST"
pg_stub.MAX_ARCHIVE_BYTES = 0
pg_stub.ORIGINAL_RUNNER_SCRIPT_BYTES = 0
pg_stub.ORIGINAL_RUNNER_SCRIPT_SHA256 = "0" * 64
pg_stub.PREFIX_PROCESS_SCAN = "prefix"
pg_stub.PROCESS_SCAN = "scan"
pg_stub.RECIPE_ID = "pg-test"
pg_stub.SUMMARY_NAME = "summary.json"
pg_stub.WORKSPACE_NAME_RE = re.compile(r"workspace-[0-9]+")
pg_stub.WORKSPACE_INSPECT = "inspect"
pg_stub.WORKSPACE_SCAN = "workspace-scan"
pg_stub.validate_packet = lambda *_args, **_kwargs: None


class PgLabStubError(RuntimeError):
    pass


pg_stub.PgLabError = PgLabStubError
sys.modules.setdefault("devroom_vm_pg_lab", pg_stub)

import devroom_native_execution as native


def packet_digest(packet):
    return hashlib.sha256(
        json.dumps(packet, sort_keys=True).encode("utf-8")
    ).hexdigest()


class NativeIosScopeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="native-ios-scope-")
        self.root = Path(self.temp.name)
        self.task_id = "IOS-SCOPE-TEST"
        self.task_dir = self.root / "tasks" / self.task_id
        self.task_dir.mkdir(parents=True)
        self.checkpoint = str(
            self.root / "PROJECTS" / "project-ios" / "checkpoint.json"
        )
        self.task = self.make_task()
        self.binding = {
            "boss_id": "boss-ios",
            "project_id": "project-ios",
            "thread_id": "thread-ios",
            "generation": 1,
            "status": "ACTIVE",
            "workspace": str(self.root),
            "checkpoint": self.checkpoint,
        }
        self._old_boss_module = sys.modules.get("devroom_boss")
        fake_boss = ModuleType("devroom_boss")
        fake_boss.thread_identity = lambda _root: "thread-ios"

        class FakeRegistry:
            current = self.binding

            def __init__(self, _root):
                pass

            def binding(self, thread_id):
                return self.current if thread_id == "thread-ios" else None

            def lock(self, _name, *, exclusive):
                return contextlib.nullcontext()

        fake_boss.BossRegistry = FakeRegistry
        sys.modules["devroom_boss"] = fake_boss

        self.developer = self.root.resolve() / "Xcode Beta.app" / "Contents" / "Developer"
        self.sdk = (self.developer / "Platforms/iPhoneSimulator.platform/Developer/SDKs"
                    / "iPhoneSimulator30.2.sdk")
        self.sdk.mkdir(parents=True)
        self.tool_path = str(self.developer / "usr/bin/simctl")
        self.tool_hash = "a" * 64
        self.device_state = "Shutdown"
        self.app_installed = False
        self.calls = []
        self.on_boot = None
        self.on_ready = None
        self.on_shutdown = None
        self.on_uninstall = None
        self.on_app_container = None
        self.write_admission()

    def tearDown(self):
        if self._old_boss_module is None:
            sys.modules.pop("devroom_boss", None)
        else:
            sys.modules["devroom_boss"] = self._old_boss_module
        self.temp.cleanup()

    def make_task(
        self,
        job_id="ios-lifecycle",
        recipe=native.IOS_SIMULATOR_RECIPE,
    ):
        packet = {
            "schema_version": 1,
            "task_id": self.task_id,
            "project_id": "project-ios",
            "project_checkpoint": self.checkpoint,
            "role": "builder",
            "attempt": 1,
            "cwd": str(self.root),
            "worktree": str(self.root),
            "output_dirs": [str(self.task_dir)],
            "result_path": str(self.task_dir / "result.json"),
            "write_paths": [],
            "read_paths": [],
            "dependencies": [],
            "lab_environment": native.IOS_LAB_ENVIRONMENT,
            "resource_claims": {
                native.IOS_SIMULATOR_CLAIM: "EXCLUSIVE"
            },
            "shared_resources": [],
            "cleanup": [],
            "worker": {"model": "deepseek-flash", "credential_slot": 1},
            "provider": "deepseek",
            "resource_requirements": {},
            "acceptance": [],
            "native_job": {
                "protocol": native.PROTOCOL,
                "recipe": recipe,
                "job_id": job_id,
            },
        }
        return SimpleNamespace(
            data=packet,
            root=self.root,
            task_id=self.task_id,
            project_id="project-ios",
            attempt=1,
            cwd=self.root,
            task_dir=self.task_dir,
            output_dirs=[self.task_dir],
            dependencies=[],
        )

    def select_task(self, recipe, job_id):
        self.task = self.make_task(job_id=job_id, recipe=recipe)
        self.write_admission()
        return self.task

    def admission_path(self):
        return self.root / "tasks" / "runtime" / "admission.json"

    def write_admission(self):
        runtime = self.admission_path().parent
        runtime.mkdir(parents=True, exist_ok=True)
        reservation_id = "ios-reservation-1"
        document = {
            "schema_version": 1,
            "sequence": 1,
            "queue_cursor": 0,
            "key_cursor": "test-key",
            "order": [self.task_id],
            "tasks": {
                self.task_id: {
                    "task_id": self.task_id,
                    "project_id": self.task.project_id,
                    "attempt": self.task.attempt,
                    "cwd": str(self.root),
                    "worktree": str(self.root),
                    "dependencies": [],
                    "shared_resources": [],
                    "resource_claims": {
                        native.IOS_SIMULATOR_CLAIM: "EXCLUSIVE"
                    },
                    "lab_claims": {},
                    "lab_request": None,
                    "lab_environment": native.IOS_LAB_ENVIRONMENT,
                    "packet_sha256": packet_digest(self.task.data),
                    "accepted": False,
                    "status": "active",
                    "registered_at": "2026-12-11T00:00:00Z",
                    "write_scopes": [],
                    "output_scopes": [],
                    "provider": "deepseek",
                    "requirements": {},
                }
            },
            "reservations": {
                reservation_id: {
                    "schema_version": 1,
                    "reservation_id": reservation_id,
                    "sequence": 1,
                    "state": "launched",
                    "lease_state": "launched",
                    "task_id": self.task_id,
                    "project_id": self.task.project_id,
                    "attempt": self.task.attempt,
                    "owner": "controller-test",
                    "cwd": str(self.root),
                    "worktree": str(self.root),
                    "shared_resources": [],
                    "resource_claims": {
                        native.IOS_SIMULATOR_CLAIM: "EXCLUSIVE"
                    },
                    "lab_environment": native.IOS_LAB_ENVIRONMENT,
                    "reserved_at": "2026-12-11T00:00:00Z",
                    "launched_at": "2026-12-11T00:00:01Z",
                }
            },
            "key_mapping": {},
            "key_cooldowns": {},
            "project_requests": {},
            "project_grants": {},
            "lab_handoffs": {},
            "lab_handoff_history": [],
        }
        self.admission_path().write_text(
            json.dumps(document),
            encoding="utf-8",
        )

    def private_path(self, job_id):
        return (
            self.root
            / "tasks"
            / "runtime"
            / "native-jobs"
            / self.task_id
            / "attempt-1"
            / job_id
        )

    def align_job(self, job_id):
        if self.task.data["native_job"]["job_id"] == job_id:
            return
        self.task.data["native_job"]["job_id"] = job_id
        self.write_admission()

    def public_path(self, job_id):
        return self.task_dir / "native-job" / "attempt-1" / job_id

    def capture(self, command, **kwargs):
        argv = list(command)
        self.calls.append(
            {
                "argv": argv,
                "environment": dict(kwargs.get("environment") or {}),
                "device_state": self.device_state,
            }
        )
        if argv[0] == "/usr/bin/xcrun":
            if "--show-sdk-path" in argv:
                return self.process_result(
                    stdout=(str(self.sdk) + "\n").encode()
                )
            if "swiftc" in argv:
                output = Path(argv[argv.index("-o") + 1])
                output.write_bytes(b"fixture-mach-o")
                output.chmod(0o755)
                return self.process_result()
            self.fail(f"unexpected Xcode command: {argv}")
        if argv[1:2] == ["list"]:
            payload = {
                "devices": {
                    native.IOS_RUNTIME_IDENTIFIER: [
                        {
                            "name": native.IOS_DEVICE_NAME,
                            "udid": native.IOS_DEVICE_UDID,
                            "state": self.device_state,
                            "isAvailable": True,
                        }
                    ]
                }
            }
            return self.process_result(stdout=json.dumps(payload).encode())
        if argv[1:2] == ["boot"]:
            self.device_state = "Booted"
            override = self.on_boot() if self.on_boot else {}
            return self.process_result(**override)
        if argv[1:2] == ["bootstatus"]:
            override = self.on_ready() if self.on_ready else {}
            return self.process_result(**override)
        if argv[1:2] == ["shutdown"]:
            self.device_state = "Shutdown"
            override = self.on_shutdown() if self.on_shutdown else {}
            return self.process_result(**override)
        if argv[1:2] == ["get_app_container"]:
            if self.device_state != "Booted":
                return self.process_result(
                    stderr=(
                        b"An error was encountered processing the command "
                        b"(domain=NSCocoaErrorDomain, code=405): Unable to "
                        b"lookup in current state: "
                        + self.device_state.encode("ascii")
                    ),
                    returncode=1,
                )
            override = self.on_app_container() if self.on_app_container else {}
            if override:
                return self.process_result(**override)
            if not self.app_installed:
                return self.process_result(
                    stderr=b"No such file or directory",
                    returncode=1,
                )
            kind = argv[-1]
            container = self.container_path(kind)
            container.mkdir(parents=True, exist_ok=True)
            if kind == "data":
                (container / "Documents").mkdir(parents=True, exist_ok=True)
            return self.process_result(stdout=f"{container}\n".encode())
        if argv[1:2] == ["install"]:
            app_path = Path(argv[-1])
            if not app_path.is_dir():
                return self.process_result(
                    stderr=b"missing app",
                    returncode=1,
                )
            self.app_installed = True
            self.container_path("app").mkdir(parents=True, exist_ok=True)
            (self.container_path("data") / "Documents").mkdir(
                parents=True,
                exist_ok=True,
            )
            return self.process_result()
        if argv[1:2] == ["launch"]:
            if not self.app_installed:
                return self.process_result(
                    stderr=b"app not installed",
                    returncode=1,
                )
            marker = self.container_path("data") / "Documents" / native.IOS_UI_MARKER_FILE
            marker.write_bytes(
                json.dumps(
                    {
                        "accessibility_identifier": native.IOS_UI_MARKER_ACCESSIBILITY_ID,
                        "bundle_id": native.IOS_UI_BUNDLE_ID,
                        "marker": native.IOS_UI_MARKER_TEXT,
                        "ui_state": "visible",
                    },
                    sort_keys=True,
                ).encode()
            )
            return self.process_result(stdout=f"{native.IOS_UI_BUNDLE_ID}: 123\n".encode())
        if argv[1:2] == ["io"]:
            output = Path(argv[-1])
            output.write_bytes(self.png_payload(width=320, height=480))
            return self.process_result()
        if argv[1:2] == ["terminate"]:
            return self.process_result()
        if argv[1:2] == ["uninstall"]:
            override = self.on_uninstall() if self.on_uninstall else {}
            if override:
                return self.process_result(**override)
            if not self.app_installed:
                return self.process_result(
                    stderr=b"app not installed",
                    returncode=1,
                )
            self.app_installed = False
            return self.process_result()
        self.fail(f"unexpected simulator command: {argv}")

    @staticmethod
    def process_result(
        *,
        stdout=b"",
        stderr=b"",
        returncode=0,
        timed_out=False,
        output_limit_exceeded=False,
    ):
        return {
            "returncode": returncode,
            "stdout": stdout,
            "stderr": stderr,
            "timed_out": timed_out,
            "output_limit_exceeded": output_limit_exceeded,
            "duration_ms": 1,
        }

    def container_path(self, kind):
        return (
            self.root
            / "Library"
            / "Developer"
            / "CoreSimulator"
            / "Devices"
            / native.IOS_DEVICE_UDID
            / "data"
            / "Containers"
            / "Data"
            / "Application"
            / f"fixture-{kind}"
        )

    @staticmethod
    def png_payload(*, width, height):
        def chunk(name, data):
            return (
                len(data).to_bytes(4, "big")
                + name
                + data
                + (binascii.crc32(name + data) & 0xFFFFFFFF).to_bytes(4, "big")
            )

        rows = bytearray()
        for y in range(height):
            rows.append(0)
            for x in range(width):
                if 80 <= x < 240 and 160 <= y < 320:
                    rows.extend((255, 255, 255, 255))
                else:
                    rows.extend((13, 61, 140, 255))
        header = (
            width.to_bytes(4, "big")
            + height.to_bytes(4, "big")
            + bytes((8, 6, 0, 0, 0))
        )
        return (
            b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", header)
            + chunk(b"IDAT", zlib.compress(bytes(rows)))
            + chunk(b"IEND", b"")
        )

    def runtime_patches(self):
        stack = contextlib.ExitStack()
        stack.enter_context(
            mock.patch.object(native, "_xcode_path", return_value=Path(self.tool_path))
        )
        stack.enter_context(
            mock.patch.object(
                native,
                "_file_sha256",
                return_value=(729, self.tool_hash),
            )
        )
        stack.enter_context(
            mock.patch.object(
                native,
                "_xcode_identity",
                return_value={
                    "name": "Xcode 30.2",
                    "build": "TEST-B",
                    "developer_dir": str(self.developer),
                },
            )
        )
        stack.enter_context(
            mock.patch.object(
                native,
                "_capture_process",
                side_effect=self.capture,
            )
        )
        stack.enter_context(
            mock.patch.object(
                native,
                "_ios_simulator_data_container_root",
                return_value=self.container_path("data").parent.resolve(),
            )
        )
        stack.enter_context(
            mock.patch.multiple(
                native,
                IOS_UI_MARKER_ATTEMPTS=5,
                IOS_UI_MARKER_INTERVAL_SECONDS=0.01,
            )
        )
        return stack

    def exchange(self, job_id="ios-lifecycle", timeout=5):
        self.align_job(job_id)
        grant = self.public_path(job_id) / native.GRANT_NAME
        with self.runtime_patches():
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(
                    native.serve_job,
                    self.task,
                    job_id,
                    exchange_timeout=timeout,
                    poll_seconds=0.01,
                )
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline and not grant.is_file():
                    if future.done():
                        return future.result(), None
                    time.sleep(0.01)
                self.assertTrue(grant.is_file(), "controller did not publish a grant")
                receipt = native.request_job(
                    self.task,
                    job_id,
                    grant_timeout=timeout,
                    receipt_timeout=timeout,
                )
                served = future.result(timeout=timeout)
        return served, receipt

    def serve_direct(self, job_id, timeout=1):
        self.align_job(job_id)
        with self.runtime_patches():
            return native.serve_job(
                self.task,
                job_id,
                exchange_timeout=timeout,
                poll_seconds=0.01,
            )

    def release_allowed(self, job_id="ios-lifecycle"):
        self.assertEqual(
            self.task.data["native_job"]["job_id"],
            job_id,
        )
        with self.runtime_patches():
            return native.native_job_release_allowed(
                self.task,
                "ios-reservation-1",
                1,
            )

    def commands(self, verb):
        return [item["argv"] for item in self.calls if item["argv"][1:2] == [verb]]

    def test_exact_shutdown_boot_ready_and_safe_cleanup(self):
        served, received = self.exchange()

        self.assertEqual(served["status"], "PASS", served)
        self.assertEqual(received, served)
        self.assertEqual(len(self.commands("boot")), 1)
        self.assertEqual(len(self.commands("shutdown")), 1)
        self.assertEqual(
            self.commands("boot")[0],
            [self.tool_path, "boot", native.IOS_DEVICE_UDID],
        )
        self.assertEqual(
            self.commands("shutdown")[0],
            [self.tool_path, "shutdown", native.IOS_DEVICE_UDID],
        )
        self.assertEqual(
            self.commands("bootstatus")[0],
            [self.tool_path, "bootstatus", native.IOS_DEVICE_UDID],
        )
        self.assertEqual(self.commands("install"), [])
        self.assertEqual(self.commands("launch"), [])
        self.assertEqual(self.commands("uninstall"), [])
        oracle = served["tests"][0]["oracle"]
        self.assertTrue(oracle["readiness_proven"])
        self.assertTrue(oracle["safe_shutdown_proven"])
        self.assertFalse(oracle["cleanup_pending"])
        self.assertEqual(oracle["name"], "ios_simulator_lifecycle")
        self.assertNotIn("ui_smoke", oracle)
        manifest = served["tests"][0]["manifest"]
        self.assertEqual(manifest["recipe"], native.IOS_SIMULATOR_RECIPE)
        self.assertEqual(
            manifest["lifecycle_commands"],
            native._ios_lifecycle_commands(self.tool_path),
        )
        self.assertIsNone(manifest["fixture"])
        self.assertNotIn("ui_smoke", manifest)
        self.assertEqual(
            manifest["ios_simulator"]["udid"],
            native.IOS_DEVICE_UDID,
        )
        self.assertEqual(
            manifest["ios_simulator"]["runtime_identifier"],
            native.IOS_RUNTIME_IDENTIFIER,
        )
        self.assertEqual(
            manifest["environment"]["DEVELOPER_DIR"],
            str(self.developer),
        )
        proof_path = (
            self.private_path("ios-lifecycle")
            / native.IOS_LIFECYCLE_PROOF
        )
        self.assertTrue(proof_path.is_file())
        proof = json.loads(proof_path.read_text(encoding="utf-8"))
        self.assertTrue(proof["boot_issued"])
        self.assertEqual(proof["preexisting_state"], "Shutdown")
        self.assertTrue(proof["safe_shutdown_proven"])
        self.assertNotIn("ui_smoke", proof)
        self.assertEqual(
            served["tests"][0]["artifact"]["sha256"],
            hashlib.sha256(proof_path.read_bytes()).hexdigest(),
        )

    def test_legacy_lifecycle_manifest_journal_and_oracle_shape_is_unchanged(self):
        served, _received = self.exchange("legacy-shape")

        self.assertEqual(served["status"], "PASS", served)
        test = served["tests"][0]
        self.assertEqual(
            set(test["manifest"]),
            {
                "test_id",
                "recipe",
                "oracle",
                "command_argv",
                "timeout_seconds",
                "output_cap_bytes",
                "environment_policy",
                "tool",
                "fixture",
                "environment",
                "ios_simulator",
                "lifecycle_commands",
                "xcode",
            },
        )
        self.assertEqual(
            set(test["oracle"]),
            {
                "name",
                "status",
                "target",
                "preexisting_state",
                "boot_effect",
                "readiness_proven",
                "final_state",
                "cleanup_requested",
                "safe_shutdown_proven",
                "cleanup_pending",
                "authorization_phases",
                "steps",
            },
        )
        proof = json.loads(
            (
                self.private_path("legacy-shape")
                / native.IOS_LIFECYCLE_PROOF
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(
            set(proof),
            {
                "schema_version",
                "kind",
                "scope",
                "recipe",
                "target",
                "commands",
                "environment",
                "phase",
                "started_at",
                "updated_at",
                "preexisting_state",
                "boot_issued",
                "boot_effect",
                "readiness_proven",
                "cleanup_requested",
                "cleanup_pending",
                "safe_shutdown_proven",
                "steps",
                "final_state",
                "failure",
                "oracle",
                "generated_at",
            },
        )

    def test_ui_smoke_recipe_runs_owned_app_and_complete_cleanup(self):
        self.select_task(native.IOS_UI_SMOKE_RECIPE, "ui-smoke")
        served, received = self.exchange("ui-smoke")

        self.assertEqual(served["status"], "PASS", served)
        self.assertEqual(received, served)
        self.assertEqual(len(self.commands("boot")), 1)
        self.assertEqual(len(self.commands("shutdown")), 1)
        self.assertEqual(len(self.commands("install")), 1)
        self.assertEqual(len(self.commands("launch")), 1)
        self.assertEqual(len(self.commands("uninstall")), 1)
        boot_index = next(
            index
            for index, call in enumerate(self.calls)
            if call["argv"][1:2] == ["boot"]
        )
        ready_index = next(
            index
            for index, call in enumerate(self.calls)
            if call["argv"][1:2] == ["bootstatus"]
        )
        absence_index = next(
            index
            for index, call in enumerate(self.calls)
            if call["argv"][1:2] == ["get_app_container"]
        )
        install_index = next(
            index
            for index, call in enumerate(self.calls)
            if call["argv"][1:2] == ["install"]
        )
        self.assertLess(boot_index, ready_index)
        self.assertLess(ready_index, absence_index)
        self.assertLess(absence_index, install_index)
        self.assertEqual(self.calls[absence_index]["device_state"], "Booted")
        self.assertEqual(
            self.commands("launch")[0],
            [
                self.tool_path,
                "launch",
                "--terminate-running-process",
                native.IOS_DEVICE_UDID,
                native.IOS_UI_BUNDLE_ID,
            ],
        )
        self.assertFalse(self.app_installed)
        oracle = served["tests"][0]["oracle"]
        self.assertEqual(oracle["name"], native.IOS_UI_SMOKE_ORACLE)
        self.assertFalse(oracle["xctest"])
        self.assertTrue(oracle["visible_marker_proven"])
        self.assertTrue(oracle["screenshot_proven"])
        self.assertTrue(oracle["app_uninstall_proven"])
        self.assertTrue(oracle["safe_shutdown_proven"])
        self.assertFalse(oracle["app_cleanup_pending"])
        self.assertTrue(self.release_allowed("ui-smoke"))
        self.assertIn(native.IOS_UI_SMOKE_RECIPE, oracle["operation_protocol"])
        build_argv = next(
            item["argv"]
            for item in self.calls
            if item["argv"][:4]
            == ["/usr/bin/xcrun", "--sdk", "iphonesimulator", "swiftc"]
        )
        self.assertIn("-parse-as-library", build_argv)
        self.assertEqual(
            build_argv[build_argv.index("-target") + 1],
            native.IOS_UI_TARGET,
        )
        self.assertEqual(
            build_argv[build_argv.index("-framework") + 1],
            "UIKit",
        )
        manifest = served["tests"][0]["manifest"]
        self.assertEqual(manifest["recipe"], native.IOS_UI_SMOKE_RECIPE)
        self.assertEqual(manifest["oracle"], native.IOS_UI_SMOKE_ORACLE)
        self.assertEqual(
            manifest["fixture"]["sha256"],
            hashlib.sha256(native.IOS_UI_SOURCE).hexdigest(),
        )
        proof = json.loads(
            (
                self.private_path("ui-smoke")
                / native.IOS_LIFECYCLE_PROOF
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(
            proof["ui_smoke"]["marker"]["marker"],
            native.IOS_UI_MARKER_TEXT,
        )
        self.assertGreaterEqual(proof["ui_smoke"]["screenshot"]["width"], 200)

    def test_preexisting_booted_session_is_never_stopped_or_booted(self):
        self.device_state = "Booted"
        served, _received = self.exchange("preexisting")

        self.assertEqual(served["status"], "FAIL")
        self.assertEqual(self.commands("boot"), [])
        self.assertEqual(self.commands("shutdown"), [])
        oracle = served["tests"][0]["oracle"]
        self.assertEqual(oracle["preexisting_state"], "Booted")
        self.assertFalse(oracle["cleanup_requested"])
        self.assertFalse(oracle["cleanup_pending"])
        self.assertIn("IOS_PREEXISTING_BOOTED_SESSION", oracle["error"])

    def test_preexisting_same_bundle_is_preserved_after_owned_boot(self):
        self.select_task(native.IOS_UI_SMOKE_RECIPE, "preexisting-app")
        self.app_installed = True
        marker = (
            self.container_path("data")
            / "Documents"
            / "user-owned-data.txt"
        )
        marker.parent.mkdir(parents=True)
        marker.write_text("preserve", encoding="utf-8")

        served, _received = self.exchange("preexisting-app")

        self.assertEqual(served["status"], "FAIL")
        self.assertEqual(len(self.commands("boot")), 1)
        self.assertEqual(self.commands("install"), [])
        self.assertEqual(self.commands("launch"), [])
        self.assertEqual(self.commands("uninstall"), [])
        self.assertEqual(len(self.commands("shutdown")), 1)
        app_probe = next(
            call
            for call in self.calls
            if call["argv"][1:2] == ["get_app_container"]
        )
        self.assertEqual(app_probe["device_state"], "Booted")
        self.assertEqual(marker.read_text(encoding="utf-8"), "preserve")
        self.assertIn(
            "IOS_UI_SAMPLE_ALREADY_INSTALLED",
            served["tests"][0]["oracle"]["error"],
        )
        self.assertTrue(served["tests"][0]["oracle"]["safe_shutdown_proven"])
        self.assertTrue(self.release_allowed("preexisting-app"))

    def test_container_state_or_service_failure_is_unknown_and_still_cleans_up(self):
        self.select_task(native.IOS_UI_SMOKE_RECIPE, "container-service")
        self.on_app_container = lambda: {
            "returncode": 1,
            "stderr": b"CoreSimulator service not found",
        }

        served, _received = self.exchange("container-service")

        self.assertEqual(served["status"], "FAIL")
        self.assertEqual(len(self.commands("boot")), 1)
        self.assertEqual(len(self.commands("shutdown")), 1)
        self.assertEqual(self.commands("install"), [])
        self.assertEqual(self.commands("launch"), [])
        self.assertEqual(self.commands("uninstall"), [])
        self.assertIn(
            "IOS_UI_CONTAINER_SERVICE_UNKNOWN",
            served["tests"][0]["oracle"]["error"],
        )
        self.assertTrue(served["tests"][0]["oracle"]["safe_shutdown_proven"])
        self.assertTrue(self.release_allowed("container-service"))

    def test_container_lookup_state_error_is_not_treated_as_bundle_absence(self):
        self.select_task(native.IOS_UI_SMOKE_RECIPE, "container-state")
        self.on_app_container = lambda: {
            "returncode": 1,
            "stderr": b"405 Unable to lookup in current state: Shutdown",
        }

        served, _received = self.exchange("container-state")

        self.assertEqual(served["status"], "FAIL")
        self.assertEqual(self.commands("install"), [])
        self.assertIn(
            "IOS_UI_CONTAINER_STATE_UNKNOWN",
            served["tests"][0]["oracle"]["error"],
        )
        self.assertTrue(served["tests"][0]["oracle"]["safe_shutdown_proven"])
        self.assertTrue(self.release_allowed("container-state"))

    def test_missing_exclusive_claim_fails_before_any_simulator_probe(self):
        document = json.loads(self.admission_path().read_text(encoding="utf-8"))
        reservation = document["reservations"]["ios-reservation-1"]
        reservation["resource_claims"].pop(native.IOS_SIMULATOR_CLAIM, None)
        self.admission_path().write_text(json.dumps(document), encoding="utf-8")

        with self.assertRaisesRegex(
            native.NativeJobError,
            "approved EXCLUSIVE claim",
        ):
            self.serve_direct("ios-lifecycle")
        self.assertEqual(self.calls, [])

    def test_live_fixture_uses_existing_lab_claim_not_audit_lock(self):
        self.assertEqual(
            self.task.data["lab_environment"],
            native.IOS_LAB_ENVIRONMENT,
        )
        self.assertEqual(
            self.task.data["resource_claims"],
            {native.IOS_SIMULATOR_CLAIM: "EXCLUSIVE"},
        )
        self.assertNotIn(
            "audit:v2:closure:ios-exact-native",
            self.task.data["resource_claims"],
        )
        document = json.loads(self.admission_path().read_text(encoding="utf-8"))
        task_record = document["tasks"][self.task_id]
        reservation = document["reservations"]["ios-reservation-1"]
        self.assertEqual(task_record["project_id"], self.task.project_id)
        self.assertEqual(task_record["attempt"], 1)
        self.assertEqual(
            task_record["packet_sha256"],
            packet_digest(self.task.data),
        )
        self.assertEqual(
            reservation["lab_environment"],
            native.IOS_LAB_ENVIRONMENT,
        )
        self.assertEqual(reservation["task_id"], self.task_id)
        self.assertEqual(reservation["project_id"], self.task.project_id)
        self.assertEqual(reservation["attempt"], 1)
        self.assertTrue(reservation["owner"])
        self.assertEqual(
            reservation["resource_claims"],
            {native.IOS_SIMULATOR_CLAIM: "EXCLUSIVE"},
        )

    def test_wrong_boss_actor_fails_before_any_simulator_probe(self):
        self.binding = {
            **self.binding,
            "project_id": "other-project",
        }
        sys.modules["devroom_boss"].BossRegistry.current = self.binding
        with self.assertRaisesRegex(
            native.NativeJobError,
            "does not match",
        ):
            self.serve_direct("ios-lifecycle")
        self.assertEqual(self.calls, [])

    def test_gate_change_after_preflight_prevents_boot(self):
        changed = False
        self.align_job("gate-change")

        def list_then_change(command, **kwargs):
            nonlocal changed
            result = self.capture(command, **kwargs)
            if not changed:
                changed = True
                document = json.loads(
                    self.admission_path().read_text(encoding="utf-8")
                )
                document["reservations"]["ios-reservation-1"][
                    "resource_claims"
                ][native.IOS_SIMULATOR_CLAIM] = "SHARED"
                self.admission_path().write_text(
                    json.dumps(document),
                    encoding="utf-8",
                )
            return result

        grant = self.public_path("gate-change") / native.GRANT_NAME
        with self.runtime_patches():
            with mock.patch.object(
                native,
                "_capture_process",
                side_effect=list_then_change,
            ):
                with ThreadPoolExecutor(max_workers=1) as pool:
                    future = pool.submit(
                        native.serve_job,
                        self.task,
                        "gate-change",
                        exchange_timeout=5,
                        poll_seconds=0.01,
                    )
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline and not grant.is_file():
                        time.sleep(0.01)
                    self.assertTrue(grant.is_file())
                    receipt = native.request_job(
                        self.task,
                        "gate-change",
                        grant_timeout=5,
                        receipt_timeout=5,
                    )
                    served = future.result(timeout=5)

        self.assertEqual(receipt, served)
        self.assertEqual(served["status"], "FAIL")
        self.assertEqual(self.commands("boot"), [])
        self.assertEqual(self.commands("shutdown"), [])
        self.assertIn(
            "admission gate changed",
            served["tests"][0]["oracle"]["error"],
        )

    def test_ambiguous_boot_is_reconciled_without_replay(self):
        self.on_boot = lambda: {"returncode": 1, "stderr": b"boot rpc ended"}
        served, _received = self.exchange("ambiguous-boot")

        self.assertEqual(served["status"], "PASS", served)
        self.assertEqual(len(self.commands("boot")), 1)
        oracle = served["tests"][0]["oracle"]
        self.assertEqual(oracle["boot_effect"], "CONFIRMED")
        self.assertTrue(oracle["safe_shutdown_proven"])
        boot_step = next(step for step in oracle["steps"] if step["name"] == "boot")
        self.assertEqual(boot_step["exit_code"], 1)

    def test_boot_timeout_is_reconciled_not_replayed_and_cleanup_is_proven(self):
        self.on_boot = lambda: {"timed_out": True}
        served, _received = self.exchange("boot-timeout")

        self.assertEqual(served["status"], "PASS", served)
        self.assertEqual(len(self.commands("boot")), 1)
        oracle = served["tests"][0]["oracle"]
        self.assertEqual(oracle["boot_effect"], "CONFIRMED")
        self.assertTrue(oracle["safe_shutdown_proven"])
        boot_step = next(step for step in oracle["steps"] if step["name"] == "boot")
        self.assertTrue(boot_step["timed_out"])

    def test_interrupt_after_boot_effect_still_attempts_safe_shutdown(self):
        def interrupt_boot():
            raise KeyboardInterrupt

        self.on_boot = interrupt_boot
        served, _received = self.exchange("interrupt")

        self.assertEqual(served["status"], "FAIL")
        self.assertEqual(len(self.commands("boot")), 1)
        self.assertEqual(len(self.commands("shutdown")), 1)
        oracle = served["tests"][0]["oracle"]
        self.assertTrue(oracle["safe_shutdown_proven"])
        self.assertFalse(oracle["cleanup_pending"])
        self.assertIn("IOS_SIMULATOR_INTERRUPTED", oracle["error"])

    def test_unproven_shutdown_stays_cleanup_pending(self):
        def failed_shutdown():
            self.device_state = "Booted"
            return {
                "returncode": 1,
                "stderr": b"shutdown failed",
            }

        self.on_shutdown = failed_shutdown
        served, _received = self.exchange("cleanup-pending")

        self.assertEqual(served["status"], "FAIL")
        self.assertEqual(len(self.commands("shutdown")), 1)
        oracle = served["tests"][0]["oracle"]
        self.assertTrue(oracle["cleanup_pending"])
        self.assertFalse(oracle["safe_shutdown_proven"])
        self.assertEqual(oracle["final_state"], "Booted")
        proof = json.loads(
            (
                self.private_path("cleanup-pending")
                / native.IOS_LIFECYCLE_PROOF
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(proof["phase"], "FAILED")
        self.assertTrue(proof["cleanup_pending"])

    def test_unproven_target_uninstall_refuses_release_but_still_shuts_down(self):
        self.select_task(native.IOS_UI_SMOKE_RECIPE, "uninstall-pending")
        self.on_uninstall = lambda: {
            "returncode": 1,
            "stderr": b"uninstall failed",
        }
        served, _received = self.exchange("uninstall-pending")

        self.assertEqual(served["status"], "FAIL")
        self.assertEqual(len(self.commands("uninstall")), 1)
        self.assertEqual(len(self.commands("shutdown")), 1)
        self.assertTrue(self.app_installed)
        oracle = served["tests"][0]["oracle"]
        self.assertFalse(oracle["app_uninstall_proven"])
        self.assertTrue(oracle["app_cleanup_pending"])
        self.assertTrue(oracle["safe_shutdown_proven"])
        self.assertFalse(self.release_allowed("uninstall-pending"))

    def test_successful_job_releases_only_after_fresh_shutdown_proof(self):
        served, _received = self.exchange("release-clean")
        self.assertEqual(served["status"], "PASS", served)
        self.assertTrue(self.release_allowed("release-clean"))

        fence_path = (
            self.private_path("release-clean")
            / native.IOS_RELEASE_FENCE
        )
        fence = json.loads(fence_path.read_text(encoding="utf-8"))
        self.assertEqual(fence["basis"], "CLEAN_SHUTDOWN_PROVEN")
        self.assertEqual(fence["observed_state"], "Shutdown")
        self.assertEqual(fence["reservation_id"], "ios-reservation-1")
        self.assertEqual(fence["reservation_attempt"], 1)
        self.assertTrue(self.release_allowed("release-clean"))
        self.assertEqual(len(self.commands("boot")), 1)

    def test_release_refuses_when_fresh_shutdown_proof_changed(self):
        served, _received = self.exchange("release-changed-power")
        self.assertEqual(served["status"], "PASS", served)
        self.device_state = "Booted"

        self.assertFalse(self.release_allowed("release-changed-power"))
        self.assertFalse(
            (
                self.private_path("release-changed-power")
                / native.IOS_RELEASE_FENCE
            ).exists()
        )

    def test_tampered_uismoke_screenshot_refuses_verification_and_release(self):
        self.select_task(native.IOS_UI_SMOKE_RECIPE, "screenshot-tamper")
        served, _received = self.exchange("screenshot-tamper")
        self.assertEqual(served["status"], "PASS", served)
        screenshot = (
            self.private_path("screenshot-tamper")
            / native.IOS_UI_SCREENSHOT_NAME
        )
        screenshot.write_bytes(b"tampered")

        with self.assertRaisesRegex(
            native.NativeJobError,
            "screenshot integrity",
        ):
            native.verify_public_receipt(self.task, "screenshot-tamper")
        self.assertFalse(self.release_allowed("screenshot-tamper"))

    def test_release_rechecks_gate_after_fresh_state_probe(self):
        served, _received = self.exchange("release-gate-change")
        self.assertEqual(served["status"], "PASS", served)
        changed = False

        def list_then_change(command, **kwargs):
            nonlocal changed
            result = self.capture(command, **kwargs)
            if not changed:
                changed = True
                document = json.loads(
                    self.admission_path().read_text(encoding="utf-8")
                )
                document["reservations"]["ios-reservation-1"][
                    "resource_claims"
                ][native.IOS_SIMULATOR_CLAIM] = "SHARED"
                self.admission_path().write_text(
                    json.dumps(document),
                    encoding="utf-8",
                )
            return result

        with self.runtime_patches():
            with mock.patch.object(
                native,
                "_capture_process",
                side_effect=list_then_change,
            ):
                allowed = native.native_job_release_allowed(
                    self.task,
                    "ios-reservation-1",
                    1,
                )

        self.assertFalse(allowed)
        self.assertFalse(
            (
                self.private_path("release-gate-change")
                / native.IOS_RELEASE_FENCE
            ).exists()
        )

    def test_preexisting_booted_noop_can_release_without_power_action(self):
        self.device_state = "Booted"
        served, _received = self.exchange("release-preexisting")
        self.assertEqual(served["status"], "FAIL")

        self.assertTrue(self.release_allowed("release-preexisting"))
        fence = json.loads(
            (
                self.private_path("release-preexisting")
                / native.IOS_RELEASE_FENCE
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(fence["basis"], "NO_POWER_PROVEN")
        self.assertEqual(fence["observed_state"], "Booted")
        self.assertEqual(self.commands("boot"), [])
        self.assertEqual(self.commands("shutdown"), [])

    def test_failed_ui_noop_receipt_without_power_remains_releasable(self):
        self.select_task(native.IOS_UI_SMOKE_RECIPE, "release-ui-noop")
        self.device_state = "Booted"
        served, _received = self.exchange("release-ui-noop")

        self.assertEqual(served["status"], "FAIL")
        self.assertEqual(self.commands("get_app_container"), [])
        self.assertEqual(self.commands("boot"), [])
        self.assertEqual(self.commands("shutdown"), [])
        self.assertTrue(self.release_allowed("release-ui-noop"))
        fence = json.loads(
            (
                self.private_path("release-ui-noop")
                / native.IOS_RELEASE_FENCE
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(fence["basis"], "NO_POWER_PROVEN")
        self.assertEqual(fence["observed_state"], "Booted")

    def test_cleanup_pending_refuses_release(self):
        def failed_shutdown():
            self.device_state = "Booted"
            return {"returncode": 1}

        self.on_shutdown = failed_shutdown
        served, _received = self.exchange("release-pending")
        self.assertEqual(served["status"], "FAIL")

        self.assertFalse(self.release_allowed("release-pending"))
        self.assertFalse(
            (
                self.private_path("release-pending")
                / native.IOS_RELEASE_FENCE
            ).exists()
        )

    def test_unknown_execution_without_journal_refuses_release(self):
        private = self.private_path("release-unknown")
        private.mkdir(parents=True)
        (private / native.EXECUTION_PRIVATE).write_text(
            json.dumps(
                {
                    "scope": {
                        "task_id": self.task_id,
                        "project_id": self.task.project_id,
                        "attempt": 1,
                        "job_id": "release-unknown",
                    }
                }
            ),
            encoding="utf-8",
        )

        self.align_job("release-unknown")
        self.assertFalse(self.release_allowed("release-unknown"))
        self.assertFalse((private / native.IOS_RELEASE_FENCE).exists())

    def test_changed_owner_project_or_packet_refuses_release(self):
        served, _received = self.exchange("release-changed-owner")
        self.assertEqual(served["status"], "PASS", served)
        document = json.loads(self.admission_path().read_text(encoding="utf-8"))
        document["reservations"]["ios-reservation-1"]["project_id"] = "other"
        self.admission_path().write_text(json.dumps(document), encoding="utf-8")

        self.assertFalse(self.release_allowed("release-changed-owner"))
        self.assertFalse(
            (
                self.private_path("release-changed-owner")
                / native.IOS_RELEASE_FENCE
            ).exists()
        )

    def test_changed_packet_digest_refuses_release(self):
        served, _received = self.exchange("release-changed-packet")
        self.assertEqual(served["status"], "PASS", served)
        self.task.data["release_probe"] = "packet changed"

        self.assertFalse(self.release_allowed("release-changed-packet"))
        self.assertFalse(
            (
                self.private_path("release-changed-packet")
                / native.IOS_RELEASE_FENCE
            ).exists()
        )

    def test_delayed_native_service_is_fenced_before_grant_can_execute(self):
        self.align_job("release-delayed")
        grant = self.public_path("release-delayed") / native.GRANT_NAME
        with self.runtime_patches():
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(
                    native.serve_job,
                    self.task,
                    "release-delayed",
                    exchange_timeout=5,
                    poll_seconds=0.01,
                )
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline and not grant.is_file():
                    time.sleep(0.01)
                self.assertTrue(grant.is_file())
                self.assertTrue(
                    native.native_job_release_allowed(
                        self.task,
                        "ios-reservation-1",
                        1,
                    )
                )
                receipt = native.request_job(
                    self.task,
                    "release-delayed",
                    grant_timeout=5,
                    receipt_timeout=5,
                )
                served = future.result(timeout=5)

        self.assertEqual(served, receipt)
        self.assertEqual(served["status"], "BLOCKED")
        self.assertIn("NATIVE_RELEASE_FENCED", served["error"])
        self.assertEqual(self.commands("boot"), [])
        self.assertEqual(self.commands("shutdown"), [])
        fence = json.loads(
            (
                self.private_path("release-delayed")
                / native.IOS_RELEASE_FENCE
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(fence["basis"], "FENCED_UNEXECUTED")

    def test_read_only_recipe_set_is_preserved(self):
        self.assertEqual(
            {
                "macos-arch-v1",
                "macos-sysctl-arm64-v1",
                "macos-coresimulator-runtimes-v1",
                "macos-sourcekit-lsp-v1",
            },
            set(native.RECIPES) - set(native.IOS_NATIVE_LIFECYCLE_RECIPES),
        )
        self.assertEqual(
            {
                "macos-ios-xcuitest-ipad-landscape-v1",
                "macos-ios-xcuitest-ipad-landscape-v2",
                "macos-ios-xcuitest-ipad-tap-v1",
                "macos-ios-xcuitest-iphone-landscape-v1",
                "macos-ios-xcuitest-iphone-landscape-v2",
                "macos-ios-xcuitest-iphone-tap-v1",
            },
            set(native.IOS_XCUITEST_LIFECYCLE_RECIPES),
        )

    def test_caller_cannot_supply_device_or_command(self):
        self.task.data["native_job"]["udid"] = "CALLER-SUPPLIED"
        with self.assertRaisesRegex(native.NativeJobError, "unsupported"):
            self.serve_direct("caller-fields")
        self.assertEqual(self.calls, [])

    def test_release_refuses_ambiguous_simulator_recipes(self):
        task = self.make_task()
        task.data["native_job"].pop("recipe")
        task.data["native_job"]["tests"] = [
            {"recipe": native.IOS_SIMULATOR_RECIPE},
            {"recipe": native.IOS_UI_SMOKE_RECIPE},
        ]
        with self.assertRaisesRegex(
            native.NativeJobError,
            "exactly one simulator route",
        ):
            native._native_job_id_for_release(task)

    def test_manifest_rejects_wrong_runtime_or_tool_identity(self):
        recipe = native.RECIPES[native.IOS_SIMULATOR_RECIPE]
        ui_recipe = native.RECIPES[native.IOS_UI_SMOKE_RECIPE]
        work_dir = self.private_path("manifest") / "work"
        work_dir.mkdir(parents=True)
        with self.runtime_patches():
            legacy_manifest = native._manifest(
                recipe,
                work_dir,
            )
            ui_manifest = native._manifest(
                ui_recipe,
                work_dir,
            )
        self.assertEqual(
            legacy_manifest["ios_simulator"]["tool_sha256"],
            self.tool_hash,
        )
        self.assertEqual(
            legacy_manifest["lifecycle_commands"],
            native._ios_lifecycle_commands(self.tool_path),
        )
        self.assertIsNone(legacy_manifest["fixture"])
        self.assertNotIn("ui_smoke", legacy_manifest)
        self.assertEqual(
            ui_manifest["lifecycle_commands"],
            native._ios_ui_smoke_commands(self.tool_path, work_dir),
        )
        self.assertEqual(
            ui_manifest["ui_smoke"],
            native._ios_ui_sample_contract(work_dir),
        )
        self.assertEqual(
            ui_manifest["fixture"]["sha256"],
            hashlib.sha256(native.IOS_UI_SOURCE).hexdigest(),
        )
        with self.runtime_patches():
            spec = [{"recipe": recipe.recipe_id}]
            granted = native._build_manifests(spec, native.RECIPES, work_dir)
            with mock.patch.object(native, "_file_sha256", return_value=(729, "b" * 64)):
                with self.assertRaisesRegex(native.NativeJobError, "identity changed"):
                    native._verify_manifests(spec, granted, native.RECIPES, work_dir)

    def test_release_fails_after_switching_xcode(self):
        served, _ = self.exchange()
        self.assertEqual(served["status"], "PASS")
        with self.runtime_patches():
            changed = {**native._xcode_identity.return_value, "build": "DIFFERENT"}
            with mock.patch.object(native, "_xcode_identity", return_value=changed):
                self.assertFalse(native.native_job_release_allowed(self.task, "ios-reservation-1", 1))


if __name__ == "__main__":
    unittest.main()
