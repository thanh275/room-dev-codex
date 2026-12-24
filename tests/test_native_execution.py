from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import binascii
import contextlib
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
from types import ModuleType
import unittest
from unittest import mock
import zlib


STAGING_DIR = Path(__file__).resolve().parent
SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
if not SCRIPTS.is_dir():
    SCRIPTS = Path(__file__).resolve().parents[4] / "scripts"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(STAGING_DIR))

import devroom_mobile_fixture as mobile
import devroom_native_execution as native
import devroom_vm_job as vm_job


def packet_digest(packet):
    return hashlib.sha256(
        json.dumps(packet, sort_keys=True).encode("utf-8")
    ).hexdigest()


def command_output(argv):
    try:
        result = subprocess.run(
            list(argv),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"error": type(error).__name__}
    return {
        "status": result.returncode,
        "stdout": result.stdout.strip()[:4000],
        "stderr": result.stderr.strip()[:4000],
    }


class NativeExecutionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="native-service-")
        self.root = Path(self.temp.name)
        self.task_id = "NATIVE-TEST"
        self.task_dir = self.root / "tasks" / self.task_id
        self.task_dir.mkdir(parents=True)
        self.checkpoint = str(self.root / "PROJECTS" / "project-native" / "checkpoint.json")
        self.task = self.make_task()
        self.binding = {
            "boss_id": "boss-test",
            "project_id": "project-native",
            "thread_id": "thread-test",
            "generation": 1,
            "status": "ACTIVE",
            "workspace": str(self.root),
            "checkpoint": self.checkpoint,
        }
        self._old_boss_module = sys.modules.get("devroom_boss")
        fake_boss = ModuleType("devroom_boss")
        fake_boss.thread_identity = lambda _root: "thread-test"

        class FakeRegistry:
            current = self.binding

            def __init__(self, _root):
                pass

            def binding(self, thread_id):
                return self.current if thread_id == "thread-test" else None

            def lock(self, _name, *, exclusive):
                return contextlib.nullcontext()

        fake_boss.BossRegistry = FakeRegistry
        self.fake_registry = FakeRegistry
        sys.modules["devroom_boss"] = fake_boss
        self.write_admission()

    def tearDown(self):
        if self._old_boss_module is None:
            sys.modules.pop("devroom_boss", None)
        else:
            sys.modules["devroom_boss"] = self._old_boss_module
        self.temp.cleanup()

    @staticmethod
    def make_png():
        width = 200
        height = 200
        rows = bytearray()
        for y in range(height):
            rows.append(0)
            for x in range(width):
                rows.extend((x % 256, y % 256, (x + y) % 256))

        def chunk(kind, payload):
            return (
                len(payload).to_bytes(4, "big")
                + kind
                + payload
                + (binascii.crc32(kind + payload) & 0xFFFFFFFF).to_bytes(4, "big")
            )

        header = (
            width.to_bytes(4, "big")
            + height.to_bytes(4, "big")
            + bytes((8, 2, 0, 0, 0))
        )
        return (
            b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", header)
            + chunk(b"IDAT", zlib.compress(bytes(rows), level=1))
            + chunk(b"IEND", b"")
        )

    def make_task(self, recipe="macos-arch-v1", job_id="arch", **extra):
        native_job = {
            "protocol": native.PROTOCOL,
            "recipe": recipe,
            "job_id": job_id,
            **extra,
        }
        packet = {
            "schema_version": 1,
            "task_id": self.task_id,
            "project_id": "project-native",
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
            "cleanup": [],
            "worker": {"model": "deepseek-flash", "credential_slot": 1},
            "provider": "deepseek",
            "resource_requirements": {},
            "acceptance": [
                {
                    "id": "NATIVE",
                    "command_argv": [sys.executable, "-c", "raise SystemExit(0)"],
                }
            ],
            "native_job": native_job,
        }
        return SimpleNamespace(
            data=packet,
            root=self.root,
            task_id=self.task_id,
            project_id="project-native",
            attempt=1,
            cwd=self.root,
            task_dir=self.task_dir,
            output_dirs=[self.task_dir],
            dependencies=[],
        )

    def write_admission(
        self,
        *,
        reservation_state="launched",
        reservation_attempt=1,
        project_id="project-native",
    ):
        digest = packet_digest(self.task.data)
        runtime = self.root / "tasks" / "runtime"
        runtime.mkdir(parents=True, exist_ok=True)
        reservation_id = "reservation-1"
        document = {
            "schema_version": 1,
            "sequence": 1,
            "queue_cursor": 0,
            "key_cursor": "test-key",
            "order": [self.task_id],
            "tasks": {
                self.task_id: {
                    "task_id": self.task_id,
                    "project_id": project_id,
                    "attempt": self.task.attempt,
                    "cwd": str(self.root),
                    "worktree": str(self.root),
                    "dependencies": [],
                    "shared_resources": [],
                    "resource_claims": {},
                    "lab_claims": {},
                    "lab_request": None,
                    "lab_environment": None,
                    "packet_sha256": digest,
                    "accepted": False,
                    "registered_at": "2026-12-10T00:00:00Z",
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
                    "state": reservation_state,
                    "task_id": self.task_id,
                    "project_id": project_id,
                    "attempt": reservation_attempt,
                    "owner": "controller-test",
                    "resource_claims": {},
                }
            },
            "key_mapping": {},
            "key_cooldowns": {},
            "project_requests": {},
            "project_grants": {},
            "lab_handoffs": {},
            "lab_handoff_history": [],
        }
        (runtime / "admission.json").write_text(
            json.dumps(document),
            encoding="utf-8",
        )

    @staticmethod
    def recipe(
        name,
        command,
        *,
        oracle="arch_matches_running_python",
        timeout=5,
        cap=64 * 1024,
        fixture_name=None,
        fixture_bytes=b"",
    ):
        return native.Recipe(
            recipe_id=name,
            executable=command[0],
            arguments=tuple(command[1:]),
            oracle=oracle,
            timeout_seconds=timeout,
            output_cap_bytes=cap,
            fixture_name=fixture_name,
            fixture_bytes=fixture_bytes,
        )

    def job_path(self, job_id):
        return self.task_dir / "native-job" / "attempt-1" / job_id

    def serve(self, task, job_id, *, recipes=None, **kwargs):
        registry = {**native.RECIPES, **(recipes or {})}
        with mock.patch.object(native, "RECIPES", registry):
            return native.serve_job(task, job_id, **kwargs)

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

    def exchange(
        self,
        *,
        task=None,
        job_id="exchange",
        recipes=None,
        timeout=5,
    ):
        task = task or self.task
        grant = (
            task.task_dir
            / "native-job"
            / f"attempt-{task.attempt}"
            / job_id
            / native.GRANT_NAME
        )
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(
                self.serve,
                task,
                job_id,
                recipes=recipes,
                exchange_timeout=timeout,
                poll_seconds=0.01,
            )
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline and not grant.is_file():
                if future.done():
                    return future.result(), None
                time.sleep(0.01)
            if not grant.is_file():
                raise AssertionError("controller did not publish a native grant")
            receipt = native.request_job(
                task,
                job_id,
                recipes=recipes,
                grant_timeout=timeout,
                receipt_timeout=timeout,
            )
            served = future.result(timeout=timeout)
        return served, receipt

    def test_direct_native_execution_route_is_removed(self):
        with self.assertRaisesRegex(native.NativeJobError, "DIRECT_NATIVE"):
            native.run_job(self.task, "arch")

    def test_worker_request_does_not_create_private_runtime(self):
        with self.assertRaises((native.NativeJobError, vm_job.JobError)):
            native.request_job(self.task, "missing", grant_timeout=0.1)
        self.assertFalse(self.private_path("missing").exists())

    def test_positive_request_serve_replay_and_private_logs(self):
        script = (
            "from pathlib import Path; import platform; "
            "p=Path('counter'); "
            "p.write_text(str(int(p.read_text())+1) if p.exists() else '1'); "
            "print(platform.machine())"
        )
        recipe = self.recipe("fixture-once", (sys.executable, "-c", script))
        task = self.make_task(recipe="fixture-once", job_id="once")
        self.task = task
        self.write_admission()
        served, received = self.exchange(
            task=task,
            job_id="once",
            recipes={"fixture-once": recipe},
        )

        self.assertEqual(served["status"], "PASS", served)
        self.assertEqual(received, served)
        self.assertEqual(received["tests"][0]["log_authority"], "private-controller")
        self.assertIn(
            "arm64",
            received["tests"][0]["logs"]["stdout"]["excerpt"],
        )
        self.assertNotIn(
            str(self.private_path("once")),
            json.dumps(received),
        )
        counter = self.private_path("once") / "work" / "counter"
        self.assertEqual(counter.read_text(), "1")
        self.assertEqual(served["scope"]["task_id"], self.task_id)
        self.assertEqual(served["scope"]["attempt"], 1)
        private = self.private_path("once")
        self.assertTrue((private / native.TERMINAL_PRIVATE).is_file())
        self.assertTrue((private / "test-1.stdout.log").is_file())
        self.assertEqual(
            native.verify_public_receipt(task, "once"),
            served,
        )
        self.assertEqual(
            native.request_job(task, "once", recipes={"fixture-once": recipe}),
            served,
        )
        replayed = self.serve(
            task,
            "once",
            recipes={"fixture-once": recipe},
            exchange_timeout=0.5,
        )
        self.assertEqual(replayed, served)
        self.assertEqual(counter.read_text(), "1")

    def test_forged_public_receipt_is_rejected_and_controller_repairs(self):
        recipe = self.recipe(
            "fixture-forge",
            (sys.executable, "-c", "import platform; print(platform.machine())"),
        )
        task = self.make_task(recipe="fixture-forge", job_id="forge")
        self.task = task
        self.write_admission()
        served, _ = self.exchange(
            task=task,
            job_id="forge",
            recipes={"fixture-forge": recipe},
        )
        public_receipt = self.job_path("forge") / native.RECEIPT_NAME
        forged = json.loads(json.dumps(served))
        forged["status"] = "PASS"
        forged["tests"][0]["oracle"] = {"name": "forged", "status": "PASS"}
        public_receipt.write_text(json.dumps(forged), encoding="utf-8")
        with self.assertRaisesRegex(native.NativeJobError, "private journal"):
            native.verify_public_receipt(task, "forge")

        repaired = self.serve(
            task,
            "forge",
            recipes={"fixture-forge": recipe},
            exchange_timeout=0.5,
        )
        self.assertEqual(repaired, served, repaired)
        self.assertEqual(native.verify_public_receipt(task, "forge"), served)

    def test_private_log_tamper_is_rejected(self):
        recipe = self.recipe(
            "fixture-private-tamper",
            (sys.executable, "-c", "import platform; print(platform.machine())"),
        )
        task = self.make_task(recipe="fixture-private-tamper", job_id="private-tamper")
        self.task = task
        self.write_admission()
        self.exchange(
            task=task,
            job_id="private-tamper",
            recipes={"fixture-private-tamper": recipe},
        )
        log = self.private_path("private-tamper") / "test-1.stdout.log"
        log.write_text("tampered", encoding="utf-8")
        with self.assertRaisesRegex(native.NativeJobError, "private log integrity"):
            native.verify_public_receipt(task, "private-tamper")

    def test_terminal_replay_refuses_changed_generation(self):
        recipe = self.recipe(
            "fixture-generation",
            (sys.executable, "-c", "import platform; print(platform.machine())"),
        )
        task = self.make_task(recipe="fixture-generation", job_id="generation")
        self.task = task
        self.write_admission()
        self.exchange(
            task=task,
            job_id="generation",
            recipes={"fixture-generation": recipe},
        )
        self.fake_registry.current = dict(self.binding, generation=2)
        with self.assertRaisesRegex(native.NativeJobError, "fresh authorization"):
            self.serve(
                task,
                "generation",
                recipes={"fixture-generation": recipe},
                exchange_timeout=0.5,
            )

    def test_terminal_replay_refuses_changed_reservation(self):
        recipe = self.recipe(
            "fixture-reservation",
            (sys.executable, "-c", "import platform; print(platform.machine())"),
        )
        task = self.make_task(recipe="fixture-reservation", job_id="reservation")
        self.task = task
        self.write_admission()
        self.exchange(
            task=task,
            job_id="reservation",
            recipes={"fixture-reservation": recipe},
        )
        admission_path = self.root / "tasks" / "runtime" / "admission.json"
        document = json.loads(admission_path.read_text(encoding="utf-8"))
        document["reservations"]["reservation-2"] = document["reservations"].pop(
            "reservation-1"
        )
        document["reservations"]["reservation-2"]["reservation_id"] = "reservation-2"
        admission_path.write_text(json.dumps(document), encoding="utf-8")
        with self.assertRaisesRegex(native.NativeJobError, "fresh authorization"):
            self.serve(
                task,
                "reservation",
                recipes={"fixture-reservation": recipe},
                exchange_timeout=0.5,
            )

    def test_worker_first_request_waits_for_public_grant_without_creating_it(self):
        recipe = self.recipe(
            "fixture-first",
            (sys.executable, "-c", "import platform; print(platform.machine())"),
        )
        task = self.make_task(recipe="fixture-first", job_id="first")
        self.task = task
        self.write_admission()
        registry = {**native.RECIPES, "fixture-first": recipe}
        public_job = self.job_path("first")
        with mock.patch.object(native, "RECIPES", registry):
            with ThreadPoolExecutor(max_workers=2) as pool:
                request_future = pool.submit(
                    native.request_job,
                    task,
                    "first",
                    recipes={"fixture-first": recipe},
                    grant_timeout=2,
                    receipt_timeout=2,
                )
                time.sleep(0.1)
                self.assertFalse(public_job.exists())
                serve_future = pool.submit(
                    native.serve_job,
                    task,
                    "first",
                    exchange_timeout=2,
                    poll_seconds=0.01,
                )
                served = serve_future.result(timeout=3)
                received = request_future.result(timeout=3)
        self.assertEqual(received, served)
        self.assertEqual(served["status"], "PASS")

    def test_public_receipt_excerpt_is_bounded_and_sanitized(self):
        script = (
            "import platform, sys; "
            "print(platform.machine()); "
            "print('API_KEY=fixture-secret TOKEN: fixture-token', file=sys.stderr)"
        )
        recipe = self.recipe("fixture-excerpt", (sys.executable, "-c", script))
        task = self.make_task(recipe="fixture-excerpt", job_id="excerpt")
        self.task = task
        self.write_admission()
        served, received = self.exchange(
            task=task,
            job_id="excerpt",
            recipes={"fixture-excerpt": recipe},
        )
        self.assertEqual(served["status"], "PASS")
        stderr = received["tests"][0]["logs"]["stderr"]
        self.assertIn("[REDACTED]", stderr["excerpt"])
        self.assertNotIn("fixture-secret", stderr["excerpt"])
        self.assertNotIn("fixture-token", stderr["excerpt"])
        self.assertLessEqual(len(stderr["excerpt"]), 1200)
        private_stderr = (
            self.private_path("excerpt") / stderr["file"]
        ).read_text(encoding="utf-8")
        self.assertIn("fixture-secret", private_stderr)

    def test_tenant_attempt_paused_and_expiry_are_fail_closed(self):
        wrong_binding = dict(self.binding, project_id="other-project")
        self.fake_registry.current = wrong_binding
        with self.assertRaisesRegex(native.NativeJobError, "(authorize|does not match)"):
            self.serve(self.task, "arch")

        paused = dict(self.binding, status="PAUSED")
        self.fake_registry.current = paused
        with self.assertRaisesRegex(native.NativeJobError, "(authorize|does not match)"):
            self.serve(self.task, "arch")

        self.fake_registry.current = self.binding
        self.write_admission(reservation_attempt=2)
        with self.assertRaisesRegex(native.NativeJobError, "launched reservation"):
            self.serve(self.task, "arch")

        expired = self.make_task(expires_at="2000-01-01T00:00:00Z")
        self.task = expired
        self.write_admission()
        with self.assertRaisesRegex(native.NativeJobError, "expired"):
            self.serve(expired, "arch")

    def test_current_boss_thread_binding_is_required(self):
        fake = ModuleType("devroom_boss")
        fake.thread_identity = lambda _root: "thread-test"

        class Registry:
            def __init__(self, _root):
                pass

            def binding(self, thread_id):
                return self_binding if thread_id == "thread-test" else None

            def lock(self, _name, *, exclusive):
                return contextlib.nullcontext()

        fake.BossRegistry = Registry
        self_binding = dict(self.binding)
        with mock.patch.dict(sys.modules, {"devroom_boss": fake}):
            self.assertEqual(
                native._current_boss_binding(self.task)["project_id"],
                "project-native",
            )
            self_binding = dict(self.binding, project_id="other-project")
            with self.assertRaisesRegex(native.NativeJobError, "does not match"):
                native._current_boss_binding(self.task)

    def test_mismatched_or_multiple_public_submission_is_blocked(self):
        task = self.make_task(recipe="macos-arch-v1", job_id="multiple")
        self.task = task
        self.write_admission()
        public = self.job_path("multiple")
        public.mkdir(parents=True)
        (public / native.REQUEST_NAME).write_text("{}\n", encoding="utf-8")
        receipt = self.serve(
            task,
            "multiple",
            exchange_timeout=1,
            poll_seconds=0.01,
        )
        self.assertEqual(receipt["status"], "BLOCKED")
        self.assertIn("does not exactly match", receipt["error"])

    def test_symlink_public_job_path_is_rejected(self):
        task = self.make_task(recipe="macos-arch-v1", job_id="symlink")
        self.task = task
        self.write_admission()
        outside = self.root / "outside"
        outside.mkdir()
        (self.task_dir / "native-job").symlink_to(outside, target_is_directory=True)
        with self.assertRaises((native.NativeJobError, vm_job.JobError)):
            self.serve(
                task,
                "symlink",
                exchange_timeout=0.2,
            )
        self.assertEqual(list(outside.iterdir()), [])

    def test_manifest_limits_and_caller_fields(self):
        four = self.make_task()
        four.data["native_job"].pop("recipe")
        four.data["native_job"]["tests"] = [
            {"recipe": "macos-arch-v1"} for _ in range(5)
        ]
        self.task = four
        self.write_admission()
        with self.assertRaisesRegex(native.NativeJobError, "1 to 4"):
            self.serve(four, "arch")

        caller = self.make_task()
        caller.data["native_job"]["argv"] = ["/bin/sh", "-c", "true"]
        self.task = caller
        self.write_admission()
        with self.assertRaisesRegex(native.NativeJobError, "unsupported"):
            self.serve(caller, "arch")

    def test_ios_xcuitest_registry_pins_exact_targets_and_products(self):
        pin = mobile.load_product_pin()
        self.assertEqual(len(pin.files), 56)
        self.assertEqual(pin.tree_sha256, mobile.IOS_PRODUCTS_TREE_SHA256)
        self.assertEqual(
            pin.bundle_ids,
            (mobile.FIXTURE_BUNDLE_ID, mobile.RUNNER_BUNDLE_ID),
        )
        self.assertEqual(len(mobile.IOS_XCUITEST_RECIPES), 6)
        self.assertTrue(
            all(
                recipe_id in native.RECIPES
                for recipe_id in mobile.IOS_XCUITEST_RECIPES
            )
        )
        self.assertEqual(
            mobile.IOS_IPAD_TARGET.udid,
            "00000005-1234-4ABC-8000-000000000005",
        )
        self.assertEqual(
            mobile.IOS_IPHONE_TARGET.udid,
            "00000004-1234-4ABC-8000-000000000004",
        )

    def test_xcuitest_route_requires_exact_qa_role(self):
        recipe_id = "macos-ios-xcuitest-ipad-tap-v1"
        task = self.make_task(
            recipe=recipe_id,
            job_id="ios-role",
        )
        task.data["role"] = "builder"
        scope = {"packet_sha256": native._packet_sha256(task.data)}
        with self.assertRaisesRegex(native.NativeJobError, "exact QA role"):
            native._assert_ios_simulator_gate(
                task,
                "ios-role",
                scope,
                recipe_id,
            )

    def install_test_xcode(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        developer = folder / "Xcode Other.app" / "Contents" / "Developer"
        tools = developer / "usr" / "bin"
        tools.mkdir(parents=True)
        for name in ("simctl", "xcodebuild", "xcresulttool"):
            (tools / name).write_bytes(("local test binary " + name).encode())
            (tools / name).chmod(0o700)
        identity = {"name": "Xcode 24.9", "build": "TEST-X", "developer_dir": str(developer)}
        self.enterContext(mock.patch.object(native, "_xcode_identity", return_value=identity))
        self.enterContext(mock.patch.object(
            native, "_xcode_path", side_effect=lambda name, *args: tools / name
        ))
        return tools

    def test_ios_xcuitest_fixed_command_and_manifest(self):
        tools = self.install_test_xcode()
        recipe = mobile.IOS_XCUITEST_RECIPES[
            "macos-ios-xcuitest-iphone-tap-v1"
        ]
        pin = mobile.load_product_pin()
        with tempfile.TemporaryDirectory(prefix="xcuitest-result-") as temp:
            result_path = Path(temp) / "tap.xcresult"
            command = mobile.xcodebuild_argv(
                recipe,
                pin,
                result_path,
                executable=str(tools / "xcodebuild"),
            )
        self.assertEqual(
            command,
            (
                str(tools / "xcodebuild"),
                "test-without-building",
                "-xctestrun",
                str(pin.xctestrun_path),
                "-destination",
                "platform=iOS Simulator,id=00000004-1234-4ABC-8000-000000000004",
                "-parallel-testing-enabled",
                "NO",
                "-maximum-concurrent-test-simulator-destinations",
                "1",
                "-only-testing:DevRoomXCTestFixtureUITests/FixtureUITests/testTapMarkerAndScreenshot",
                "-resultBundlePath",
                str(result_path),
            ),
        )
        with self.assertRaisesRegex(mobile.MobileFixtureError, "absolute"):
            mobile.xcodebuild_argv(
                recipe,
                pin,
                Path("relative.xcresult"),
                executable=str(tools / "xcodebuild"),
            )
        proof = {
            "tree_sha256": pin.tree_sha256,
            "file_manifest_sha256": mobile.IOS_PRODUCTS_PIN_SHA256,
            "file_count": len(pin.files),
            "bytes": sum(item.bytes for item in pin.files),
        }
        with mock.patch.object(
            mobile,
            "verify_product_tree",
            return_value=proof,
        ):
            manifest = native._manifest(
                native.RECIPES[recipe.recipe_id],
                self.root,
            )
        self.assertEqual(manifest["oracle"], native.IOS_XCUITEST_ORACLE)
        self.assertEqual(
            manifest["ios_simulator"]["udid"],
            mobile.IOS_IPHONE_TARGET.udid,
        )
        self.assertEqual(
            manifest["xctest_fixture"]["case"],
            mobile.TAP_CASE,
        )
        self.assertEqual(
            manifest["tool"]["sha256"],
            hashlib.sha256((tools / "xcodebuild").read_bytes()).hexdigest(),
        )
        self.assertEqual(
            manifest["xctest_fixture"]["simctl"]["sha256"],
            hashlib.sha256((tools / "simctl").read_bytes()).hexdigest(),
        )
        self.assertEqual(
            manifest["xctest_fixture"]["xcresulttool"]["sha256"],
            hashlib.sha256((tools / "xcresulttool").read_bytes()).hexdigest(),
        )
        for command, tool in (
            ("xcodebuild", "xcodebuild"),
            ("xcresult_attachments", "xcresulttool"),
            ("xcresult_tests", "xcresulttool"),
            ("probe", "simctl"),
        ):
            self.assertEqual(manifest["lifecycle_commands"][command][0], str(tools / tool))
        specification = {
            "recipe": recipe.recipe_id,
            "fixture_sha256": pin.tree_sha256,
        }
        with mock.patch.object(
            mobile,
            "verify_product_tree",
            return_value=proof,
        ):
            built = native._build_manifests(
                [specification],
                native.RECIPES,
                self.root,
            )
            scope = {
                "task_id": self.task_id,
                "project_id": "project-native",
                "attempt": 1,
                "job_id": "xcuitest",
            }
            native._validate_ios_grant_manifest(
                {
                    "schema_version": native.SCHEMA_VERSION,
                    "kind": "devroom-native-job-grant",
                    "protocol": native.PROTOCOL,
                    "scope": scope,
                    "manifests": built,
                },
                scope,
                self.root,
                recipe.recipe_id,
            )
            for name in ("xcodebuild", "simctl", "xcresulttool"):
                with self.subTest(changed=name):
                    tool = tools / name
                    original = tool.read_bytes()
                    tool.write_bytes(b"changed")
                    with self.assertRaisesRegex(native.NativeJobError, "identity changed"):
                        native._verify_manifests([specification], built, native.RECIPES, self.root)
                    tool.write_bytes(original)
        self.assertEqual(
            built[0]["fixture"]["sha256"],
            mobile.IOS_PRODUCTS_TREE_SHA256,
        )

    def test_xcresult_test_case_oracle_requires_exact_case_and_device(self):
        recipe = mobile.IOS_XCUITEST_RECIPES[
            "macos-ios-xcuitest-ipad-tap-v1"
        ]
        document = {
            "devices": [{"deviceId": recipe.target.udid}],
            "testNodes": [
                {
                    "nodeType": "UI test bundle",
                    "name": mobile.TEST_BUNDLE,
                    "children": [
                        {
                            "nodeType": "Test Case",
                            "name": f"{recipe.case}()",
                            "result": "Passed",
                            "nodeIdentifier": f"{mobile.TEST_CLASS}/{recipe.case}()",
                        }
                    ],
                }
            ],
        }
        proof = native._xcresult_test_oracle(
            json.dumps(document).encode("utf-8"),
            recipe,
        )
        self.assertEqual(proof["status"], "PASS")
        self.assertEqual(proof["device_id"], recipe.target.udid)
        document["devices"][0]["deviceId"] = "00000000-0000-0000-0000-000000000000"
        with self.assertRaisesRegex(native.NativeJobError, "different simulator"):
            native._xcresult_test_oracle(
                json.dumps(document).encode("utf-8"),
                recipe,
            )

    def test_xcresult_screenshot_attachment_is_pinned_and_valid_png(self):
        recipe = mobile.IOS_XCUITEST_RECIPES[
            "macos-ios-xcuitest-iphone-landscape-v1"
        ]
        png = self.make_png()
        with tempfile.TemporaryDirectory(prefix="xcresult-attachments-") as temp:
            root = Path(temp)
            (root / "shot.png").write_bytes(png)
            (root / "manifest.json").write_text(
                json.dumps(
                    [
                        {
                            "testIdentifier": f"{mobile.TEST_CLASS}/{recipe.case}()",
                            "attachments": [
                                {
                                    "exportedFileName": "shot.png",
                                    "deviceId": recipe.target.udid,
                                }
                            ],
                        }
                    ]
                ),
                encoding="utf-8",
            )
            proof = native._xcresult_screenshot_oracle(root, recipe)
        self.assertEqual(proof["status"], "PASS")
        self.assertEqual(proof["sha256"], hashlib.sha256(png).hexdigest())

    def test_xcuitest_lifecycle_has_separate_oracles_and_cleanup(self):
        self.install_test_xcode()
        task = self.make_task(
            recipe="macos-ios-xcuitest-iphone-tap-v1",
            job_id="xcuitest-lifecycle",
        )
        self.task = task
        recipe = native.RECIPES[task.data["native_job"]["recipe"]]
        pin = mobile.load_product_pin()
        product_proof = {
            "fixture_root": str(pin.root),
            "tree_sha256": pin.tree_sha256,
            "file_manifest_sha256": mobile.IOS_PRODUCTS_PIN_SHA256,
            "file_count": len(pin.files),
            "bytes": sum(item.bytes for item in pin.files),
            "fixture_bundle_id": pin.fixture_bundle_id,
            "runner_bundle_id": pin.runner_bundle_id,
            "xctestrun": mobile.XCTESTRUN_NAME,
            "xctestrun_sha256": mobile.XCTESTRUN_SHA256,
        }
        png = self.make_png()
        state = {"booted": False}

        def capture(argv, **_kwargs):
            argv = tuple(argv)
            text = "\0".join(argv)
            if "list" in argv and "devices" in argv:
                value = "Booted" if state["booted"] else "Shutdown"
                payload = {
                    "devices": {
                        mobile.IOS_IPHONE_TARGET.runtime_identifier: [
                            {
                                "udid": mobile.IOS_IPHONE_TARGET.udid,
                                "name": mobile.IOS_IPHONE_TARGET.device_name,
                                "state": value,
                                "isAvailable": True,
                            }
                        ]
                    }
                }
                return {
                    "returncode": 0,
                    "stdout": json.dumps(payload).encode("utf-8"),
                    "stderr": b"",
                    "timed_out": False,
                    "output_limit_exceeded": False,
                    "duration_ms": 1,
                }
            if len(argv) > 1 and argv[1] == "boot":
                state["booted"] = True
            elif len(argv) > 1 and argv[1] == "shutdown":
                state["booted"] = False
            elif "get_app_container" in argv:
                return {
                    "returncode": 1,
                    "stdout": b"",
                    "stderr": b"No such file or directory",
                    "timed_out": False,
                    "output_limit_exceeded": False,
                    "duration_ms": 1,
                }
            elif "test-without-building" in argv:
                result_path = Path(argv[argv.index("-resultBundlePath") + 1])
                result_path.mkdir()
                (result_path / "Data").write_bytes(b"result")
            elif "test-results" in argv:
                case_identifier = recipe.recipe_id
                document = {
                    "devices": [{"deviceId": mobile.IOS_IPHONE_TARGET.udid}],
                    "testNodes": [
                        {
                            "nodeType": "Test Case",
                            "name": mobile.TAP_CASE,
                            "result": "Passed",
                            "nodeIdentifier": f"{mobile.TEST_CLASS}/{mobile.TAP_CASE}()",
                        }
                    ],
                }
                return {
                    "returncode": 0,
                    "stdout": json.dumps(document).encode("utf-8"),
                    "stderr": case_identifier.encode("utf-8"),
                    "timed_out": False,
                    "output_limit_exceeded": False,
                    "duration_ms": 1,
                }
            elif "attachments" in argv:
                output_path = Path(argv[argv.index("--output-path") + 1])
                output_path.mkdir()
                (output_path / "shot.png").write_bytes(png)
                (output_path / "manifest.json").write_text(
                    json.dumps(
                        [
                            {
                                "testIdentifier": f"{mobile.TEST_CLASS}/{mobile.TAP_CASE}()",
                                "attachments": [
                                    {
                                        "exportedFileName": "shot.png",
                                        "deviceId": mobile.IOS_IPHONE_TARGET.udid,
                                    }
                                ],
                            }
                        ]
                    ),
                    encoding="utf-8",
                )
            return {
                "returncode": 0,
                "stdout": b"",
                "stderr": text.encode("utf-8"),
                "timed_out": False,
                "output_limit_exceeded": False,
                "duration_ms": 1,
            }

        with (
            mock.patch.object(
                mobile,
                "verify_product_tree",
                return_value=product_proof,
            ),
            mock.patch.object(
                native,
                "_capture_process",
                side_effect=capture,
            ),
            native._private_lock(task, "xcuitest-lifecycle") as private,
        ):
            work_dir = native._private_work_dir(task, "xcuitest-lifecycle")
            manifest = native._manifest(recipe, work_dir)
            scope = native._job_scope(
                task,
                native._packet_sha256(task.data),
                "xcuitest-lifecycle",
                "reservation-1",
                "admission",
                "binding",
            )
            result, oracle, artifact = native._execute_ios_simulator_lifecycle(
                task=task,
                job_id="xcuitest-lifecycle",
                scope=scope,
                recipe=recipe,
                manifest=manifest,
                fixture_path=None,
                private=private,
                work_dir=work_dir,
                popen_factory=subprocess.Popen,
                authorize_gate=lambda _phase: None,
            )
            self.assertEqual(
                native._manifest(recipe, work_dir),
                manifest,
            )
        self.assertEqual(oracle["status"], "PASS", oracle)
        self.assertTrue(oracle["xctest"])
        self.assertEqual(
            set(oracle["oracles"]),
            {"result_bundle", "test_case", "screenshot"},
        )
        self.assertTrue(
            all(item["status"] == "PASS" for item in oracle["oracles"].values())
        )
        self.assertTrue(oracle["fixture_uninstall_proven"])
        self.assertTrue(oracle["runner_uninstall_proven"])
        self.assertTrue(oracle["safe_shutdown_proven"])
        self.assertEqual(result["returncode"], 0)
        self.assertEqual(artifact["name"], native.IOS_LIFECYCLE_PROOF)

    def test_release_state_fences_ambiguous_active_targets(self):
        self.assertFalse(
            native._ios_release_state_allowed("FENCED_UNEXECUTED", "Booted")
        )
        self.assertTrue(
            native._ios_release_state_allowed("NO_POWER_PROVEN", "Booted")
        )
        self.assertFalse(
            native._ios_release_state_allowed(
                "CLEAN_SHUTDOWN_PROVEN",
                "Booted",
            )
        )
        self.assertTrue(
            native._ios_release_state_allowed(
                "CLEAN_SHUTDOWN_PROVEN",
                "Shutdown",
            )
        )

    def test_four_fixed_tests_execute_in_one_job(self):
        recipes = {
            f"fixture-{index}": self.recipe(
                f"fixture-{index}",
                (sys.executable, "-c", "import platform; print(platform.machine())"),
            )
            for index in range(1, 5)
        }
        task = self.make_task(job_id="four")
        task.data["native_job"].pop("recipe")
        task.data["native_job"]["tests"] = [
            {"recipe": recipe_id} for recipe_id in recipes
        ]
        self.task = task
        self.write_admission()
        served, received = self.exchange(
            task=task,
            job_id="four",
            recipes=recipes,
        )
        self.assertEqual(served["status"], "PASS", served)
        self.assertEqual(received, served)
        self.assertEqual(len(served["tests"]), 4)
        self.assertTrue(all(item["status"] == "PASS" for item in served["tests"]))

    def test_output_cap_and_timeout_publish_terminal_receipts(self):
        large = self.recipe(
            "fixture-large",
            (sys.executable, "-c", "print('x'*200000)"),
            cap=1024,
        )
        large_task = self.make_task(recipe="fixture-large", job_id="large")
        self.task = large_task
        self.write_admission()
        served, received = self.exchange(
            task=large_task,
            job_id="large",
            recipes={"fixture-large": large},
        )
        self.assertEqual(served["status"], "FAIL")
        self.assertTrue(received["tests"][0]["output_limit_exceeded"])

        timeout = self.recipe(
            "fixture-timeout",
            (sys.executable, "-c", "import time; time.sleep(2)"),
            timeout=0.1,
        )
        timeout_task = self.make_task(recipe="fixture-timeout", job_id="timeout")
        self.task = timeout_task
        self.write_admission()
        served, _ = self.exchange(
            task=timeout_task,
            job_id="timeout",
            recipes={"fixture-timeout": timeout},
        )
        self.assertEqual(served["status"], "FAIL")
        self.assertTrue(served["tests"][0]["timed_out"])

    def test_sourcekit_fake_jsonrpc_fixture_through_service(self):
        response_script = r"""
import json
import sys
import time

messages = [
    {"jsonrpc": "2.0", "id": 1, "result": {"capabilities": {"documentSymbolProvider": True}}},
    {"jsonrpc": "2.0", "id": 2, "result": [{"name": "Fixture", "kind": 23}]},
    {"jsonrpc": "2.0", "id": 3, "result": None},
]
for message in messages:
    body = json.dumps(message, separators=(",", ":")).encode()
    sys.stdout.buffer.write(f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
sys.stdout.buffer.flush()
time.sleep(0.2)
"""
        recipe = self.recipe(
            "macos-sourcekit-lsp-v1",
            (sys.executable, "-c", response_script),
            oracle="sourcekit_lsp_jsonrpc_fixture",
            fixture_name="Fixture.swift",
            fixture_bytes=native.SWIFT_FIXTURE,
        )
        task = self.make_task(recipe="macos-sourcekit-lsp-v1", job_id="lsp")
        self.task = task
        self.write_admission()
        served, _ = self.exchange(
            task=task,
            job_id="lsp",
            recipes={"macos-sourcekit-lsp-v1": recipe},
        )
        self.assertEqual(served["status"], "PASS", served)
        self.assertTrue(served["tests"][0]["oracle"]["document_symbol_fixture"])
        self.assertEqual(
            served["tests"][0]["artifact"]["sha256"],
            hashlib.sha256(native.SWIFT_FIXTURE).hexdigest(),
        )

    def test_actual_controller_request_serve_arch(self):
        if platform.system() != "Darwin" or not Path("/usr/bin/arch").is_file():
            self.skipTest("macOS /usr/bin/arch is unavailable")
        task_path = self.task_dir / "task.json"
        task_path.write_text(json.dumps(self.task.data), encoding="utf-8")
        grant = self.job_path("arch") / native.GRANT_NAME
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(
                native.serve_controller_job,
                self.root,
                self.task_id,
                "arch",
                exchange_timeout=5,
            )
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and not grant.is_file():
                if future.done():
                    self.fail(future.result())
                time.sleep(0.01)
            receipt = native.request_controller_job(
                self.root,
                self.task_id,
                "arch",
                grant_timeout=5,
                receipt_timeout=5,
            )
            served = future.result(timeout=5)
        self.assertEqual(receipt, served)
        self.assertEqual(served["status"], "PASS", served)
        self.assertEqual(served["tests"][0]["oracle"]["observed"], platform.machine())
        self.assertEqual(
            native.verify_public_receipt(self.task, "arch")["status"],
            "PASS",
        )

    def test_actual_macos_registered_recipe_diagnostics(self):
        if os.environ.get("DEVROOM_NATIVE_DIAGNOSTICS") != "1":
            self.skipTest("set DEVROOM_NATIVE_DIAGNOSTICS=1 to run native diagnostics")
        if platform.system() != "Darwin":
            self.skipTest("macOS native recipes are unavailable")
        probes = {}
        for index, recipe_id in enumerate(
            (
                "macos-arch-v1",
                "macos-sysctl-arm64-v1",
                "macos-coresimulator-runtimes-v1",
                "macos-sourcekit-lsp-v1",
            ),
            start=1,
        ):
            token = f"probe-{index}"
            task = self.make_task(recipe=recipe_id, job_id=token)
            self.task = task
            self.write_admission()
            served, received = self.exchange(
                task=task,
                job_id=token,
                timeout=8,
            )
            verified = native.verify_public_receipt(task, token)
            test = served["tests"][0]
            probes[recipe_id] = {
                "status": served["status"],
                "received_status": received["status"],
                "controller_verified": verified == served,
                "scope": served["scope"],
                "grant_sha256": served["grant_sha256"],
                "request_sha256": served["request_sha256"],
                "manifest_sha256": served["manifest_sha256"],
                "exit_code": test["exit_code"],
                "signal": test["signal"],
                "timed_out": test["timed_out"],
                "output_limit_exceeded": test["output_limit_exceeded"],
                "manifest": test["manifest"],
                "oracle": test["oracle"],
                "logs": test["logs"],
                "artifact": test["artifact"],
            }
        summary = {
            "schema_version": 1,
            "kind": "devroom-native-served-real-probes",
            "protocol": native.PROTOCOL,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "python_version": platform.python_version(),
            "machine": platform.machine(),
            "platform_version": platform.mac_ver()[0],
            "xcode_developer_dir": command_output(("/usr/bin/xcode-select", "-p")),
            "probes": probes,
            "prior_failure_assessment": {
                "android_emulator_sigill": {
                    "directly_diagnosable": False,
                    "remaining": "exact emulator executable SHA, AVD image, hypervisor entitlement and ADB target",
                },
                "coresimulator_boot_permission": {
                    "directly_diagnosable": "partial",
                    "recipe": "macos-coresimulator-runtimes-v1",
                    "remaining": "inventory is exercised; boot still needs exact runtime/device target and TCC entitlement",
                },
                "electron_clean_profile_sigabrt": {
                    "directly_diagnosable": False,
                    "remaining": "exact synthetic Electron artifact, profile, argv and crash report",
                },
                "playwright_launch_blocked": {
                    "directly_diagnosable": False,
                    "remaining": "exact Playwright/browser executable SHA and launch trace",
                },
                "sourcekitd_invalid_service": {
                    "directly_diagnosable": "partial",
                    "recipe": "macos-sourcekit-lsp-v1",
                    "remaining": "exact sourcekit-lsp and Xcode are pinned; a valid result needs healthy sourcekitd",
                },
                "native_virtualization_and_postgres": {
                    "directly_diagnosable": "partial",
                    "recipe": "macos-sysctl-arm64-v1",
                    "remaining": "sysctl is exercised; PostgreSQL shmget/networking need exact engine profile and target",
                },
            },
        }
        evidence = os.environ.get("DEVROOM_NATIVE_DIAGNOSTICS_PATH")
        if evidence:
            path = Path(evidence)
            path.parent.mkdir(parents=True, exist_ok=True)
            temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
            temporary.write_text(
                json.dumps(summary, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            os.replace(temporary, path)


if __name__ == "__main__":
    unittest.main()
