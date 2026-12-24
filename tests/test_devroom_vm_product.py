from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
from pathlib import Path
import stat
import struct
import sys
import tempfile
import unittest
import zipfile


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
if SCRIPTS.is_dir():
    sys.path.insert(0, str(SCRIPTS))

import devroom_vm_job as vm
import devroom_vm_product as product


def pe_binary(architecture):
    machine = {"arm64": 0xAA64, "x64": 0x8664}[architecture]
    payload = bytearray(136)
    payload[:2] = b"MZ"
    struct.pack_into("<I", payload, 0x3C, 0x80)
    payload[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", payload, 0x84, machine)
    return bytes(payload)


def mach_binary(architecture):
    cpu = {"arm64": 0x0100000C, "x64": 0x01000007}[architecture]
    payload = bytearray(32)
    payload[:4] = b"\xcf\xfa\xed\xfe"
    struct.pack_into("<I", payload, 4, cpu)
    return bytes(payload)


class ProductManifestTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.recipe = product.PRODUCT_RECIPES["windows-electron-arm64"]
        self.expires = (datetime.now(timezone.utc) + timedelta(minutes=20)).isoformat()
        self.packet = {
            "task_id": "PRODUCT-QA",
            "project_id": "project-synthetic",
            "attempt": 1,
            "role": "qa",
            "provider": "deepseek",
            "lab": {"runner": vm.WINDOWS_UUID},
            "vm_job": {
                "protocol": product.VM_JOB_PROTOCOL,
                "recipe": self.recipe.recipe_id,
                "expires_at": self.expires,
                "outputs": ["product-summary.json", "capture.png"],
                "product_manifest": {
                    "schema_version": 1,
                    "recipe": {
                        "id": self.recipe.recipe_id,
                        "version": self.recipe.version,
                        "sha256": self.recipe.identity,
                    },
                    "artifact": {
                        "format": "zip",
                        "name": "pdx-product.zip",
                        "size": 1,
                        "sha256": "0" * 64,
                        "executable_member": "Product/electron.exe",
                    },
                    "caller": {
                        "task_id": "PRODUCT-QA",
                        "project_id": "project-synthetic",
                        "attempt": 1,
                        "role": "qa",
                        "reservation_id": "lease-product",
                        "vm_uuid": vm.WINDOWS_UUID,
                        "expires_at": self.expires,
                    },
                    "runtime": {
                        "profile_id": "profile-clean-1",
                        "workspace_id": "workspace-product-a1",
                        "isolation": "guest-profile",
                        "gui_session": "session-1",
                    },
                    "oracle": {
                        "kind": "synthetic",
                        "fixture_id": "fixture-login",
                        "backend_id": "backend-synthetic",
                        "approved": True,
                        "login_required": True,
                    },
                },
            },
        }
        self.lease = {
            "reservation_id": "lease-product",
            "task_id": "PRODUCT-QA",
            "project_id": "project-synthetic",
            "attempt": 1,
            "state": "launched",
            "resource_claims": {"lab:environment:utm-winlab": "EXCLUSIVE"},
        }

    def manifest(self):
        return self.packet["vm_job"]["product_manifest"]

    def archive(self, *, executable=None, extra=None, name="pdx-product.zip"):
        executable = executable or pe_binary("arm64")
        path = self.root / name
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("Product/electron.exe", executable)
            archive.writestr("resources/app.asar", b"synthetic-renderer")
            for member_name, payload in extra or ():
                archive.writestr(member_name, payload)
        payload = path.read_bytes()
        artifact = self.manifest()["artifact"]
        artifact.update(size=len(payload), sha256=hashlib.sha256(payload).hexdigest())
        return path

    def test_exact_144204917_limit_is_accepted_without_reading_product(self):
        self.assertEqual(product.MAX_ARTIFACT_BYTES, 144_204_917)
        self.manifest()["artifact"]["size"] = product.MAX_ARTIFACT_BYTES
        recipe, manifest = product.validate_product_packet(
            self.packet,
            expected_uuid=vm.WINDOWS_UUID,
            expected_env=vm.WINDOWS_ENV,
        )
        self.assertEqual(recipe.recipe_id, manifest["recipe"]["id"])
        self.manifest()["artifact"]["size"] += 1
        with self.assertRaisesRegex(product.ProductError, "PRODUCT_ARTIFACT_SIZE_LIMIT"):
            product.validate_product_packet(
                self.packet,
                expected_uuid=vm.WINDOWS_UUID,
                expected_env=vm.WINDOWS_ENV,
            )

    def test_capability_contract_is_framework_platform_and_session_bounded(self):
        expected = {
            "windows-electron-arm64": ("windows", "electron", "session-1"),
            "windows-qt-arm64": ("windows", "qt", "session-1"),
            "macos-electron-arm64": ("macos", "electron", "logged-in-lab-desktop"),
            "macos-qt-arm64": ("macos", "qt", "logged-in-lab-desktop"),
        }
        for recipe_id, (platform, framework, session) in expected.items():
            contract = product.product_capability_contract(recipe_id)
            self.assertEqual(contract["recipe"]["platform"], platform)
            self.assertEqual(contract["recipe"]["framework"], framework)
            self.assertEqual(contract["constraints"]["gui-session"], session)
            self.assertEqual(contract["capabilities"]["artifact-preflight"], "ENFORCED")
            for capability in (
                "artifact-transfer",
                "startup",
                "renderer",
                "gui-input",
                "screenshot",
                "synthetic-login",
                "e2e",
                "guest-cleanup",
            ):
                self.assertEqual(contract["capabilities"][capability], "NOT_CLAIMED")
            self.assertEqual(contract["constraints"]["caller-argv"], "rejected")
            self.assertEqual(contract["constraints"]["egress"], "not-evaluated")
            self.assertEqual(contract["constraints"]["app-trust"], "not-evaluated")

    def test_exact_routes_cannot_promote_unreviewed_capabilities(self):
        windows = product.exact_capability_contract("windows-qga-product-v1")
        self.assertEqual(windows["recipe"]["platform"], "windows")
        self.assertEqual(windows["recipe"]["framework"], "electron")
        self.assertEqual(windows["capabilities"]["artifact-transfer"], "EXACT_CASE_ONLY")
        self.assertEqual(windows["capabilities"]["startup"], "NOT_CLAIMED")
        self.assertEqual(windows["capabilities"]["renderer"], "NOT_CLAIMED")
        self.assertEqual(windows["capabilities"]["screenshot"], "NOT_CLAIMED")
        self.assertEqual(windows["capabilities"]["synthetic-login"], "NOT_CLAIMED")
        self.assertEqual(windows["capabilities"]["e2e"], "NOT_CLAIMED")

        macos = product.exact_capability_contract("macos-electron-r4d-ui-v1")
        self.assertEqual(macos["recipe"]["platform"], "macos")
        self.assertEqual(macos["recipe"]["framework"], "electron")
        self.assertEqual(macos["capabilities"]["startup"], "EXACT_CASE_ONLY")
        self.assertEqual(macos["capabilities"]["renderer"], "EXACT_CASE_ONLY")
        self.assertEqual(macos["capabilities"]["screenshot"], "EXACT_CASE_ONLY")
        self.assertEqual(macos["capabilities"]["gui-input"], "NOT_CLAIMED")
        self.assertEqual(macos["capabilities"]["synthetic-login"], "NOT_CLAIMED")
        self.assertEqual(macos["capabilities"]["e2e"], "NOT_CLAIMED")

        with self.assertRaisesRegex(
            product.ProductError, "UNSUPPORTED_PRODUCT_CAPABILITY_ROUTE"
        ):
            product.exact_capability_contract("caller-defined-route")

    def test_capability_query_is_separate_from_oracle_shape(self):
        contract = product.query_product_capability(self.packet)
        self.assertEqual(contract["route"], "product-manifest-preflight-v1")
        self.assertEqual(
            contract["capabilities"]["artifact-transfer"],
            "NOT_CLAIMED",
        )

    def startup_request(self, **overrides):
        value = {
            "schema_version": 1,
            "route": product.WINDOWS_STARTUP_ROUTE,
            "framework": "electron",
            "guest_executable": (
                "C:\\ProgramData\\PDX\\Products\\product-a\\electron.exe"
            ),
            "executable_sha256": "a" * 64,
            "artifact_revision": "revision-2026-12-11",
            "transport": {
                "kind": product.WINDOWS_STARTUP_TRANSPORT,
                "receipt_sha256": "b" * 64,
            },
            "reservation_id": "lease-product",
        }
        value.update(overrides)
        return value

    def test_windows_startup_approval_is_exact_and_command_free(self):
        approved = product.validate_windows_startup_request(
            self.packet,
            self.startup_request(),
        )
        self.assertEqual(approved["route"], product.WINDOWS_STARTUP_ROUTE)
        self.assertEqual(approved["recipe"], "windows-electron-arm64")
        self.assertEqual(approved["framework"], "electron")
        self.assertEqual(approved["runtime_isolation"], "guest-profile")
        self.assertEqual(approved["gui_session"], "session-1")
        self.assertEqual(approved["artifact"]["architecture"], "arm64")

        qt_recipe = product.PRODUCT_RECIPES["windows-qt-arm64"]
        qt_packet = deepcopy(self.packet)
        qt_packet["vm_job"]["recipe"] = qt_recipe.recipe_id
        qt_packet["vm_job"]["product_manifest"]["recipe"] = {
            "id": qt_recipe.recipe_id,
            "version": qt_recipe.version,
            "sha256": qt_recipe.identity,
        }
        qt_approved = product.validate_windows_startup_request(
            qt_packet,
            self.startup_request(framework="qt"),
        )
        self.assertEqual(qt_approved["recipe"], "windows-qt-arm64")
        self.assertEqual(qt_approved["framework"], "qt")
        contract = product.windows_startup_capability_contract(qt_recipe.recipe_id)
        self.assertEqual(contract["route"], product.WINDOWS_STARTUP_ROUTE)
        self.assertEqual(contract["recipe"]["framework"], "qt")
        self.assertEqual(contract["capabilities"]["startup"], "NOT_CLAIMED")
        self.assertEqual(
            contract["readiness"]["error"],
            "WINDOWS_PRODUCT_SESSION1_OBSERVER_REQUIRED",
        )

        cases = (
            (
                {"framework": "qt"},
                "WINDOWS_PRODUCT_FRAMEWORK_MISMATCH",
            ),
            (
                {"guest_executable": "C:\\ProgramData\\PDX\\Products\\product-a\\other.exe"},
                "WINDOWS_PRODUCT_EXECUTABLE_MISMATCH",
            ),
            (
                {"guest_executable": "C:\\ProgramData\\PDX\\Products\\..\\escape.exe"},
                "WINDOWS_PRODUCT_GUEST_EXECUTABLE_INVALID",
            ),
            (
                {"reservation_id": "other-lease"},
                "WINDOWS_PRODUCT_RESERVATION_MISMATCH",
            ),
            (
                {"transport": {"kind": "windows-qga-product-v1", "receipt_sha256": "b" * 64}},
                "WINDOWS_PRODUCT_TRANSPORT_NOT_APPROVED",
            ),
        )
        for replacement, expected in cases:
            with self.assertRaisesRegex(product.ProductError, expected):
                product.validate_windows_startup_request(
                    self.packet,
                    self.startup_request(**replacement),
                )

        with_argv = self.startup_request(argv=["electron.exe"])
        with self.assertRaisesRegex(
            product.ProductError,
            "WINDOWS_PRODUCT_STARTUP_REQUEST_SHAPE",
        ):
            product.validate_windows_startup_request(self.packet, with_argv)

    def test_caller_recipe_architecture_and_shape_are_exact(self):
        self.archive()
        product.validate_product_packet(
            self.packet,
            expected_uuid=vm.WINDOWS_UUID,
            expected_env=vm.WINDOWS_ENV,
        )
        changes = (
            ("recipe", {"sha256": "1" * 64}, "PRODUCT_RECIPE_SHA256_MISMATCH"),
            ("caller", {"project_id": "other"}, "PRODUCT_CALLER_MISMATCH"),
            ("runtime", {"gui_session": "session-0"}, "PRODUCT_GUI_SESSION_MISMATCH"),
            ("oracle", {"kind": "live"}, "APPROVED_SYNTHETIC_ORACLE_REQUIRED"),
        )
        original = deepcopy(self.manifest())
        for section, replacement, expected in changes:
            self.packet["vm_job"]["product_manifest"] = deepcopy(original)
            self.manifest()[section].update(replacement)
            with self.assertRaisesRegex(product.ProductError, expected):
                product.validate_product_packet(
                    self.packet,
                    expected_uuid=vm.WINDOWS_UUID,
                    expected_env=vm.WINDOWS_ENV,
                )
        self.packet["vm_job"]["product_manifest"] = deepcopy(original)
        self.packet["role"] = "developer"
        with self.assertRaisesRegex(product.ProductError, "PRODUCT_CALLER_ROLE_NOT_ELIGIBLE"):
            product.validate_product_packet(
                self.packet,
                expected_uuid=vm.WINDOWS_UUID,
                expected_env=vm.WINDOWS_ENV,
            )

    def test_generic_execution_stays_closed_without_oracle_shape_change(self):
        result = product.execute_product({"packet": self.packet})
        self.assertFalse(result["passed"])
        self.assertFalse(result["product_live"])
        self.assertEqual(result["error"], "PRODUCT_ADAPTER_NOT_VERIFIED")
        self.assertNotIn("capability_contract", result)

    def test_windows_manifest_route_reports_the_missing_session1_observer(self):
        result = product.execute_product({
            "packet": self.packet,
            "uuid": vm.WINDOWS_UUID,
            "lab_environment": vm.WINDOWS_ENV,
            "reservation_id": "lease-product",
            "startup_request": self.startup_request(),
        })
        self.assertFalse(result["passed"])
        self.assertFalse(result["product_live"])
        self.assertFalse(result["startup_observed"])
        self.assertEqual(result["cleanup"], "PASS")
        self.assertEqual(result["actions"], [])
        self.assertEqual(
            result["error"],
            "WINDOWS_PRODUCT_SESSION1_OBSERVER_REQUIRED",
        )
        self.assertEqual(
            result["missing_component"]["id"],
            "windows-session1-uia-observer-v1",
        )

    def test_preflight_is_exclusive_bounded_and_never_claims_product_live(self):
        path = self.archive()
        report = product.preflight_product(
            self.packet,
            path,
            expected_uuid=vm.WINDOWS_UUID,
            expected_env=vm.WINDOWS_ENV,
            reservation=self.lease,
            chunk_size=4096,
        )
        self.assertEqual(report["status"], "PREFLIGHT_PASS_OFFLINE_ONLY")
        self.assertTrue(report["preflight_passed"])
        self.assertFalse(report["product_passed"])
        self.assertFalse(report["product_live"])
        self.assertFalse(report["execution_eligible"])
        self.assertEqual(report["artifact"]["architecture"], "arm64")
        self.assertEqual(report["evidence_class"], "HOST_READ_ONLY")
        self.assertEqual(
            report["capability_contract"]["route"],
            "product-manifest-preflight-v1",
        )
        self.assertEqual(
            report["capability_contract"]["capabilities"]["artifact-transfer"],
            "NOT_CLAIMED",
        )

        shared = deepcopy(self.lease)
        shared["resource_claims"]["lab:environment:utm-winlab"] = "SHARED"
        with self.assertRaisesRegex(product.ProductError, "PRODUCT_EXCLUSIVE_RESERVATION_REQUIRED"):
            product.preflight_product(
                self.packet,
                path,
                expected_uuid=vm.WINDOWS_UUID,
                expected_env=vm.WINDOWS_ENV,
                reservation=shared,
            )
        wrong_lease = deepcopy(self.lease)
        wrong_lease["attempt"] = 2
        with self.assertRaisesRegex(product.ProductError, "PRODUCT_RESERVATION_BINDING_MISMATCH"):
            product.preflight_product(
                self.packet,
                path,
                expected_uuid=vm.WINDOWS_UUID,
                expected_env=vm.WINDOWS_ENV,
                reservation=wrong_lease,
            )

    def test_wrong_binary_architecture_fails_closed(self):
        path = self.archive(executable=pe_binary("x64"))
        with self.assertRaisesRegex(product.ProductError, "PRODUCT_ARCHITECTURE_MISMATCH"):
            product.inspect_artifact(path, self.manifest(), chunk_size=4096)

    def test_macho_arm64_is_detected_without_execution(self):
        self.assertEqual(product.detect_binary_architecture(io.BytesIO(mach_binary("arm64"))), "arm64")
        self.assertEqual(product.detect_binary_architecture(io.BytesIO(mach_binary("x64"))), "x64")

    def test_archive_traversal_symlink_and_duplicate_are_rejected(self):
        path = self.archive(extra=(("../escape.exe", b"escape"),))
        with self.assertRaisesRegex(product.ProductError, "UNSAFE_ARCHIVE_PATH"):
            product.inspect_artifact(path, self.manifest(), chunk_size=4096)

        symlink_path = self.root / "symlink.zip"
        executable = pe_binary("arm64")
        with zipfile.ZipFile(symlink_path, "w") as archive:
            archive.writestr("Product/electron.exe", executable)
            link = zipfile.ZipInfo("Product/link")
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(link, "target")
        payload = symlink_path.read_bytes()
        self.manifest()["artifact"].update(
            name=symlink_path.name,
            size=len(payload),
            sha256=hashlib.sha256(payload).hexdigest(),
        )
        with self.assertRaisesRegex(product.ProductError, "PRODUCT_ARCHIVE_SYMLINK"):
            product.inspect_artifact(symlink_path, self.manifest(), chunk_size=4096)

        duplicate = self.root / "duplicate.zip"
        with self.assertWarns(UserWarning):
            with zipfile.ZipFile(duplicate, "w") as archive:
                archive.writestr("Product/electron.exe", executable)
                archive.writestr("Product/electron.exe", executable)
        payload = duplicate.read_bytes()
        self.manifest()["artifact"].update(
            name=duplicate.name,
            size=len(payload),
            sha256=hashlib.sha256(payload).hexdigest(),
        )
        with self.assertRaisesRegex(product.ProductError, "PRODUCT_ARCHIVE_DUPLICATE_PATH"):
            product.inspect_artifact(duplicate, self.manifest(), chunk_size=4096)

    def test_changed_or_wrong_digest_is_rejected(self):
        path = self.archive()
        self.manifest()["artifact"]["sha256"] = "f" * 64
        with self.assertRaisesRegex(product.ProductError, "PRODUCT_ARTIFACT_SHA256_MISMATCH"):
            product.inspect_artifact(path, self.manifest(), chunk_size=4096)

    def test_job_controller_keeps_product_execution_closed(self):
        binary = pe_binary("arm64")
        path = self.root / "packet.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("Product/electron.exe", binary)
        payload = path.read_bytes()
        self.packet["vm_job"]["pinned_inputs"] = [{
            "name": "pdx-product.zip",
            "path": "artifact.zip",
            "sha256": hashlib.sha256(payload).hexdigest(),
        }]
        self.manifest()["artifact"].update(size=len(payload), sha256=hashlib.sha256(payload).hexdigest())
        job = vm.Job(self.root, self.packet)
        job.task_dir.mkdir(parents=True)
        self.assertTrue(job.is_product)
        with self.assertRaisesRegex(vm.JobError, "PRODUCT_ADAPTER_NOT_VERIFIED"):
            job.validate()
        job.validate(allow_product_preflight=True)
        checks = {
            "passed": False,
            "cleanup": "PASS",
        }
        calls = []

        def run(*argv, **_kwargs):
            calls.append(argv)
            raise AssertionError("product preflight must not touch UTM")

        with vm.locked(job) as private:
            with vm.open_dir(job.task_dir, ("vm-job", "attempt-1"), create=True) as public:
                receipt = vm.control_vm(job, private, public, run, lambda _: checks, "lease-product")
        self.assertEqual(receipt["error"], "PRODUCT_ADAPTER_NOT_VERIFIED")
        self.assertEqual(calls, [])


class GuestJobReconnectTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_unknown_submission_reconnects_by_id_and_never_resends(self):
        store = product.GuestJobStore(self.root / "job")
        request = {
            "caller": {"task_id": "PRODUCT-QA", "attempt": 1},
            "recipe": {"id": "windows-electron-arm64", "sha256": "a" * 64},
        }
        submit_calls = []

        def timed_out(job_id, _request):
            submit_calls.append(job_id)
            raise TimeoutError("synthetic transport timeout")

        state = product.submit_guest_job(store, request, timed_out, lambda _job_id: None)
        job_id = state["job_id"]
        self.assertEqual(state["status"], "UNKNOWN")
        self.assertEqual(state["submit_count"], 1)

        def must_not_submit(_job_id, _request):
            raise AssertionError("UNKNOWN jobs must be reconciled, not resubmitted")

        state = product.submit_guest_job(
            store,
            request,
            must_not_submit,
            lambda observed: {"job_id": observed, "status": "RUNNING"},
        )
        self.assertEqual(state["job_id"], job_id)
        self.assertEqual(state["status"], "RUNNING")
        self.assertEqual(submit_calls, [job_id])

        store.record(job_id, "UNKNOWN")
        proof = {
            "status": "ABSENT_CONFIRMED",
            "job_id": job_id,
            "transport": "fake",
            "receipt_sha256": hashlib.sha256(b"absent").hexdigest(),
        }
        store.recover_never_submitted(proof)

        def accepted(observed, _request):
            self.assertEqual(observed, job_id)
            return {
                "job_id": observed,
                "status": "COMPLETED",
                "receipt": {
                    "guest_job_id": observed,
                    "exit_code": 0,
                    "stdout": {"name": "stdout.log", "bytes": 0, "sha256": hashlib.sha256(b"").hexdigest()},
                    "stderr": {"name": "stderr.log", "bytes": 0, "sha256": hashlib.sha256(b"").hexdigest()},
                    "manifest": {
                        "name": "manifest.json",
                        "bytes": 2,
                        "sha256": hashlib.sha256(b"{}").hexdigest(),
                    },
                },
            }

        state = product.submit_guest_job(store, request, accepted, lambda _job_id: None)
        self.assertEqual(state["job_id"], job_id)
        self.assertEqual(state["status"], "COMPLETED")
        self.assertEqual(state["receipt"]["exit_code"], 0)
        self.assertEqual(state["submit_count"], 2)


if __name__ == "__main__":
    unittest.main()
