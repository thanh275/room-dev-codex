from __future__ import annotations

import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import devroom_native_lab_preflight as preflight  # noqa: E402


def inventory_fixture() -> dict:
    return {
        "schema_version": 1,
        "environments": [
            {
                "id": "android-avd-phone",
                "name": "phone",
                "kind": "emulator",
                "platform": "android",
                "arch": "arm64",
                "api": "android-37",
                "capabilities": ["install", "launch", "test"],
                "status": "AVAILABLE_VERIFIED",
            },
            {
                "id": "android-avd-tablet",
                "name": "tablet",
                "kind": "emulator",
                "platform": "android",
                "arch": "arm64",
                "api": "android-37",
                "capabilities": ["install", "launch", "test"],
                "status": "AVAILABLE_VERIFIED",
            },
            {
                "id": "ios-sim-11111111-1111-1111-1111-111111111111",
                "name": "iPhone",
                "kind": "simulator",
                "platform": "ios",
                "arch": "arm64",
                "runtime": "iOS 26.5",
                "capabilities": ["install", "launch", "test"],
                "status": "AVAILABLE_VERIFIED",
            },
            {
                "id": "ios-sim-22222222-2222-2222-2222-222222222222",
                "name": "iPad",
                "kind": "simulator",
                "platform": "ios",
                "arch": "arm64",
                "runtime": "iOS 26.5",
                "capabilities": ["install", "launch", "test"],
                "status": "AVAILABLE_VERIFIED",
            },
            {
                "id": "linux-amd64-wrong-pg",
                "name": "AMD64 wrong PG",
                "kind": "container-runtime",
                "platform": "linux",
                "arch": "x86_64",
                "versions": {"postgres_major": 17},
                "capabilities": ["build", "run", "test"],
                "status": "AVAILABLE_VERIFIED",
            },
            {
                "id": "linux-arm64-wrong-pg",
                "name": "ARM64 wrong PG",
                "kind": "container-runtime",
                "platform": "linux",
                "arch": "arm64",
                "versions": {"postgres_major": 14},
                "capabilities": ["build", "run", "test"],
                "status": "AVAILABLE_VERIFIED",
            },
        ],
        "reservations": [],
    }


def role(
    identifier: str,
    *,
    platform: str,
    arch: str,
    count: int,
    versions: dict | None = None,
) -> dict:
    item = {
        "id": identifier,
        "platform": platform,
        "arch": arch,
        "minimum_count": count,
        "capabilities": ["install", "launch", "test"]
        if platform in {"android", "ios"}
        else ["build", "run", "test"],
    }
    if versions is not None:
        item["version_requirements"] = versions
    return item


class ProfileAndSelectionTests(unittest.TestCase):
    def test_exact_device_ids_and_minimum_counts_are_required(self) -> None:
        inventory = inventory_fixture()
        roles = [
            role("android", platform="android", arch="arm64", count=2),
            role("ios", platform="ios", arch="arm64", count=2),
        ]
        results = preflight.select_roles(inventory, roles, device_roles=True)

        self.assertTrue(results[0]["inventory_ready"])
        self.assertTrue(results[1]["inventory_ready"])
        self.assertEqual(
            {"android-avd-phone", "android-avd-tablet"},
            {item["exact_id"] for item in results[0]["selected"]},
        )
        self.assertIn(
            "11111111-1111-1111-1111-111111111111",
            {item["exact_id"] for item in results[1]["selected"]},
        )
        self.assertFalse(results[0]["live_ready"])

    def test_architecture_and_postgres_major_never_cross_substitute(self) -> None:
        inventory = inventory_fixture()
        roles = [
            role(
                "amd64-pg14",
                platform="linux",
                arch="x86_64",
                count=1,
                versions={"postgres_major": 14},
            ),
            role(
                "arm64-pg17",
                platform="linux",
                arch="arm64",
                count=1,
                versions={"postgres_major": 17},
            ),
        ]
        results = preflight.select_roles(inventory, roles, device_roles=False)

        self.assertFalse(results[0]["inventory_ready"])
        self.assertFalse(results[1]["inventory_ready"])
        self.assertIn("version_mismatch", " ".join(results[0]["reasons"]))
        self.assertIn("version_mismatch", " ".join(results[1]["reasons"]))

    def test_baseline_snapshot_shape_is_accepted_without_promoting_live_status(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "BASELINE.json"
            path.write_text(
                json.dumps(
                    {
                        "lab_inventory": [
                            {
                                "id": "android-avd-a",
                                "kind": "emulator",
                                "platform": "android",
                                "arch": "arm64",
                                "status": "AVAILABLE_VERIFIED",
                                "capabilities": ["install", "launch", "test"],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            inventory = preflight.load_approved_inventory(path)

        self.assertEqual(
            "legacy_inventory_snapshot",
            inventory["source"]["evidence_class"],
        )
        self.assertEqual("legacy_inventory_snapshot", inventory["environments"][0]["evidence_class"])


class SafetyAndReceiptTests(unittest.TestCase):
    def test_only_listing_commands_are_accepted_as_read_only(self) -> None:
        self.assertTrue(
            preflight.is_read_only_host_command(
                "simctl", ["list", "devices", "available", "--json"]
            )
        )
        self.assertTrue(
            preflight.is_read_only_host_command("adb", ["devices", "-l"])
        )
        self.assertTrue(
            preflight.is_read_only_host_command(
                "adb",
                [
                    "-s",
                    "emulator-5580",
                    "shell",
                    "getprop",
                    "ro.boot.qemu.avd_name",
                ],
            )
        )
        self.assertTrue(
            preflight.is_read_only_host_command(
                "adb", ["-s", "emulator-5580", "emu", "avd", "name"]
            )
        )
        self.assertFalse(
            preflight.is_read_only_host_command("simctl", ["boot", "UDID"])
        )
        self.assertFalse(
            preflight.is_read_only_host_command("xcrun", ["simctl", "boot", "UDID"])
        )
        self.assertFalse(
            preflight.is_read_only_host_command("adb", ["install", "app.apk"])
        )
        self.assertFalse(
            preflight.is_read_only_host_command("xcodebuild", ["test"])
        )

    def test_evidence_must_exist_be_hashed_and_not_claim_product_live(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            log_path = root / "oracle.log"
            log_path.write_text("synthetic pass\n", encoding="utf-8")
            receipt = {
                "evidence_class": "worker_synthetic",
                "status": "PASS",
                "log_path": str(log_path),
                "log_sha256": preflight.file_sha256(log_path),
            }
            self.assertEqual(
                [],
                preflight.validate_evidence(
                    receipt,
                    evidence_root=root,
                    allowed_classes={"worker_synthetic", "host_read_only"},
                ),
            )
            forged = {**receipt, "evidence_class": "product_live"}
            self.assertIn(
                "disallowed_evidence_class",
                preflight.validate_evidence(
                    forged,
                    evidence_root=root,
                    allowed_classes={"worker_synthetic", "host_read_only"},
                ),
            )
            changed = {**receipt, "log_sha256": "0" * 64}
            self.assertIn(
                "log_hash_mismatch",
                preflight.validate_evidence(
                    changed,
                    evidence_root=root,
                    allowed_classes={"worker_synthetic"},
                ),
            )

    def test_tool_pin_and_timeout_are_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            script = root / "slow.sh"
            script.write_text("#!/bin/sh\nsleep 2\n", encoding="utf-8")
            script.chmod(0o700)
            pin = preflight.pin_tool("slow", script)
            receipt, _, _ = preflight.run_bounded(
                pin,
                [],
                oracle="timeout-test",
                evidence_class="worker_synthetic",
                log_path=root / "timeout.log",
                timeout=0.1,
            )
            self.assertTrue(Path(receipt["log_path"]).is_file())

        self.assertEqual("TIMEOUT", receipt["status"])
        self.assertEqual(0.1, receipt["timeout_seconds"])

    def test_atomic_json_replaces_with_object_document(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "receipt.json"
            preflight.atomic_write_json(path, {"status": "PASS", "n": 1})
            self.assertEqual({"status": "PASS", "n": 1}, json.loads(path.read_text()))


@unittest.skipUnless(
    shutil.which("ffmpeg") and shutil.which("ffprobe"),
    "ffmpeg/ffprobe unavailable",
)
class MediaOracleTests(unittest.TestCase):
    def test_offline_audio_and_audio_video_profiles_are_distinct(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            _, receipts, summary = preflight.run_media_oracle(
                temporary_directory, timeout=15
            )
            self.assertEqual("PASS", summary["status"], receipts)
            self.assertEqual(
                {"audio", "audio_video"},
                {item["profile"] for item in summary["profiles"]},
            )
            self.assertTrue(all(item["valid"] for item in summary["profiles"]))
            for receipt in receipts:
                self.assertIn(receipt["evidence_class"], {"worker_synthetic"})
                self.assertEqual("PASS", receipt["status"], receipt)


@unittest.skipUnless(shutil.which("openssl"), "openssl unavailable")
class TlsOracleTests(unittest.TestCase):
    def test_loopback_trust_and_missing_ca_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            _, receipts, summary = preflight.run_tls_loopback_oracle(
                temporary_directory, timeout=15
            )
            self.assertEqual("PASS", summary["status"], receipts)
            self.assertTrue(summary["trusted_loopback"])
            self.assertTrue(summary["untrusted_rejected"])
            self.assertFalse(summary["external_network"])
            self.assertFalse(list(Path(temporary_directory, "tls").glob(".native-lab-tls-*")))


class CoverageTests(unittest.TestCase):
    def test_every_step04_matrix_id_has_a_non_live_handoff_row(self) -> None:
        expected = {
            "DR-07", "DR-08", "DR-09", "DR-10", "DR-12", "DR-16", "DR-18",
            "D03", "D04", "D05", "D08", "D09", "D10", "D13", "D14",
        }
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            snapshot = root / "inventory-snapshot.json"
            snapshot.write_text("{}\n", encoding="utf-8")
            guide = root / "NATIVE_LAB_GUIDE.md"
            guide.write_text("# guide\n", encoding="utf-8")
            log = root / "oracle.log"
            log.write_text("synthetic\n", encoding="utf-8")
            receipt = {
                "oracle": "tls:loopback-trust",
                "evidence_class": "worker_synthetic",
                "status": "PASS",
                "log_path": str(log),
                "log_sha256": preflight.file_sha256(log),
            }
            matrix = root / "matrix.json"
            matrix.write_text(
                json.dumps([{"id": item, "step": "04"} for item in sorted(expected)]),
                encoding="utf-8",
            )
            coverage = preflight.build_coverage(
                matrix,
                receipts=[receipt],
                inventory_snapshot_path=snapshot,
                guide_path=guide,
            )

        self.assertEqual(expected, {row["id"] for row in coverage["rows"]})
        self.assertTrue(coverage["rows"])
        for row in coverage["rows"]:
            self.assertFalse(row["product_live_claimed"])
            self.assertNotEqual("PASS", row["coverage_status"])
            self.assertTrue(row["handoff"]["owner"])
            self.assertTrue(row["handoff"]["required_inputs"])
            self.assertTrue(row["handoff"]["setup"])
            self.assertTrue(row["handoff"]["cleanup"])
            self.assertTrue(row["handoff"]["retest"])


if __name__ == "__main__":
    unittest.main()
