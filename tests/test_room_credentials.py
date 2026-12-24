from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest


REPO_ROOT = Path(__file__).resolve().parents[1]
HELPER = REPO_ROOT / "scripts" / "deepseek_credential.py"

spec = importlib.util.spec_from_file_location("deepseek_credential_v3", HELPER)
credential = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(credential)


def write_key_file(root, text):
    path = Path(root) / "key.txt"
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)


class CredentialV3Tests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "room"
        self.root.mkdir()

    def run_helper(self, *args):
        return subprocess.run(
            [sys.executable, str(HELPER), "--root", str(self.root), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )

    def test_inventory_is_ordered_unique_and_non_secret(self):
        alpha = "sk-synthetic-alpha-4f7d2c"
        beta = "sk-synthetic-beta-91a0e5"
        write_key_file(
            self.root,
            "\n".join(
                [
                    "\ufeff# comment",
                    alpha,
                    "invalid-provider-value",
                    beta,
                    alpha,
                    "   # another comment",
                    beta,
                ]
            )
            + "\n",
        )

        inventory = credential.credential_inventory(self.root)

        self.assertEqual(inventory["invalid_count"], 1)
        self.assertEqual(inventory["duplicate_count"], 2)
        self.assertEqual(
            [item["credential_slot"] for item in inventory["credentials"]],
            [1, 3],
        )
        self.assertEqual(len({item["key_id"] for item in inventory["credentials"]}), 2)
        serialized = json.dumps(inventory)
        self.assertNotIn(alpha, serialized)
        self.assertNotIn(beta, serialized)
        self.assertNotIn("invalid-provider-value", serialized)

        salt_path = self.root / credential.PRIVATE_SALT_NAME
        self.assertTrue(salt_path.is_file())
        self.assertFalse(salt_path.is_symlink())
        self.assertEqual(salt_path.stat().st_mode & 0o777, 0o600)

    def test_key_ids_use_private_per_room_salt(self):
        key = "sk-synthetic-room-stable-7a21c0"
        write_key_file(self.root, key + "\n")
        first = credential.credential_inventory(self.root)

        other = Path(self.temporary.name) / "other-room"
        other.mkdir()
        write_key_file(other, key + "\n")
        second = credential.credential_inventory(other)

        first_id = first["credentials"][0]["key_id"]
        second_id = second["credentials"][0]["key_id"]
        self.assertRegex(first_id, r"^cred_[0-9a-f]{32}$")
        self.assertNotEqual(first_id, second_id)
        self.assertEqual(
            credential.credential_inventory(self.root)["credentials"][0]["key_id"],
            first_id,
        )

    def test_concurrent_inventory_shares_one_complete_salt(self):
        key = "sk-synthetic-concurrent-12ab34"
        write_key_file(self.root, key + "\n")
        barrier = threading.Barrier(6)
        ids = []
        errors = []

        def read_inventory():
            try:
                barrier.wait(timeout=5)
                ids.append(credential.credential_inventory(self.root)["credentials"][0]["key_id"])
            except Exception as exc:
                errors.append(str(exc))

        threads = [threading.Thread(target=read_inventory) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)

        self.assertEqual(errors, [])
        self.assertEqual(len(ids), 6)
        self.assertEqual(len(set(ids)), 1)
        self.assertEqual((self.root / credential.PRIVATE_SALT_NAME).stat().st_mode & 0o777, 0o600)

    def test_key_id_authentication_survives_reorder_and_fails_closed(self):
        alpha = "sk-synthetic-alpha-123456"
        beta = "sk-synthetic-beta-abcdef"
        write_key_file(self.root, alpha + "\n" + beta + "\n")
        inventory = credential.credential_inventory(self.root)
        alpha_id = inventory["credentials"][0]["key_id"]

        check = self.run_helper("--key-id", alpha_id, "--check")
        self.assertEqual(check.returncode, 0, check.stderr)
        payload = json.loads(check.stdout)
        self.assertEqual(payload["status"], "OK")
        self.assertEqual(payload["key_count"], 2)
        self.assertEqual(payload["selected_slot"], 1)
        self.assertEqual(payload["key_id"], alpha_id)
        self.assertNotIn(alpha, check.stdout + check.stderr)
        self.assertNotIn(beta, check.stdout + check.stderr)

        write_key_file(self.root, beta + "\n" + alpha + "\n")
        reordered = self.run_helper("--key-id", alpha_id, "--check")
        self.assertEqual(reordered.returncode, 0, reordered.stderr)
        self.assertEqual(json.loads(reordered.stdout)["selected_slot"], 2)

        auth = self.run_helper("--key-id", alpha_id)
        self.assertEqual(auth.returncode, 0, auth.stderr)
        self.assertEqual(auth.stdout, alpha + "\n")

        replacement = "sk-synthetic-replacement-fedcba"
        write_key_file(self.root, replacement + "\n")
        replaced = self.run_helper("--key-id", alpha_id, "--check")
        self.assertEqual(replaced.returncode, 2)
        combined = replaced.stdout + replaced.stderr
        self.assertIn("replaced or removed", combined)
        for value in (alpha, beta, replacement):
            self.assertNotIn(value, combined)

        write_key_file(self.root, beta + "\n")
        removed = self.run_helper("--key-id", alpha_id)
        self.assertEqual(removed.returncode, 2)
        self.assertNotIn(alpha, removed.stdout + removed.stderr)
        self.assertNotIn(beta, removed.stdout + removed.stderr)

    def test_legacy_slot_check_and_scan_keep_raw_indexing(self):
        legacy = "legacy-provider-token-4f7d"
        provider_key = "sk-synthetic-provider-778899"
        write_key_file(
            self.root,
            "# comment\n" + legacy + "\n\n" + provider_key + "\n",
        )

        slot_check = self.run_helper("--slot", "1", "--check")
        self.assertEqual(slot_check.returncode, 0, slot_check.stderr)
        self.assertEqual(
            json.loads(slot_check.stdout),
            {"status": "OK", "key_count": 2, "selected_slot": 1},
        )

        slot_two = self.run_helper("--slot", "2")
        self.assertEqual(slot_two.returncode, 0, slot_two.stderr)
        self.assertEqual(slot_two.stdout, provider_key + "\n")

        clean = self.root / "clean.txt"
        clean.write_text("safe bytes\n", encoding="utf-8")
        scan = self.run_helper("--scan-file", str(clean))
        self.assertEqual(scan.returncode, 0, scan.stderr)
        self.assertEqual(
            json.loads(scan.stdout),
            {"status": "CLEAN", "files_scanned": 1},
        )

    def test_private_salt_rejects_symlinks_and_broad_permissions(self):
        write_key_file(self.root, "sk-synthetic-private-salt-1234\n")
        salt = self.root / credential.PRIVATE_SALT_NAME
        outside = Path(self.temporary.name) / "outside-salt"
        outside.write_text("0" * 64, encoding="utf-8")
        outside.chmod(0o600)
        salt.symlink_to(outside)

        with self.assertRaises(credential.CredentialError):
            credential.credential_inventory(self.root)

        salt.unlink()
        salt.write_text("0" * 64, encoding="utf-8")
        salt.chmod(0o644)
        with self.assertRaises(credential.CredentialError):
            credential.credential_inventory(self.root)

    def test_provider_failure_classification_is_safe_and_bounded(self):
        cases = [
            (401, None, "authentication", False),
            (None, "invalid_api_key", "authentication", False),
            (403, None, "permission", False),
            (402, None, "balance", False),
            (None, "insufficient_balance", "balance", False),
            (429, None, "rate_limit", True),
            (None, "rate_limit_exceeded", "rate_limit", True),
            (408, None, "timeout", True),
            (None, "connection_timeout", "timeout", True),
            (503, None, "overload", True),
            (None, "network_unavailable", "network", True),
            (400, None, "unknown", False),
        ]
        for status, kind, category, retryable in cases:
            with self.subTest(status=status, kind=kind):
                guidance = credential.classify_provider_failure(status, kind)
                self.assertEqual(guidance["category"], category)
                self.assertEqual(guidance["retryable"], retryable)
                self.assertFalse(guidance["rotate_or_switch_credentials"])
                if retryable:
                    self.assertEqual(guidance["backoff"], "bounded_exponential")
                    self.assertEqual(guidance["initial_delay_seconds"], 1)
                    self.assertGreaterEqual(guidance["max_delay_seconds"], 1)
                    self.assertLessEqual(guidance["max_delay_seconds"], 60)
                    self.assertEqual(guidance["retry_scope"], "caller_scheduling_only")
                else:
                    self.assertIsNone(guidance["backoff"])
                    self.assertEqual(guidance["retry_scope"], "none")

        self.assertTrue(
            credential.classify_provider_failure(429)["respect_retry_after"]
        )
        self.assertFalse(
            credential.classify_provider_failure(401)["respect_retry_after"]
        )
        with self.assertRaises(ValueError):
            credential.classify_provider_failure(True)
        with self.assertRaises(ValueError):
            credential.classify_provider_failure(999)

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "requires symlink-safe file opens")
    def test_malformed_key_id_and_scan_mode_conflicts_fail_safely(self):
        write_key_file(self.root, "sk-synthetic-no-echo-998877\n")
        malformed = self.run_helper("--key-id", "not-a-key-id", "--check")
        self.assertEqual(malformed.returncode, 2)
        self.assertIn("malformed", malformed.stderr)

        clean = self.root / "clean.txt"
        clean.write_text("safe\n", encoding="utf-8")
        conflict = self.run_helper(
            "--key-id",
            "cred_00000000000000000000000000000000",
            "--scan-file",
            str(clean),
        )
        self.assertEqual(conflict.returncode, 2)
        self.assertIn("Choose either", conflict.stderr)


if __name__ == "__main__":
    unittest.main()
