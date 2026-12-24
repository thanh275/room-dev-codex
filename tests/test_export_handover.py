from __future__ import annotations

import hashlib
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile


REPO_ROOT = Path(__file__).resolve().parents[1]
EXPORTER = REPO_ROOT / "scripts" / "export_handover.py"
HELPER = REPO_ROOT / "scripts" / "deepseek_credential.py"
SYNTHETIC_KEY = "synthetic-key-never-print-4f7d2c"


def write_file(path, content, mode=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, str):
        path.write_text(content, encoding="utf-8")
    else:
        path.write_bytes(content)
    if mode is not None:
        path.chmod(mode)


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


class HandoverExportTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "room"
        self.root.mkdir()
        write_file(self.root / "key.txt", SYNTHETIC_KEY + "\n", 0o600)
        self.output_dir = self.root / "reports"

    def make_config(self, allowlist, room_logs=None):
        config = {
            "schema_version": 1,
            "allowlist": allowlist,
            "room_logs": room_logs or [],
        }
        config_path = self.root / "config" / "handover-allowlist.json"
        write_file(config_path, json.dumps(config, indent=2) + "\n")
        return config_path

    def run_exporter(self, config_path, name="test-handover", require_reviewed=False):
        command = [
            sys.executable,
            str(EXPORTER),
            "--root",
            str(self.root),
            "--config",
            str(config_path),
            "--output-dir",
            str(self.output_dir),
            "--name",
            name,
        ]
        if require_reviewed:
            command.append("--require-reviewed-evidence")
        return subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )

    def test_allowlist_integrity_repeatability_modes_and_scan_only_logs(self):
        write_file(self.root / "START_BUILD.md", "start protocol\n", 0o600)
        write_file(self.root / "steps" / "STEP_01_SETUP.md", "actual step\n")
        write_file(
            self.root / "launchers" / "OPEN_BOSS_CLI.command",
            "#!/bin/sh\nexit 0\n",
            0o700,
        )
        write_file(self.root / "reports" / "FINAL_REPORT.md", "selected report\n")
        write_file(self.root / "tasks" / "ROOM-EXPORT" / "server.log", "sanitized log\n")
        write_file(
            self.root / "tasks" / "ROOM-EXPORT" / "unlisted-secret.log",
            SYNTHETIC_KEY + "\n",
        )
        write_file(self.root / "key.txt", SYNTHETIC_KEY + "\n", 0o600)
        write_file(self.root / "auth.json", '{"token": "unrelated"}\n')
        write_file(self.root / "tools" / "installed.bin", b"not for handover")

        allow_paths = [
            "START_BUILD.md",
            "steps/STEP_01_SETUP.md",
            "launchers/OPEN_BOSS_CLI.command",
            "reports/FINAL_REPORT.md",
        ]
        config_path = self.make_config(
            [
                {"path": path, "category": "build_protocol", "required": True}
                for path in allow_paths
            ],
            [
                {
                    "path": "tasks/ROOM-EXPORT/server.log",
                    "category": "verification_evidence",
                    "required": True,
                }
            ],
        )

        first = self.run_exporter(config_path)
        self.assertEqual(first.returncode, 0, first.stderr)
        summary = json.loads(first.stdout)
        self.assertEqual(summary["scan_only_files"], 1)
        archive_path = Path(summary["archive"])
        checksum_path = archive_path.with_name(archive_path.name + ".sha256")
        self.assertTrue(archive_path.is_file())
        self.assertTrue(checksum_path.is_file())

        archive_sha256 = hashlib.sha256(archive_path.read_bytes()).hexdigest()
        self.assertEqual(summary["sha256"], archive_sha256)
        self.assertEqual(
            checksum_path.read_text(encoding="ascii"),
            f"{archive_sha256}  {archive_path.name}\n",
        )

        expected_members = sorted([*allow_paths, "HANDOVER_INVENTORY.json"])
        with zipfile.ZipFile(archive_path, "r") as archive:
            self.assertIsNone(archive.testzip())
            self.assertEqual(archive.namelist(), expected_members)
            inventory = json.loads(archive.read("HANDOVER_INVENTORY.json"))
            inventory_paths = [record["path"] for record in inventory["files"]]
            self.assertEqual(inventory_paths, sorted(allow_paths))
            for record in inventory["files"]:
                self.assertEqual(
                    record["sha256"],
                    sha256_bytes(archive.read(record["path"])),
                )
            launcher_info = archive.getinfo("launchers/OPEN_BOSS_CLI.command")
            regular_info = archive.getinfo("START_BUILD.md")
            inventory_info = archive.getinfo("HANDOVER_INVENTORY.json")
            self.assertEqual(stat.S_IMODE(launcher_info.external_attr >> 16), 0o755)
            self.assertEqual(stat.S_IMODE(regular_info.external_attr >> 16), 0o644)
            self.assertEqual(stat.S_IMODE(inventory_info.external_attr >> 16), 0o644)
            for info in archive.infolist():
                self.assertEqual(info.date_time, (1980, 1, 1, 0, 0, 0))
            extracted_names = archive.namelist()

        self.assertNotIn("tasks/ROOM-EXPORT/server.log", extracted_names)
        self.assertNotIn("tasks/ROOM-EXPORT/unlisted-secret.log", extracted_names)
        self.assertNotIn("key.txt", extracted_names)
        self.assertNotIn("auth.json", extracted_names)
        self.assertNotIn("tools/installed.bin", extracted_names)

        second = self.run_exporter(config_path)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(json.loads(second.stdout)["sha256"], archive_sha256)

    def test_room_log_credential_match_fails_without_entering_archive(self):
        write_file(self.root / "START_BUILD.md", "clean source\n")
        write_file(
            self.root / "tasks" / "ROOM-EXPORT" / "server.log",
            "before\n" + SYNTHETIC_KEY + "\nafter\n",
        )
        config_path = self.make_config(
            [
                {
                    "path": "START_BUILD.md",
                    "category": "build_protocol",
                    "required": True,
                }
            ],
            [
                {
                    "path": "tasks/ROOM-EXPORT/server.log",
                    "category": "verification_evidence",
                    "required": False,
                }
            ],
        )
        result = self.run_exporter(config_path, "scan-log-rejected")
        self.assertEqual(result.returncode, 2)
        combined = result.stdout + result.stderr
        self.assertNotIn(SYNTHETIC_KEY, combined)
        self.assertNotIn("tasks/ROOM-EXPORT/server.log", combined)
        self.assertFalse((self.output_dir / "scan-log-rejected.zip").exists())

    def test_room_logs_must_be_explicit_tasks_paths(self):
        write_file(self.root / "START_BUILD.md", "clean source\n")
        config_path = self.make_config(
            [
                {
                    "path": "START_BUILD.md",
                    "category": "build_protocol",
                    "required": True,
                }
            ],
            [
                {
                    "path": "logs/raw.log",
                    "category": "verification_evidence",
                    "required": False,
                }
            ],
        )
        result = self.run_exporter(config_path, "outside-tasks")
        self.assertEqual(result.returncode, 2)
        self.assertIn("under tasks/", result.stderr)
        self.assertFalse((self.output_dir / "outside-tasks.zip").exists())

    def test_symlink_and_blocked_paths_are_rejected(self):
        write_file(self.root / "reports" / "FINAL_REPORT.md", "report\n")
        symlink = self.root / "START_BUILD.md"
        symlink.symlink_to(self.root / "reports" / "FINAL_REPORT.md")
        symlink_config = self.make_config(
            [
                {
                    "path": "START_BUILD.md",
                    "category": "build_protocol",
                    "required": True,
                }
            ]
        )
        symlink_result = self.run_exporter(symlink_config, "symlink-rejected")
        self.assertEqual(symlink_result.returncode, 2)
        self.assertIn("Symlinks", symlink_result.stderr)
        self.assertFalse((self.output_dir / "symlink-rejected.zip").exists())

        private_config = self.make_config(
            [
                {
                    "path": "private/FINAL_REPORT.md",
                    "category": "selected_reports",
                    "required": True,
                }
            ]
        )
        private_result = self.run_exporter(private_config, "private-rejected")
        self.assertEqual(private_result.returncode, 2)
        self.assertIn("blocked", private_result.stderr)
        self.assertFalse((self.output_dir / "private-rejected.zip").exists())

    def test_credential_check_default_scan_and_no_echo(self):
        check = subprocess.run(
            [sys.executable, str(HELPER), "--root", str(self.root), "--check"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertEqual(
            json.loads(check.stdout),
            {"status": "OK", "key_count": 1, "selected_slot": 1},
        )
        self.assertNotIn(SYNTHETIC_KEY, check.stdout + check.stderr)

        default_auth = subprocess.run(
            [sys.executable, str(HELPER), "--root", str(self.root)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        self.assertEqual(default_auth.returncode, 0, default_auth.stderr)
        self.assertEqual(default_auth.stdout, SYNTHETIC_KEY + "\n")

        secret_file = self.root / "reports" / "contains-credential.md"
        write_file(secret_file, "prefix-" + SYNTHETIC_KEY + "-suffix\n")
        scan = subprocess.run(
            [
                sys.executable,
                str(HELPER),
                "--root",
                str(self.root),
                "--scan-file",
                str(secret_file),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        self.assertEqual(scan.returncode, 2)
        combined = scan.stdout + scan.stderr
        self.assertNotIn(SYNTHETIC_KEY, combined)
        self.assertNotIn(str(secret_file), combined)
        self.assertNotIn(secret_file.name, combined)

        clean_file = self.root / "reports" / "clean.md"
        write_file(clean_file, "safe staged bytes\n")
        clean = subprocess.run(
            [
                sys.executable,
                str(HELPER),
                "--root",
                str(self.root),
                "--scan-file",
                str(clean_file),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        self.assertEqual(clean.returncode, 0, clean.stderr)
        self.assertEqual(json.loads(clean.stdout), {"status": "CLEAN", "files_scanned": 1})

    def test_exporter_fails_closed_when_approved_bytes_match(self):
        write_file(
            self.root / "reports" / "FINAL_REPORT.md",
            "before\n" + SYNTHETIC_KEY + "\nafter\n",
        )
        config_path = self.make_config(
            [
                {
                    "path": "reports/FINAL_REPORT.md",
                    "category": "selected_reports",
                    "required": True,
                }
            ]
        )
        result = self.run_exporter(config_path, "secret-rejected")
        self.assertEqual(result.returncode, 2)
        combined = result.stdout + result.stderr
        self.assertNotIn(SYNTHETIC_KEY, combined)
        self.assertNotIn("reports/FINAL_REPORT.md", combined)
        self.assertFalse((self.output_dir / "secret-rejected.zip").exists())

    def test_boss_reviewed_evidence_flag_requires_optional_entries(self):
        write_file(self.root / "START_BUILD.md", "required source\n")
        config_path = self.make_config(
            [
                {
                    "path": "START_BUILD.md",
                    "category": "build_protocol",
                    "required": True,
                },
                {
                    "path": "reports/FINAL_REPORT.md",
                    "category": "selected_reports",
                    "required": False,
                    "required_at_boss": True,
                },
            ]
        )
        normal = self.run_exporter(config_path, "normal-package")
        self.assertEqual(normal.returncode, 0, normal.stderr)
        self.assertTrue((self.output_dir / "normal-package.zip").is_file())

        boss = self.run_exporter(
            config_path,
            "boss-package",
            require_reviewed=True,
        )
        self.assertEqual(boss.returncode, 2)
        self.assertIn("required handover sources", boss.stderr)
        self.assertFalse((self.output_dir / "boss-package.zip").exists())

    def test_default_output_paths_are_exact(self):
        write_file(self.root / "START_BUILD.md", "required source\n")
        config_path = self.make_config(
            [
                {
                    "path": "START_BUILD.md",
                    "category": "build_protocol",
                    "required": True,
                }
            ]
        )
        result = subprocess.run(
            [
                sys.executable,
                str(EXPORTER),
                "--root",
                str(self.root),
                "--config",
                str(config_path),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(
            (self.root / "reports" / "ROOM_DEV_CODEX_HANDOVER.zip").is_file()
        )
        self.assertTrue(
            (self.root / "reports" / "ROOM_DEV_CODEX_HANDOVER.zip.sha256").is_file()
        )

    def test_project_state_is_never_a_handover_member(self):
        for name in ("PROJECTS/demo/file.txt", "projects/demo/file.txt", "tasks/TASK/result.json",
                     "config/codex/private.toml", "STATE.json", "lab-inventory.json"):
            with self.subTest(path=name):
                config = self.make_config([dict(path=name, category="build_protocol", required=True)])
                result = self.run_exporter(config)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Local room data", result.stderr)
                self.assertFalse(list(self.output_dir.glob("*.zip")))

    def test_missing_deferred_controller_import_fails_closed(self):
        write_file(self.root / "scripts/devroom.py", "def run():\n    import devroom_late\n")
        config = self.make_config([dict(path="scripts/devroom.py",
                                        category="build_protocol", required=True)])
        result = self.run_exporter(config)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("scripts/devroom_late.py", result.stderr)
        self.assertFalse(list(self.output_dir.glob("*.zip")))

    def test_cli_help_documents_modes(self):
        exporter_help = subprocess.run(
            [sys.executable, str(EXPORTER), "--help"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        helper_help = subprocess.run(
            [sys.executable, str(HELPER), "--help"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        self.assertEqual(exporter_help.returncode, 0, exporter_help.stderr)
        self.assertIn("allowlist", exporter_help.stdout.lower())
        self.assertIn("sha-256", exporter_help.stdout.lower())
        self.assertIn("ROOM_DEV_CODEX_HANDOVER", exporter_help.stdout)
        self.assertIn("--require-reviewed-evidence", exporter_help.stdout)
        self.assertEqual(helper_help.returncode, 0, helper_help.stderr)
        self.assertIn("--scan-file", helper_help.stdout)


if __name__ == "__main__":
    unittest.main()
