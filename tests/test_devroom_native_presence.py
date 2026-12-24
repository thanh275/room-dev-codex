from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import uuid


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import devroom_native_codex as native
import devroom_native_presence as presence


class NativePresenceTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.room = Path(os.path.realpath(temporary.name))
        self.boss_home = self.room / "config" / "codex" / "boss"
        (self.boss_home / "sessions").mkdir(parents=True)
        self.binary = self.room / native.OFFICIAL_BUNDLED_CODEX
        self.binary.parent.mkdir(parents=True)
        self.binary.write_bytes(b"")
        self.binary.chmod(0o700)

        self.thread_id = str(uuid.uuid4())
        self.rollout = (
            self.boss_home
            / "sessions"
            / "2026"
            / "12"
            / "09"
            / (
                "rollout-2026-12-09T18-45-54-"
                + self.thread_id
                + ".jsonl"
            )
        )
        self.rollout.parent.mkdir(parents=True)
        self.rollout.write_bytes(b"fixture-bytes-must-remain-unchanged")

        self.server_pid = 420
        self.parent_pid = 410
        self.server_birth = "Wed Dec  9 18:45:00 2026"
        self.parent_birth = "Wed Dec  9 18:44:00 2026"
        self.server_command = (
            str(self.binary)
            + " --config private_prefix_value"
            + " app-server --analytics-default-enabled"
        )
        self.parent_command = (
            "/Applications/Visual Studio Code.app/Contents/Frameworks/"
            "Code Helper (Plugin).app/Contents/MacOS/"
            "Code Helper (Plugin) --type=utility"
        )
        self.receipt = {
            "schema_version": 1,
            "binary_path": str(self.binary),
            "pid": self.server_pid,
            "pid_birth": self.server_birth,
            "parent_pid": self.parent_pid,
            "parent_name": "Code Helper (Plugin)",
            "thread_id": self.thread_id,
            "codex_home": str(self.boss_home),
            "cwd": str(self.room),
            "caller_pid": 777,
        }
        self.meta = {
            "id": self.thread_id,
            "source": "vscode",
            "ephemeral": False,
            "path": str(self.rollout),
            "status": {"type": "notLoaded"},
        }

    def processes(self, pid: int) -> dict:
        if pid == self.server_pid:
            return {
                "pid": pid,
                "ppid": self.parent_pid,
                "pid_birth": self.server_birth,
                "command": self.server_command,
            }
        if pid == self.parent_pid:
            return {
                "pid": pid,
                "ppid": 1,
                "pid_birth": self.parent_birth,
                "command": self.parent_command,
            }
        raise AssertionError("unexpected pid")

    def loaded(self, *, records=None):
        if records is None:
            records = [("9", "u", str(self.rollout))]
        return mock.patch.multiple(
            native,
            _read_process=mock.Mock(side_effect=self.processes),
            _read_process_name=mock.Mock(
                return_value="Code Helper (Plugin)"
            ),
        ), mock.patch.object(
            presence,
            "_lsof_records",
            return_value=records,
        )

    def test_installed_shape_is_accepted_without_reading_rollout(self) -> None:
        before_bytes = self.rollout.read_bytes()
        before_mtime = self.rollout.stat().st_mtime_ns
        process_patch, lsof_patch = self.loaded()
        with process_patch, lsof_patch:
            self.assertTrue(
                presence.loaded_thread(self.room, self.receipt, self.meta)
            )
        self.assertEqual(self.rollout.read_bytes(), before_bytes)
        self.assertEqual(self.rollout.stat().st_mtime_ns, before_mtime)

    def test_explicit_stdio_is_accepted(self) -> None:
        for tail in (
            "--analytics-default-enabled --listen stdio://",
            "--listen=stdio://",
        ):
            self.server_command = (
                str(self.binary) + " --prefix-option app-server " + tail
            )
            process_patch, lsof_patch = self.loaded()
            with process_patch, lsof_patch:
                self.assertTrue(
                    presence.loaded_thread(
                        self.room,
                        self.receipt,
                        self.meta,
                    )
                )

    def test_non_stdio_and_unknown_server_flags_are_rejected(self) -> None:
        for command in (
            str(self.binary) + " app-server --listen http://127.0.0.1:1",
            str(self.binary) + " app-server --listen",
            str(self.binary) + " --listen http://bad app-server",
            str(self.binary) + " app-server --unknown",
        ):
            self.server_command = command
            process_patch, lsof_patch = self.loaded()
            with process_patch, lsof_patch:
                self.assertFalse(
                    presence.loaded_thread(
                        self.room,
                        self.receipt,
                        self.meta,
                    )
                )

    def test_loaded_thread_does_not_depend_on_original_caller_pid(self) -> None:
        self.receipt["caller_pid"] = os.getpid() + 1000
        process_patch, lsof_patch = self.loaded()
        with process_patch, lsof_patch:
            self.assertTrue(
                presence.loaded_thread(self.room, self.receipt, self.meta)
            )

    def test_non_vscode_metadata_is_rejected(self) -> None:
        self.meta["source"] = "cli"
        process_patch, lsof_patch = self.loaded()
        with process_patch, lsof_patch:
            self.assertFalse(
                presence.loaded_thread(self.room, self.receipt, self.meta)
            )

    def test_standalone_metadata_accepts_null_or_empty_fork_agent_markers(
        self,
    ) -> None:
        process_patch, lsof_patch = self.loaded()
        self.meta.update(
            {
                "forkedFromId": None,
                "agentType": None,
                "agentNickname": "",
            }
        )
        with process_patch, lsof_patch:
            self.assertTrue(
                presence.loaded_thread(self.room, self.receipt, self.meta)
            )

    def test_standalone_metadata_requires_ephemeral_false(self) -> None:
        process_patch, lsof_patch = self.loaded()
        with process_patch, lsof_patch:
            for value in (True, None, 0):
                self.meta["ephemeral"] = value
                self.assertFalse(
                    presence.loaded_thread(
                        self.room,
                        self.receipt,
                        self.meta,
                    )
                )
            del self.meta["ephemeral"]
            self.assertFalse(
                presence.loaded_thread(
                    self.room,
                    self.receipt,
                    self.meta,
                )
            )
            self.meta["ephemeral"] = False

    def test_standalone_metadata_rejects_actual_fork_or_agent_markers(
        self,
    ) -> None:
        process_patch, lsof_patch = self.loaded()
        with process_patch, lsof_patch:
            for field, value in (
                ("forkedFromId", self.thread_id),
                ("agentType", "worker"),
                ("agentNickname", "builder"),
            ):
                self.meta[field] = value
                self.assertFalse(
                    presence.loaded_thread(
                        self.room,
                        self.receipt,
                        self.meta,
                    )
                )
                del self.meta[field]

    def test_wrong_thread_identity_is_rejected(self) -> None:
        self.meta["id"] = str(uuid.uuid4())
        process_patch, lsof_patch = self.loaded()
        with process_patch, lsof_patch:
            self.assertFalse(
                presence.loaded_thread(self.room, self.receipt, self.meta)
            )

    def test_wrong_legacy_home_is_rejected(self) -> None:
        self.receipt["codex_home"] = str(self.room / "BOSS")
        process_patch, lsof_patch = self.loaded()
        with process_patch, lsof_patch:
            self.assertFalse(
                presence.loaded_thread(self.room, self.receipt, self.meta)
            )

    def test_rollout_outside_installed_boss_sessions_is_rejected(self) -> None:
        outside = self.room / "outside.jsonl"
        outside.write_bytes(b"")
        self.meta["path"] = str(outside)
        process_patch, lsof_patch = self.loaded()
        with process_patch, lsof_patch:
            self.assertFalse(
                presence.loaded_thread(self.room, self.receipt, self.meta)
            )

    def test_symlink_alias_is_rejected(self) -> None:
        target = self.room / "rollout-alias-target.jsonl"
        target.write_bytes(b"")
        self.rollout.unlink()
        self.rollout.symlink_to(target)
        process_patch, lsof_patch = self.loaded()
        with process_patch, lsof_patch:
            self.assertFalse(
                presence.loaded_thread(self.room, self.receipt, self.meta)
            )

    def test_milliseconds_or_extra_timestamp_forms_are_rejected(self) -> None:
        for stamp in ("18-45-54-123Z", "18-45-54", "18-45-54-123"):
            bad = (
                self.rollout.parent
                / (
                    "rollout-2026-12-09T"
                    + stamp
                    + "-"
                    + self.thread_id
                    + ".jsonl"
                )
            )
            if bad != self.rollout:
                bad.write_bytes(b"")
            self.meta["path"] = str(bad)
            process_patch, lsof_patch = self.loaded()
            with process_patch, lsof_patch:
                expected = stamp == "18-45-54"
                self.assertIs(
                    presence.loaded_thread(
                        self.room,
                        self.receipt,
                        self.meta,
                    ),
                    expected,
                )
        self.meta["path"] = str(self.rollout)

    def test_read_only_fd_is_rejected(self) -> None:
        process_patch, lsof_patch = self.loaded(
            records=[("9", "r", str(self.rollout))]
        )
        with process_patch, lsof_patch:
            self.assertFalse(
                presence.loaded_thread(self.room, self.receipt, self.meta)
            )

    def test_writable_and_update_modes_are_accepted(self) -> None:
        for mode in ("w", "u"):
            process_patch, lsof_patch = self.loaded(
                records=[("9", mode, str(self.rollout))]
            )
            with process_patch, lsof_patch:
                self.assertTrue(
                    presence.loaded_thread(
                        self.room,
                        self.receipt,
                        self.meta,
                    )
                )

    def test_missing_or_repeated_writable_exact_fd_is_rejected(self) -> None:
        for records in (
            [],
            [
                ("9", "u", str(self.rollout)),
                ("10", "w", str(self.rollout)),
            ],
        ):
            process_patch, lsof_patch = self.loaded(records=records)
            with process_patch, lsof_patch:
                self.assertFalse(
                    presence.loaded_thread(
                        self.room,
                        self.receipt,
                        self.meta,
                    )
                )

    def test_changed_process_or_parent_is_rejected(self) -> None:
        self.receipt["pid_birth"] = "different"
        process_patch, lsof_patch = self.loaded()
        with process_patch, lsof_patch:
            self.assertFalse(
                presence.loaded_thread(self.room, self.receipt, self.meta)
            )

        self.receipt["pid_birth"] = self.server_birth
        self.parent_command = "/usr/bin/python3 helper"
        process_patch, lsof_patch = self.loaded()
        with process_patch, lsof_patch:
            self.assertFalse(
                presence.loaded_thread(self.room, self.receipt, self.meta)
            )

    def test_discover_loaded_returns_unique_installed_receipt(self) -> None:
        process_patch, lsof_patch = self.loaded()
        with (
            mock.patch.object(
                presence,
                "_read_thread",
                return_value=self.meta,
            ),
            mock.patch.object(
                presence,
                "_pinned_server_records",
                return_value=[
                    (
                        self.server_pid,
                        self.parent_pid,
                        self.server_birth,
                    )
                ],
            ),
            process_patch,
            lsof_patch,
        ):
            receipt = presence.discover_loaded(self.room, self.thread_id)

        self.assertIsNotNone(receipt)
        self.assertEqual(receipt["caller_pid"], os.getpid())
        self.assertEqual(receipt["thread_id"], self.thread_id)
        self.assertEqual(receipt["parent_pid"], self.parent_pid)
        self.assertEqual(
            receipt["codex_home"],
            str(self.boss_home),
        )

    def test_discover_loaded_rejects_missing_or_multiple_matches(self) -> None:
        with (
            mock.patch.object(
                presence,
                "_read_thread",
                return_value=self.meta,
            ),
            mock.patch.object(
                presence,
                "_pinned_server_records",
                return_value=[],
            ),
        ):
            self.assertIsNone(
                presence.discover_loaded(self.room, self.thread_id)
            )

        records = [
            (
                self.server_pid,
                self.parent_pid,
                self.server_birth,
            ),
            (
                self.server_pid + 1,
                self.parent_pid,
                "other",
            ),
        ]
        with (
            mock.patch.object(
                presence,
                "_read_thread",
                return_value=self.meta,
            ),
            mock.patch.object(
                presence,
                "_pinned_server_records",
                return_value=records,
            ),
            mock.patch.object(
                presence,
                "loaded_thread",
                return_value=True,
            ),
        ):
            self.assertIsNone(
                presence.discover_loaded(self.room, self.thread_id)
            )

    def test_discover_loaded_hides_metadata_failures(self) -> None:
        with mock.patch.object(
            presence,
            "_read_thread",
            side_effect=ValueError("private path/details"),
        ):
            self.assertIsNone(
                presence.discover_loaded(self.room, self.thread_id)
            )

    def test_candidate_inventory_does_not_read_broad_arguments(self) -> None:
        completed = mock.Mock(
            returncode=0,
            stdout=(
                (
                    f"42 40 {self.binary}\n"
                    "43 40 /usr/bin/unrelated-sensitive-argument\n"
                ).encode()
            ),
        )
        with mock.patch.object(
            subprocess,
            "run",
            return_value=completed,
        ) as run:
            records = presence._process_records()

        self.assertEqual(
            records,
            [(42, 40, str(self.binary)), (43, 40, "/usr/bin/unrelated-sensitive-argument")],
        )
        self.assertEqual(
            run.call_args.args[0],
            ["/bin/ps", "-axo", "pid=,ppid=,comm="],
        )
        self.assertNotIn("command=", run.call_args.args[0][-1])

    def test_candidate_argv_is_read_only_for_pinned_processes(self) -> None:
        with (
            mock.patch.object(
                presence,
                "_process_records",
                return_value=[
                    (self.server_pid, self.parent_pid, str(self.binary)),
                    (999, self.parent_pid, "/usr/bin/unrelated"),
                ],
            ),
            mock.patch.object(
                native,
                "_read_process",
                side_effect=self.processes,
            ) as read_process,
        ):
            records = presence._pinned_server_records(self.room)

        self.assertEqual(
            records,
            [
                (
                    self.server_pid,
                    self.parent_pid,
                    self.server_birth,
                )
            ],
        )
        read_process.assert_called_once_with(self.server_pid)

    def test_lsof_uses_writable_field_records_and_exact_query(self) -> None:
        completed = mock.Mock(
            returncode=0,
            stdout=(
                b"p42\n"
                b"f9\n"
                b"ar\n"
                b"n/private/read-only.jsonl\n"
                b"f10\n"
                b"au\n"
                b"n/private/update.jsonl\n"
            ),
        )
        with mock.patch.object(
            subprocess,
            "run",
            return_value=completed,
        ) as run:
            records = presence._lsof_records(42)

        self.assertEqual(
            records,
            [
                ("9", "r", "/private/read-only.jsonl"),
                ("10", "u", "/private/update.jsonl"),
            ],
        )
        self.assertEqual(
            run.call_args.args[0],
            [
                "/usr/sbin/lsof",
                "-nP",
                "-a",
                "-p",
                "42",
                "-Fan",
            ],
        )
        self.assertNotIn("-i", run.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
