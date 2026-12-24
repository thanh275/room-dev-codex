"""The completed collection has one exact native BOSS inbox receipt."""

from concurrent.futures import ThreadPoolExecutor
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import devroom as ctl
from devroom_boss import BossRegistry, event_id, write_wait_receipt
from devroom_events import EventError, ListenerLease, _atomic_write_json
from devroom_telegram_report import store_owner_document


THREAD_A = "aaaa0000-0000-4000-8000-000000000001"
THREAD_B = "bbbb0000-0000-4000-8000-000000000002"
THREAD_C = "cccc0000-0000-4000-8000-000000000003"


class FilesReadyTests(unittest.TestCase):
    def setUp(self):
        room = tempfile.TemporaryDirectory()
        self.addCleanup(room.cleanup)
        self.root = Path(room.name).resolve()
        self.registry = BossRegistry(self.root)
        self.a = self.claim("alpha", THREAD_A)
        self.b = self.claim("beta", THREAD_B)
        self.files = [self.upload(self.a, 22, "first.md"), self.upload(self.a, 21, "second.json")]
        self.declaration = "  Gửi hai tệp kiểm tra 🧪.\nGiữ nguyên thứ tự và dòng cuối.\n"

    def claim(self, name, thread):
        source = self.root / name
        source.mkdir()
        return self.registry.claim(thread, source)

    def upload(self, record, update_id, name):
        contents = b'{"checked":true}\n' if name.endswith(".json") else "# Kiểm tra\n".encode()
        with mock.patch("export_handover._scan_staged_files"):
            metadata = store_owner_document(self.root, record["project_id"], update_id, name, contents)
        return dict(metadata, update_id=update_id, telegram_message_id=100 + update_id,
                    caption="  Tệp đã duyệt \n")

    def enqueue(self, record=None, **changes):
        request = {"collection_id": "collection-1", "owner_epoch": "owner-1",
                   "declaration_text": self.declaration, "declaration_update_id": 20,
                   "declaration_message_id": 120, "files": self.files}
        request.update(changes)
        return self.registry.enqueue_files_ready(record or self.a, **request)

    def cli(self, record, *args):
        stdout = io.StringIO()
        with (mock.patch.object(ctl, "ROOT", self.root), mock.patch.dict(os.environ, {
            "CODEX_HOME": str(self.root / "config/codex/boss"), "CODEX_THREAD_ID": record["thread_id"],
        }), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO())):
            code = ctl.main(list(args))
        return code, stdout.getvalue()

    def test_only_exact_boss_gets_full_ordered_collection_and_acknowledges(self):
        event = self.enqueue()
        expect_id = event_id("telegram-files-ready", self.a["project_id"], "owner-1", "collection-1")
        self.assertEqual(event["event_id"], expect_id)
        self.assertEqual(event["type"], "FILES_READY")
        self.assertEqual(event["summary"], self.declaration)
        self.assertEqual(event["declaration_text"], self.declaration)
        self.assertEqual(event["files"], self.files)
        self.assertEqual(event["declaration_message_id"], 120)
        self.assertEqual(event["declaration_update_id"], 20)
        self.assertEqual(event["source"], "paired_telegram_owner")
        self.assertEqual(event["intent"], "file_collection")
        for field in ("project_id", "boss_id", "thread_id", "session_id", "generation"):
            self.assertEqual(event[field], self.a[field])

        code, output = self.cli(self.a, "inbox", "--json")
        self.assertEqual(code, 0)
        listing = json.loads(output)
        self.assertEqual(listing[0]["delivery"]["state"], "pending")
        self.assertEqual(listing[0]["collection_id"], "collection-1")
        self.assertEqual(listing[0]["file_count"], 2)
        _, second_listing = self.cli(self.b, "inbox", "--json")
        self.assertEqual(json.loads(second_listing), [])
        self.assertEqual(self.cli(self.a, "boss", "ack", expect_id)[0], 2)

        code, output = self.cli(self.a, "watch", "--timeout", "0.1")
        self.assertEqual(code, 0)
        delivered = json.loads(output)
        self.assertEqual(delivered["files"], self.files)
        self.assertEqual(delivered["declaration_text"], self.declaration)
        self.assertEqual(delivered["delivery"]["thread_id"], THREAD_A)
        self.assertEqual(self.cli(self.b, "boss", "ack", expect_id)[0], 2)
        code, output = self.cli(self.a, "boss", "ack", expect_id)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output)["status"], "ACKNOWLEDGED")
        self.assertEqual(self.enqueue()["delivery"]["state"], "acknowledged")
        self.assertEqual(self.registry.inbox(self.a["project_id"]).pending(), [])

    def test_racing_and_replayed_collection_writes_one_immutable_event(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            first, second = list(pool.map(lambda _: self.enqueue(), range(2)))
        self.assertEqual(first, second)
        self.assertEqual(len(self.registry.inbox(self.a["project_id"]).pending()), 1)
        with self.assertRaisesRegex(EventError, "replay"):
            self.enqueue(files=list(reversed(self.files)))
        with self.assertRaisesRegex(EventError, "replay"):
            self.enqueue(declaration_text="Nội dung khác")
        self.assertNotEqual(self.enqueue(owner_epoch="owner-2")["event_id"], first["event_id"])

    def test_pending_files_block_handoff_and_old_generation_can_never_transfer(self):
        pending = self.enqueue()
        with self.assertRaisesRegex(EventError, "handing off"):
            self.registry.handoff(self.a, THREAD_C)
        with self.assertRaisesRegex(EventError, "different BOSS session"):
            self.registry.deliver(dict(self.a, generation=2), pending)
        self.assertEqual(self.cli(self.a, "watch", "--timeout", "0.1")[0], 0)
        self.assertEqual(self.cli(self.a, "boss", "ack", pending["event_id"])[0], 0)
        new = self.registry.handoff(self.a, THREAD_C)

        with self.assertRaisesRegex(EventError, "different BOSS session"):
            self.enqueue(collection_id="declared-before-handoff")
        with self.assertRaisesRegex(EventError, "replay"):
            self.enqueue(record=new)
        self.assertEqual(self.cli(new, "boss", "ack", pending["event_id"])[0], 2)
        self.assertEqual(self.registry.inbox(new["project_id"]).pending(), [])

    def test_invalid_paths_hashes_and_duplicate_updates_never_make_an_event(self):
        cross_project = self.upload(self.b, 31, "foreign.md")
        invalid = [
            dict(self.files[1], relative_path="../second.json"),
            dict(self.files[1], sha256="f" * 64),
            dict(self.files[1], bytes=True),
            cross_project,
            self.files[0],
        ]
        for item in invalid:
            with self.subTest(item=item):
                with self.assertRaises(EventError):
                    self.enqueue(files=[self.files[0], item])
        source = self.root / self.files[1]["relative_path"]
        source.unlink()
        source.symlink_to(self.root / cross_project["relative_path"])
        with self.assertRaisesRegex(EventError, "verify all"):
            self.enqueue()
        self.assertEqual(self.registry.inbox(self.a["project_id"]).pending(), [])

    def test_legacy_or_stale_active_wait_cannot_receive_new_event_type(self):
        inbox = self.registry.inbox(self.a["project_id"])
        self.assertTrue(self.registry.files_ready_supported(self.a))
        self.assertFalse(inbox.listener_lock_path.exists())
        self.assertFalse(self.registry.files_ready_supported(dict(self.a, generation=2)))

        with ListenerLease(inbox):
            lock_text = inbox.listener_lock_path.read_bytes()
            self.assertFalse(self.registry.files_ready_supported(self.a))
            path = inbox.room_dir / "active_wait.json"
            _atomic_write_json(path, {"id": "legacy", "boss_id": self.a["boss_id"], "thread_id": THREAD_A})
            self.assertFalse(self.registry.files_ready_supported(self.a))
            self.assertEqual(inbox.listener_lock_path.read_bytes(), lock_text)

            write_wait_receipt(inbox, self.a)
            self.assertFalse(self.registry.files_ready_supported(self.a))
            write_wait_receipt(inbox, dict(self.a, files_ready=True))
            exact = json.loads(path.read_bytes())
            self.assertTrue(self.registry.files_ready_supported(self.a))
            for field, stale in (("pid", os.getpid() + 1), ("session_id", THREAD_B), ("generation", 2)):
                with self.subTest(field=field):
                    _atomic_write_json(path, dict(exact, **{field: stale}))
                    self.assertFalse(self.registry.files_ready_supported(self.a))

        self.assertTrue(self.registry.files_ready_supported(self.a))


if __name__ == "__main__":
    unittest.main()
