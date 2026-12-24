"""Exercise file collection through Telegram's Gateway and the durable BOSS inbox."""
import hashlib
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from test_telegram_gateway import Bot, THREAD
from devroom_boss import BossRegistry
from devroom_telegram import Gateway


class FileCollectionGatewayTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.addCleanup(lambda: self.gateway.db.close())
        self.registry = BossRegistry(self.root)
        self.gateway = Gateway(self.root)
        self.gateway.bot({"id": 42, "is_bot": True})
        self.bot = Bot()
        self.update = 0
        self.send(text="/start " + self.gateway.pair())
        self.a, self.anchor_a = self.project("project-a", THREAD)

    def project(self, name, thread):
        workspace = self.root / name
        workspace.mkdir()
        record = self.registry.claim(thread, workspace)
        self.registry.notice(record, "PLAN", "Fixture", key="files-fixture")
        self.gateway.sync_notifications()
        self.gateway.flush(self.bot)
        return record, {"message_id": len(self.bot.calls), "from": {"id": 42}}

    def send(self, *, user=50, **fields):
        self.update += 1
        update = {"update_id": self.update, "message": {
            "date": int(time.time()), "from": {"id": user, "is_bot": False},
            "chat": {"id": user, "type": "private"}, "message_id": 200 + self.update, **fields,
        }}
        self.gateway.process(update)
        return update

    def file(self, name, data, **fields):
        key = f"sample-{self.update + 1}"
        self.bot.files[key] = data
        return self.send(document={"file_id": key, "file_name": name, "file_size": len(data),
                                   "file_unique_id": hashlib.sha256(data).hexdigest()}, **fields)

    def drain_file(self):
        with patch("export_handover._scan_staged_files"):
            self.gateway.receive_file(self.bot)
        self.gateway.sync_ready_collections()

    def pending(self, record):
        return self.registry.inbox(record["project_id"]).pending()

    def test_manifest_out_of_order_restart_and_partial_wake(self):
        declaration = "một.txt\nhai.txt"
        declared = self.send(text=declaration, reply_to_message=self.anchor_a)
        second = self.file("hai.txt", b"second", caption="Tệp thứ hai")
        self.drain_file()
        self.assertEqual(self.pending(self.a), [])
        self.gateway.db.close()
        self.gateway = Gateway(self.root)
        self.gateway.process(second)
        self.file("một.txt", b"outside", user=51)
        self.file("unexpected.txt", b"outside")
        self.drain_file()
        self.assertEqual(self.pending(self.a), [])

        first = self.file("một.txt", b"first")
        with patch.object(self.gateway.registry, "files_ready_supported", return_value=False):
            self.drain_file()
        self.assertEqual(self.pending(self.a), [])
        self.gateway.sync_ready_collections()
        self.gateway.process(first)
        self.file("hai.txt", b"second")
        self.drain_file()
        ready, = self.pending(self.a)
        self.assertEqual(ready["type"], "FILES_READY")
        for field in ("project_id", "boss_id", "thread_id", "session_id", "generation"):
            self.assertEqual(ready[field], self.a[field])
        self.assertEqual(ready["declaration_text"], declaration)
        self.assertEqual(ready["declaration_message_id"], declared["message"]["message_id"])
        self.assertEqual([item["filename"] for item in ready["files"]], ["một.txt", "hai.txt"])
        for item, data in zip(ready["files"], (b"first", b"second")):
            self.assertEqual(item["sha256"], hashlib.sha256(data).hexdigest())
            self.assertEqual((self.root / item["relative_path"]).read_bytes(), data)
        self.assertEqual(ready["files"][1]["caption"], "Tệp thứ hai")
        self.assertEqual(ready["files"][1]["telegram_message_id"], second["message"]["message_id"])

    def test_same_filename_requires_explicit_project_after_challenge(self):
        b, anchor_b = self.project("project-b", "aaaa0000-0000-4000-8000-000000000002")
        self.send(text="shared.txt", reply_to_message=self.anchor_a)
        self.send(text="shared.txt", reply_to_message=anchor_b)
        self.send(text=f"/select {self.a['project_id']}")
        self.file("shared.txt", b"belongs to second")
        self.drain_file()
        self.assertEqual(self.pending(self.a), [])
        self.assertEqual(self.pending(b), [])
        self.gateway.flush(self.bot)
        prompt = self.bot.calls[-1][1]["text"]
        self.assertIn("Tên tệp trùng", prompt)
        self.assertIn("/select Project a", prompt)
        self.assertIn("/select Project b", prompt)

        self.send(text=f"/select {b['project_id']}")
        self.file("shared.txt", b"belongs to second")
        self.drain_file()
        event, = self.pending(b)
        self.assertEqual(event["thread_id"], b["thread_id"])
        self.assertEqual(self.pending(self.a), [])
        self.send(text="/files_cancel", reply_to_message=self.anchor_a)
        self.gateway.flush(self.bot)
        self.assertTrue(any("Đã hủy phiên chờ" in data.get("text", "") for _, data, _ in self.bot.calls))

    def test_old_notification_cannot_open_manifest_for_new_boss(self):
        original_id = self.a["project_id"]
        new_thread = "aaaa0000-0000-4000-8000-000000000098"
        with patch.object(self.gateway.registry, "snapshot", return_value={
            original_id: dict(self.a, thread_id=new_thread, session_id=new_thread, generation=2),
        }):
            self.send(text="/files\ninput.txt", reply_to_message=self.anchor_a)
            self.gateway.flush(self.bot)
            self.assertIn("BOSS hiện tại", self.bot.calls[-1][1]["text"])
        self.assertEqual(self.pending(self.a), [])
        self.assertEqual(self.gateway.collections.status(self.gateway.get("owner"), self.registry.snapshot()), [])
