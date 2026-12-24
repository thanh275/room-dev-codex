"""Gateway integration for the menu, file receipts, and staged Owner files."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock
from xml.etree import ElementTree

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from devroom_boss import BossRegistry
from devroom_telegram import Gateway, native_loop
from devroom_telegram_api import TelegramAPI, TelegramError
from devroom_telegram_menu import COMMANDS, HELP, register_menu

THREAD = "aaaa0000-0000-4000-8000-000000000001"


class Bot:
    def __init__(self):
        self.menus = {}
        self.files = {}
        self.calls = []
        self.fail_upload = False
        self.fail_download = False

    def call(self, method, payload, *, document=None):
        self.calls.append((method, payload, document))
        if method == "getMyCommands":
            return self.menus.get((payload["scope"]["chat_id"], payload["language_code"]), [])
        if method == "setMyCommands":
            self.menus[payload["scope"]["chat_id"], payload["language_code"]] = payload["commands"]
            return True
        if method == "sendDocument":
            if self.fail_upload:
                self.fail_upload = False
                raise TelegramError(ambiguous=True)
            file_id = payload.get("document") or f"fake-id-{len(self.calls)}"
            if document:
                self.files[file_id] = document[1]
            return {"message_id": len(self.calls), "document": {
                "file_id": file_id, "file_size": len(self.files[file_id]),
            }}
        rendered = payload.get("text")
        if isinstance(rendered, str):
            rendered = "".join(ElementTree.fromstring("<message>" + rendered + "</message>").itertext())
        return {"message_id": len(self.calls), "text": rendered, "entities": []}

    def download_file(self, file_id, limit, *, stop=None):
        if self.fail_download:
            self.fail_download = False
            raise TelegramError(ambiguous=True)
        return self.files[file_id]


class GatewayV2Tests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.registry = BossRegistry(self.root)
        source = self.root / "project"
        source.mkdir()
        self.owner = self.registry.claim(THREAD, source)
        self.project = self.owner["project_id"]
        self.gateway = Gateway(self.root)
        self.addCleanup(self.gateway.db.close)
        self.gateway.bot({"id": 42, "is_bot": True})
        self.bot = Bot()
        self.update = 0
        self.send(text="/start " + self.gateway.pair())

    def send(self, *, user=50, **fields):
        self.update += 1
        update = {"update_id": self.update, "message": {
            "date": int(time.time()), "from": {"id": user, "is_bot": False, "language_code": "vi"},
            "chat": {"id": user, "type": "private"}, "message_id": 200 + self.update, **fields,
        }}
        self.gateway.process(update)
        return update

    def env(self):
        return mock.patch.dict(os.environ, {"CODEX_THREAD_ID": THREAD,
                               "CODEX_HOME": str(self.root / "config/codex/boss")})

    def test_owner_menu_once_per_catalog_scope_and_argument_guard(self):
        result = register_menu(self.bot, self.gateway)
        self.assertEqual(result["status"], "VERIFIED")
        self.assertEqual(set(self.bot.menus), {(50, ""), (50, "vi")})
        self.assertEqual([row["command"] for row in self.bot.menus[(50, "vi")]], [item[0] for item in COMMANDS])
        self.assertIn("/resources", HELP)
        count = len(self.bot.calls)
        self.assertEqual(register_menu(self.bot, self.gateway), {"status": "CURRENT"})
        self.assertEqual(len(self.bot.calls), count)
        self.send(text="/select " + self.project)
        self.send(text="/pause")
        self.assertEqual(self.registry.inbox(self.project).pending(), [])
        self.assertEqual(register_menu(self.bot, self.gateway, verify=True)["status"], "VERIFIED")

    def test_resources_command_is_compact_single_safe_message_with_many_rows(self):
        self.gateway.flush(self.bot)
        checkpoint = self.registry.checkpoint(self.project)
        self.registry.checkpoint_path(self.project).write_text(json.dumps(
            dict(checkpoint, display_name="Alpha <R&D> & Co")))
        hidden = "hidden-fixture-0123456789ab"
        visibility = self.root / "config" / "telegram-project-visibility.json"
        visibility.parent.mkdir(parents=True, exist_ok=True)
        visibility.write_text(json.dumps({
            "schema_version": 1,
            "hidden_project_ids": [hidden],
        }), encoding="utf-8")
        active = [
            {"task_id": f"task-{index:03d}",
             "lines": [f"dòng-{index:03d} <giữ nguyên> & dữ liệu"]}
            for index in range(120)
        ]
        waiting = [
            {"task_id": f"wait-{index:03d}", "lines": [f"chờ {index}"]}
            for index in range(120)
        ]
        projects = {
            self.project: {
                "allocated": ["laboratory", "docker:shared"],
                "active": active,
                "waiting": waiting,
            },
            hidden: {
                "allocated": [],
                "active": [{"task_id": "hidden-task", "lines": ["không được hiện"]}],
                "waiting": [],
            },
        }
        for index in range(30):
            projects[f"extra-project-{index:03d}"] = {
                "allocated": [],
                "active": [{"task_id": f"extra-{index:03d}", "lines": []}],
                "waiting": [{"task_id": f"extra-wait-{index:03d}", "lines": []}],
            }
        snapshot = {
            "measured_at": "2026-12-10T03:00:00Z",
            "metrics": ["không dùng trong chế độ gọn"],
            "projects": projects,
            "locks": [f"LAB <maintenance> & fixture {index}" for index in range(40)],
            "summary": {
                "measured_at_utc7": "10/12 10:00 UTC+7",
                "usage": {
                    "cpu": {"used": 3.5, "total": 12, "grant_headroom": 6},
                    "memory": {
                        "used": 106496,
                        "total": 131072,
                        "available": 40960,
                        "free": 24576,
                        "speculative": 2048,
                        "inactive": 14336,
                        "reclaimable": 16384,
                        "grant_headroom": 8192,
                        "pressure": "normal",
                    },
                    "disk": {
                        "used": 524288,
                        "total": 1048576,
                        "free": 524288,
                        "grant_headroom": 409600,
                    },
                },
                "counts": {"projects": 31, "running": 120, "waiting": 120, "locks": 40},
                "blockers": [
                    {
                        "project_id": self.project,
                        "task_id": "DEMO R05 <RB-01>",
                        "kind": "resource",
                        "reason": "thiếu <RAM> & khóa Docker",
                    },
                    {
                        "project_id": hidden,
                        "task_id": "hidden-blocker",
                        "kind": "lab",
                        "reason": "không được hiện",
                    },
                    {
                        "project_id": self.project,
                        "task_id": "S1 Owner Live Docker holder",
                        "kind": "holder",
                        "reason": "chờ Docker fixture",
                    },
                ],
                "lock_entries": [
                    {"project_id": self.project, "kind": "admission"},
                    {"project_id": hidden, "kind": "admission"},
                    {"kind": "lab"},
                ],
                "remaining_waiting": 0,
                "detail_commands": ["/workers", "/status"],
            },
        }
        module = types.ModuleType("devroom_resource_snapshot")
        module.resource_dashboard = lambda root: snapshot
        before = len(self.bot.calls)
        command = self.send(text="/resources")
        with mock.patch.dict(sys.modules, {"devroom_resource_snapshot": module}):
            self.gateway.flush(self.bot)
        messages = []
        for method, payload, _ in self.bot.calls[before:]:
            if method != "sendMessage":
                continue
            self.assertEqual(payload["parse_mode"], "HTML")
            document = ElementTree.fromstring("<message>" + payload["text"] + "</message>")
            messages.append(("".join(document.itertext()), payload["text"]))
        self.assertEqual(len(messages), 1)
        text, markup = messages[0]
        self.assertLessEqual(len(text.encode("utf-16-le")) // 2, 1300)
        self.assertGreaterEqual(len(text.splitlines()), 10)
        self.assertLessEqual(len(text.splitlines()), 15)
        self.assertIn("Alpha <R&D> & Co", text)
        self.assertIn("DEMO R05 <RB-01>", text)
        self.assertIn("thiếu <RAM> & khóa Docker", text)
        self.assertIn("S1 Owner Live Docker holder", text)
        self.assertIn("RAM dùng thực 104 GiB/128 GiB", text)
        self.assertIn("RAM khả dụng 40 GiB", text)
        self.assertIn("áp lực bình thường", text)
        self.assertNotIn("inactive", text)
        self.assertIn("Đo 10/12 10:00 UTC+7", text)
        self.assertNotIn("task-000", text)
        self.assertNotIn("hidden-task", text)
        self.assertNotIn("hidden-blocker", text)
        self.assertNotIn("không được hiện", text)
        self.assertNotIn("Phần ", text)
        self.assertNotIn(str(self.root), text)
        self.assertNotIn(self.project, text)
        self.assertNotIn("<RB-01>", markup)
        self.assertNotIn("<RAM>", markup)
        self.assertIn("&lt;RB-01&gt;", markup)
        self.assertIn("&lt;RAM&gt;", markup)
        queued = self.gateway.db.execute("SELECT COUNT(*) FROM outbound").fetchone()[0]
        with mock.patch.dict(sys.modules, {"devroom_resource_snapshot": module}):
            self.gateway.process(command)
            self.gateway.flush(self.bot)
        self.assertEqual(self.gateway.db.execute("SELECT COUNT(*) FROM outbound").fetchone()[0], queued)

    def test_resources_command_is_owner_only_and_fails_closed_without_facade(self):
        before = self.gateway.db.execute("SELECT COUNT(*) FROM outbound").fetchone()[0]
        self.send(user=99, text="/resources")
        self.assertEqual(self.gateway.db.execute("SELECT COUNT(*) FROM outbound").fetchone()[0], before)
        self.send(text="/resources")
        with mock.patch.dict(sys.modules, {"devroom_resource_snapshot": None}):
            self.gateway.flush(self.bot)
        text = next("".join(ElementTree.fromstring("<message>" + payload["text"] + "</message>").itertext())
                    for method, payload, _ in reversed(self.bot.calls)
                    if method == "sendMessage" and "Tài nguyên phòng" in payload.get("text", ""))
        self.assertIn("Chưa đọc được ảnh chụp tài nguyên", text)

    def test_status_keeps_compact_resource_receipt_across_later_sends(self):
        self.gateway.flush(self.bot)
        self.assertEqual(self.gateway.status()["resource_receipt"], {"status": "NONE"})

        other_epoch = "bbbbbbbbbbbbbbbbbbbbbbbb"
        with self.gateway.db:
            self.gateway.db.execute("""
                INSERT INTO outbound
                    (id,epoch,chat,text,status,telegram_message,parse_mode,payload,receipt)
                VALUES(?,?,?,?,?,?,?,?,?)
            """, (f"{other_epoch}:reply-999", other_epoch, 51, "<b>Tài nguyên phòng</b>",
                  "SENT", 999, "HTML", json.dumps({"view": "/resources"}),
                  json.dumps({"message_id": 999, "at": time.time(), "utf16_units": 19,
                              "text_matches": True, "content_matches": True})))
        self.assertEqual(self.gateway.status()["resource_receipt"], {"status": "NONE"})

        module = types.ModuleType("devroom_resource_snapshot")
        module.resource_dashboard = lambda root: {"projects": {}, "summary": {}}
        command = self.send(text="/resources")
        with mock.patch.dict(sys.modules, {"devroom_resource_snapshot": module}):
            self.gateway.flush(self.bot)
        owner = self.gateway.get("owner")
        row = self.gateway.db.execute("""
            SELECT id,text,telegram_message,receipt FROM outbound
            WHERE epoch=? AND chat=? AND payload=? ORDER BY rowid DESC LIMIT 1
        """, (owner["epoch"], owner["chat"], json.dumps({"view": "/resources"}))).fetchone()
        calls = len(self.bot.calls)
        receipt = self.gateway.status()["resource_receipt"]
        stored = json.loads(row["receipt"])
        self.assertEqual(set(receipt), {
            "status", "at", "message_id", "text_matches", "content_matches",
            "line_count", "utf16_units",
        })
        self.assertEqual(receipt["status"], "SENT")
        self.assertEqual(receipt["at"], stored["at"])
        self.assertEqual(receipt["message_id"], row["telegram_message"])
        self.assertIs(type(receipt["message_id"]), int)
        self.assertIs(receipt["text_matches"], True)
        self.assertIs(receipt["content_matches"], True)
        self.assertEqual(receipt["line_count"], len(row["text"].splitlines()))
        self.assertEqual(receipt["utf16_units"], stored["utf16_units"])
        self.assertNotIn(row["id"], json.dumps(receipt))
        self.assertNotIn(owner["epoch"], json.dumps(receipt))
        # The timestamp is checked against the stored receipt above. Its
        # decimal digits can coincidentally match the synthetic chat ID.
        receipt_without_time = {key: value for key, value in receipt.items() if key != "at"}
        self.assertNotIn(str(owner["chat"]), json.dumps(receipt_without_time))
        self.assertNotIn(row["text"], json.dumps(receipt))

        self.registry.notice(self.owner, "BOSS_MESSAGE", "Thông báo không liên quan", key="later-notice")
        self.gateway.sync_notifications()
        self.gateway.flush(self.bot)
        self.assertGreater(len(self.bot.calls), calls)
        self.assertNotEqual(self.gateway.status()["last_send"]["at"], receipt["at"])
        self.assertEqual(self.gateway.status()["resource_receipt"], receipt)

        with self.gateway.db:
            self.gateway.db.execute(
                "UPDATE outbound SET status='UNKNOWN',telegram_message=NULL,receipt=? WHERE id=?",
                ("not-json", row["id"]))
        malformed = self.gateway.status()["resource_receipt"]
        self.assertEqual(malformed["status"], "UNKNOWN")
        self.assertIsNone(malformed["at"])
        self.assertIsNone(malformed["message_id"])
        self.assertIsNone(malformed["text_matches"])
        self.assertIsNone(malformed["content_matches"])
        self.assertIsNone(malformed["utf16_units"])

    def test_pause_and_resume_preserve_raw_owner_text_with_existing_intent(self):
        pause_text = f"/pause {self.project}"
        resume_text = f"/resume {self.project}"
        self.send(text=pause_text)
        self.send(text=resume_text)

        pending = self.registry.inbox(self.project).pending()
        events = {event["intent"]: event for event in pending}
        self.assertEqual(events["checkpoint_then_pause"]["summary"],
                         "Lưu checkpoint và tạm dừng dự án an toàn.")
        self.assertEqual(events["checkpoint_then_pause"]["original_text"], pause_text)
        self.assertEqual(events["resume_project"]["summary"], "Tiếp tục dự án từ checkpoint.")
        self.assertEqual(events["resume_project"]["original_text"], resume_text)

    def test_manifest_then_separate_document_retries_without_duplicate_event(self):
        data = "Nội dung kiểm thử\n".encode()
        file = {"file_id": "x-only-approved", "file_name": "thu.txt", "file_size": len(data)}
        self.bot.files[file["file_id"]] = data
        self.registry.notice(self.owner, "BOSS_MESSAGE", "Khai báo tệp", key="collect")
        self.gateway.sync_notifications()
        self.gateway.flush(self.bot)
        anchor = self.gateway.db.execute(
            "SELECT telegram_message FROM outbound WHERE project=? ORDER BY rowid DESC LIMIT 1",
            (self.project,)).fetchone()["telegram_message"]
        self.send(text="thu.txt", reply_to_message={"message_id": anchor})
        collection = self.gateway.db.execute(
            "SELECT id FROM file_collections WHERE project=? AND state='OPEN'", (self.project,)).fetchone()
        self.assertIsNotNone(collection)
        self.send(caption="Đính kèm\nTiếng Việt", document=file)
        self.bot.fail_download = True
        self.gateway.receive_file(self.bot)
        self.assertEqual(self.registry.inbox(self.project).pending(), [])
        with self.gateway.db:
            self.gateway.db.execute("UPDATE incoming_files SET due=0")
        with mock.patch("export_handover._scan_staged_files"):
            self.gateway.receive_file(self.bot)
            self.gateway.sync_ready_collections()
        self.gateway.receive_file(self.bot)
        event, = self.registry.inbox(self.project).pending()
        attachment, = event["files"]
        self.assertEqual(event["type"], "FILES_READY")
        self.assertEqual(event["collection_id"], collection["id"])
        self.assertEqual(attachment["caption"], "Đính kèm\nTiếng Việt")
        self.assertEqual(attachment["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual((self.root / attachment["relative_path"]).read_bytes(), data)

    def test_conflicting_manifests_require_fresh_select_then_separate_document(self):
        second_thread = "bbbb0000-0000-4000-8000-000000000002"
        second_source = self.root / "second-project"
        second_source.mkdir()
        second = self.registry.claim(second_thread, second_source)
        second_project = second["project_id"]
        self.registry.notice(self.owner, "BOSS_MESSAGE", "Khai báo tệp A", key="collect-a")
        self.registry.notice(second, "BOSS_MESSAGE", "Khai báo tệp B", key="collect-b")
        self.gateway.sync_notifications()
        self.gateway.flush(self.bot)
        anchors = {
            row["project"]: row["telegram_message"]
            for row in self.gateway.db.execute(
                "SELECT project,telegram_message FROM outbound WHERE project IN (?,?) "
                "AND telegram_message IS NOT NULL",
                (self.project, second_project),
            )
        }
        self.send(text="shared.txt", reply_to_message={"message_id": anchors[self.project]})
        self.send(text="shared.txt", reply_to_message={"message_id": anchors[second_project]})
        data = b"selected fixture\n"
        file = {"file_id": "shared-approved", "file_name": "shared.txt", "file_size": len(data)}
        self.bot.files[file["file_id"]] = data
        self.send(document=file)
        self.gateway.flush(self.bot)
        prompt = next(payload["text"] for method, payload, _ in self.bot.calls
                      if method == "sendMessage" and "Tên tệp trùng" in payload.get("text", ""))
        self.assertEqual(prompt.count("/select "), 2)
        self.assertIn("Chọn đúng dự án", prompt)

        self.send(text="/select " + second_project)
        self.send(document=file)
        with mock.patch("export_handover._scan_staged_files"):
            self.gateway.receive_file(self.bot)
            self.gateway.sync_ready_collections()
        event, = self.registry.inbox(second_project).pending()
        attachment, = event["files"]
        self.assertEqual(event["project_id"], second_project)
        self.assertEqual(attachment["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(self.registry.inbox(self.project).pending(), [])

    def test_legacy_pending_file_is_retired_without_download_or_dispatch(self):
        with self.gateway.db:
            self.gateway.db.execute("DELETE FROM settings WHERE name='incoming_files_collection_id_v4'")
            self.gateway.db.execute("""
                INSERT INTO incoming_files(update_id,epoch,project,payload)
                VALUES(?,?,?,?)
            """, (900, self.gateway.get("owner")["epoch"], self.project,
                  json.dumps({"filename": "old.txt", "file_id": "legacy"})))
        self.gateway._retire_legacy_incoming_files()
        row = self.gateway.db.execute("SELECT status,payload FROM incoming_files WHERE update_id=900").fetchone()
        self.assertEqual((row["status"], row["payload"]), ("RETIRED", "{}"))
        self.assertIs(self.gateway.get("incoming_files_collection_id_v4"), True)
        with self.gateway.db:
            self.gateway.db.execute("""
                INSERT INTO incoming_files(update_id,epoch,project,payload)
                VALUES(?,?,?,?)
            """, (901, self.gateway.get("owner")["epoch"], self.project,
                  json.dumps({"filename": "later.txt", "file_id": "legacy-later"})))
        self.gateway._retire_legacy_incoming_files()
        later = self.gateway.db.execute(
            "SELECT status FROM incoming_files WHERE update_id=901").fetchone()["status"]
        self.assertEqual(later, "PENDING")
        calls = len(self.bot.calls)
        self.gateway.receive_file(self.bot)
        self.assertEqual(len(self.bot.calls), calls)
        retired_later = self.gateway.db.execute(
            "SELECT status FROM incoming_files WHERE update_id=901").fetchone()["status"]
        self.assertEqual(retired_later, "RETIRED")
        self.assertEqual(self.registry.inbox(self.project).pending(), [])

    def test_native_wake_error_is_recorded_without_escaping_worker(self):
        stop = threading.Event()
        fake = types.SimpleNamespace()
        received = []

        def fail(_root, *, stop):
            received.append(stop)
            stop.set()
            raise RuntimeError("synthetic native failure")

        fake.wake_tick = fail
        with mock.patch.dict(sys.modules, {"devroom_native_wake": fake}):
            native_loop(self.root, stop)
        self.assertEqual(self.gateway.get("last_native_error"), "RuntimeError")
        self.assertEqual(received, [stop])

    def test_unknown_attachment_explicit_recovery_and_held_sibling(self):
        reports = self.registry.checkpoint_path(self.project).parent / "reports"
        reports.mkdir()
        (reports / "telegram-allowlist.json").write_text(
            '{"schema_version":1,"paths":["report.md","missing.json"]}', encoding="utf-8")
        data = b"# Fixture\n"
        (reports / "report.md").write_bytes(data)
        with mock.patch("export_handover._scan_staged_files"):
            notice = self.registry.notice(
                self.owner, "BOSS_FINAL", "Đã xem báo cáo", key="attachments",
                body="Chi tiết & <A>\n" * 350, attachments=["report.md", "missing.json"],
            )
        self.bot.fail_upload = True
        self.gateway.sync_notifications()
        self.gateway.flush(self.bot)
        with self.env():
            sent = self.gateway.receipt(notice["event_id"])["deliveries"]
        self.assertEqual(sent[-2]["status"], "UNKNOWN")
        self.assertEqual(sent[-1]["receipt"]["artifact_status"], "HELD")
        warning = next(i for i, (_, payload, _) in enumerate(self.bot.calls, 1)
                       if "Reply bằng /report" in payload.get("text", ""))
        for _ in range(2):
            self.send(text="/report", reply_to_message={"message_id": warning})
        self.gateway.flush(self.bot)
        uploads = [entry for entry in self.bot.calls if entry[0] == "sendDocument"]
        self.assertEqual(len(uploads), 2)
        self.assertEqual(uploads[0][2], uploads[1][2])
        with self.env():
            file, missing = self.gateway.verify_attachments(self.bot, notice["event_id"])["attachments"]
        self.assertEqual(file["status"], "VERIFIED")
        self.assertEqual(file["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(missing["status"], "REJECTED")

    def test_download_rejects_noncanonical_api_file_path_before_network(self):
        api = TelegramAPI("1:" + "a" * 35)
        with mock.patch.object(TelegramAPI, "call", return_value={"file_path": "../file", "file_size": 5}):
            with self.assertRaises(TelegramError):
                api.download_file("valid_fixture_id", 5)
