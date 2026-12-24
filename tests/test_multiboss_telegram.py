"""Offline integration fixtures across controller, registry and Gateway."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
from xml.etree import ElementTree

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import devroom as ctl
import devroom_telegram as telegram
from devroom_admission import AdmissionError, AdmissionStore
from devroom_boss import BossRegistry, EventError, thread_identity, write_wait_receipt
from devroom_events import ListenerLease
from devroom_telegram import Gateway
from devroom_telegram_api import TelegramError, contains_telegram_token, read_token
from devroom_telegram_report import ReportError, report_document
from launch_boss import open_workspace, room_paths

THREAD_A = "aaaa0000-0000-4000-8000-000000000001"
THREAD_B = "bbbb0000-0000-4000-8000-000000000002"
THREAD_C = "cccc0000-0000-4000-8000-000000000003"
THREAD_D = "dddd0000-0000-4000-8000-000000000004"


class BotFixture:
    def __init__(self, failure=None):
        self.sent = []
        self.failure = failure

    def call(self, method, payload, **kwargs):
        self.sent.append((method, payload, kwargs))
        if self.failure:
            raise self.failure
        if method in {"answerCallbackQuery", "editMessageReplyMarkup"}:
            return True
        return {"message_id": len(self.sent)}


class MultiBossTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name).resolve()
        self.registry = BossRegistry(self.root)
        self.a = self.claim(THREAD_A, "alpha")
        self.b = self.claim(THREAD_B, "beta")
        self.gateway = self.open_gateway()
        self.bot = BotFixture()
        self.gateway.bot({"id": 9001, "is_bot": True})
        self.update_id = 0

    def open_gateway(self):
        gateway = Gateway(self.root)
        self.addCleanup(gateway.db.close)
        return gateway

    def claim(self, thread, folder):
        source = self.root / folder
        source.mkdir(exist_ok=True)
        return self.registry.claim(thread, source)

    def update(self, text, *, user=50, **fields):
        self.update_id += 1
        return {"update_id": self.update_id, "message": {
            "date": int(time.time()), "from": {"id": user, "is_bot": False},
            "chat": {"id": user, "type": "private"}, "text": text, **fields,
        }}

    def callback(self, message_id, data, *, user=50):
        self.update_id += 1
        return {"update_id": self.update_id, "callback_query": {
            "id": f"fixture-{self.update_id}", "from": {"id": user, "is_bot": False}, "data": data,
            "message": {"message_id": message_id, "chat": {"id": 50, "type": "private"},
                        "from": {"id": 9001, "is_bot": True}},
        }}

    def publish_question(self, boss, key, text, *options, reason="Cần xác nhận để tiếp tục.",
                         recommendation=None):
        args = ["boss", "question", key, text, "--reason", reason]
        for option in options:
            args.extend(["--option", option])
        if recommendation:
            args.extend(["--recommendation", recommendation])
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(self.boss_command(boss, *args), 0)
        return json.loads(output.getvalue())["question_id"]

    def sent_question(self, question):
        row = self.gateway.db.execute(
            "SELECT telegram_message FROM outbound WHERE question=? AND status='SENT' ORDER BY rowid DESC",
            (question,),
        ).fetchone()
        self.assertIsNotNone(row)
        message_id = row["telegram_message"]
        method, payload, _ = self.bot.sent[message_id - 1]
        self.assertEqual(method, "sendMessage")
        return message_id, payload

    def pair(self):
        code = self.gateway.pair()
        self.gateway.process(self.update("/start " + code))

    def boss_command(self, boss, *arguments):
        with mock.patch.object(ctl, "ROOT", self.root), mock.patch.dict(os.environ, {
            "CODEX_HOME": str(self.root / "config/codex/boss"), "CODEX_THREAD_ID": boss["thread_id"],
        }):
            return ctl.main(list(arguments))

    def formatted_payload(self, payload, field="text"):
        self.assertEqual(payload["parse_mode"], "HTML")
        document = ElementTree.fromstring("<message>" + payload[field] + "</message>")
        self.assertTrue(all(element.tag in {"message", "b", "i", "code", "pre", "a"}
                            for element in document.iter()))
        return "".join(document.itertext())

    def assert_no_routing_metadata(self, text, *records):
        for record in records:
            for key in ("project_id", "boss_id", "thread_id", "event_id", "timestamp"):
                if key in record:
                    self.assertNotIn(record[key], text)

    def test_project_and_thread_ownership_and_explicit_handoff(self):
        with self.assertRaises(EventError):
            self.claim(THREAD_C, "alpha")
        with self.assertRaises(EventError):
            self.claim(THREAD_A, "gamma")
        record = self.registry.enqueue_owner(self.a, update_key="fixture:1", text="resume")
        with self.registry.lock("project-" + self.a["project_id"], exclusive=False):
            with self.assertRaises(EventError):
                self.registry.handoff(self.a, THREAD_C)
        moved = self.registry.handoff(self.a, THREAD_C)
        self.assertEqual(moved["checkpoint"], self.a["checkpoint"])
        self.assertIsNone(self.registry.binding(THREAD_A))
        self.assertEqual(self.registry.inbox(moved["project_id"]).pending()[0]["event_id"], record["event_id"])
        self.assertEqual(self.registry.deliver(moved, record)["delivery"]["thread_id"], THREAD_C)

    def test_workspace_windows_share_room_but_use_distinct_workspace_files(self):
        paths = room_paths(self.root)
        first = open_workspace(paths)
        second = open_workspace(paths)
        self.assertNotEqual(first, second)
        self.assertEqual(json.loads(first.read_text()), json.loads(second.read_text()))
        self.assertEqual(json.loads(first.read_text())["folders"], [{"path": str(self.root)}])

    def test_pairing_and_rejections(self):
        self.gateway.process(self.update("/start", user=33))
        self.assertIsNone(self.gateway.get("owner"))
        self.gateway.process(self.update("/resources"))
        self.assertEqual(self.gateway.db.execute("SELECT COUNT(*) FROM outbound").fetchone()[0], 0)
        code = self.gateway.pair()
        for options in (
            {"chat": {"id": 50, "type": "group"}},
            {"forward_origin": {"type": "hidden_user"}},
            {"from": {"id": 50, "is_bot": True}},
            {"date": int(time.time()) - 86410},
        ):
            self.gateway.process(self.update("/start " + code, **options))
        self.assertIsNone(self.gateway.get("owner"))
        self.gateway.process(self.update("/start " + code))
        self.assertEqual(self.gateway.get("owner")["user"], 50)
        self.gateway.process(self.update("/select " + self.a["project_id"], user=33))
        self.gateway.process(self.update("/select " + self.a["project_id"], forward_origin={}))
        self.assertIsNone(self.gateway.get("selected"))
        self.gateway.revoke()
        self.gateway.process(self.update("/start " + code, user=33))
        self.assertIsNone(self.gateway.get("owner"))

    def test_concurrent_watch_reply_to_second_boss_and_exact_ack(self):
        self.pair()
        alpha = self.publish_question(self.a, "decision", "Alpha chọn phương án nào?",
                                      "Kiểm thử trước", "Tạm dừng")
        choices = ("A — Bật <tính năng> & kiểm tra 🔍", "B — Triển khai có kiểm soát", "C — Dừng lại")
        reason = "Cần xác nhận cửa sổ chạy. " * 32
        recommendation = f"{choices[1]} vì có thể xác nhận kết quả nhanh. " * 13
        beta = self.publish_question(self.b, "decision", "Beta chọn phương án nào?", *choices,
                                     reason=reason, recommendation=recommendation)
        self.gateway.sync_notifications()
        self.gateway.flush(self.bot)
        alpha_id, alpha_payload = self.sent_question(alpha)
        beta_id, beta_payload = self.sent_question(beta)
        text = self.formatted_payload(beta_payload)
        self.assertIn(reason, text)
        self.assertIn(recommendation, text)
        self.assertIn("\n".join("• " + option for option in choices), text)
        self.assert_no_routing_metadata(text, self.b, {"event_id": beta})
        alpha_buttons = alpha_payload["reply_markup"]["inline_keyboard"]
        beta_buttons = beta_payload["reply_markup"]["inline_keyboard"]
        self.assertEqual([button["text"] for button in alpha_buttons[0]], ["1", "2"])
        self.assertEqual([button["text"] for button in beta_buttons[0]], ["A", "B", "C"])
        self.assertEqual(beta_buttons[-1][0]["text"], "Nhập câu trả lời khác")
        selection = beta_buttons[0][1]["callback_data"]
        self.assertLessEqual(len(selection.encode("utf-8")), 64)
        self.gateway.process(self.callback(beta_id, selection, user=51))
        self.gateway.process(self.callback(alpha_id, selection))
        self.gateway.process(self.callback(beta_id, beta_buttons[-1][0]["callback_data"]))
        self.assertEqual(self.registry.inbox(self.a["project_id"]).pending(), [])
        self.assertEqual(self.registry.inbox(self.b["project_id"]).pending(), [])
        update = self.callback(beta_id, selection)
        armed = {record["thread_id"]: threading.Event() for record in (self.a, self.b)}

        def arm(inbox, record):
            receipt = write_wait_receipt(inbox, record)
            armed[record["thread_id"]].set()
            return receipt

        with (mock.patch("devroom_boss.write_wait_receipt", side_effect=arm),
              ThreadPoolExecutor(2) as executor):
            waits = [executor.submit(ctl.watch_room, timeout=1.5, root=self.root, task_ids=[],
                                     registry=self.registry, boss=boss) for boss in (self.a, self.b)]
            self.assertTrue(all(event.wait(1) for event in armed.values()))
            self.gateway.process(update)
            self.gateway.process(update)
            self.gateway.process(self.callback(beta_id, beta_buttons[0][2]["callback_data"]))
            a_event, a_status = waits[0].result(timeout=3)
            b_event, _ = waits[1].result(timeout=3)
        self.assertEqual((a_event, a_status), (None, "WAIT_EXPIRED"))
        self.assertEqual(b_event["summary"], choices[1])
        self.assertEqual(b_event["type"], "OWNER_ANSWER")
        self.assertEqual(b_event["delivery"]["thread_id"], THREAD_B)
        self.assertEqual(b_event["question_id"], beta)
        self.assertEqual(self.boss_command(self.a, "boss", "ack", b_event["event_id"]), 2)
        self.gateway.sync_notifications()
        status, = self.gateway.db.execute("SELECT status FROM inbound").fetchall()
        self.assertEqual(status[0], "DELIVERED")
        self.assertEqual(self.boss_command(self.b, "boss", "ack", b_event["event_id"]), 0)
        self.gateway.sync_notifications()
        self.gateway.flush(self.bot)
        status = self.gateway.db.execute("SELECT status FROM inbound").fetchall()
        self.assertEqual([r[0] for r in status], ["ACKNOWLEDGED"])
        self.assertTrue(self.gateway._open_question(self.a["project_id"], alpha))
        self.assertFalse(self.gateway._open_question(self.b["project_id"], beta))
        actions = [(method, payload) for method, payload, _ in self.bot.sent
                   if method in {"editMessageReplyMarkup", "answerCallbackQuery"}]
        self.assertIn(("editMessageReplyMarkup", {"chat_id": 50, "message_id": beta_id,
                                                 "reply_markup": {"inline_keyboard": []}}), actions)
        feedback = [payload["text"] for method, payload in actions if method == "answerCallbackQuery"]
        self.assertEqual(sum("Đã lưu câu trả lời" in value for value in feedback), 1)
        self.assertTrue(any("hết hiệu lực" in value for value in feedback))
        self.assertTrue(any("Hãy Reply" in value for value in feedback))
        self.gateway.process(self.update("2", reply_to_message={"message_id": alpha_id}))
        answer, = self.registry.inbox(self.a["project_id"]).pending()
        self.assertEqual((answer["summary"], answer["original_answer"], answer["question_id"]),
                         ("Tạm dừng", "2", alpha))

    def test_free_text_answer_survives_crash_before_gateway_commit(self):
        self.pair()
        question = self.publish_question(self.b, "open-question", "Bạn muốn bổ sung điều gì?")
        self.gateway.sync_notifications()
        self.gateway.flush(self.bot)
        message_id, payload = self.sent_question(question)
        self.assertNotIn("reply_markup", payload)
        self.assertIn("Hãy reply trực tiếp tin nhắn này", self.formatted_payload(payload))
        raw = "Giữ nguyên nội dung tiếng Việt <đủ> & emoji 🧪.\n- Bổ sung phần nghiệm thu."
        update = self.update(raw, reply_to_message={"message_id": message_id})
        with mock.patch.object(self.gateway, "send_notice", side_effect=RuntimeError("fixture crash")):
            with self.assertRaises(RuntimeError):
                self.gateway.process(update)
        inbox = self.registry.inbox(self.b["project_id"])
        pending, = inbox.pending()
        self.assertEqual(pending["summary"], raw)
        self.assertEqual(self.gateway.db.execute("SELECT COUNT(*) FROM inbound").fetchone()[0], 0)

        reopened = self.open_gateway()
        reopened.process(update)
        reopened.process(update)
        reopened.sync_notifications()
        reopened.flush(self.bot)
        status, = reopened.db.execute("SELECT event_id,status FROM inbound").fetchall()
        self.assertEqual(tuple(status), (pending["event_id"], "QUEUED"))
        self.assertEqual([event["event_id"] for event in inbox.pending()], [pending["event_id"]])
        receipt = self.formatted_payload(self.bot.sent[-1][1])
        self.assertIn("Đã lưu yêu cầu", receipt)
        self.assertIn("Đang chờ BOSS xác nhận", receipt)
        self.assertNotIn("BOSS đã nhận", receipt)
        with self.assertRaises(EventError):
            self.registry.handoff(self.b, THREAD_C)

    def test_expiry_closure_and_handoff_retire_old_buttons_without_rerouting(self):
        self.pair()
        expired = self.publish_question(self.a, "expired", "Thử nút đã hết hạn?", "Có", "Không")
        closed = self.publish_question(self.a, "closed", "Thử nút đã đóng?", "Có", "Không")
        moved = self.publish_question(self.b, "handoff", "Thử nút của BOSS cũ?", "Có", "Không")
        self.gateway.sync_notifications()
        self.gateway.flush(self.bot)
        expired_id, expired_payload = self.sent_question(expired)
        closed_id, closed_payload = self.sent_question(closed)
        moved_id, moved_payload = self.sent_question(moved)
        expired_data = expired_payload["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
        closed_data = closed_payload["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
        moved_data = moved_payload["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
        self.assertEqual(self.boss_command(self.a, "boss", "question-close", closed), 0)
        self.registry.handoff(self.b, THREAD_C)
        self.gateway.process(self.callback(closed_id, closed_data))
        self.gateway.process(self.callback(moved_id, moved_data))
        self.gateway.sync_notifications()
        self.gateway.flush(self.bot)
        retired_ids = {payload["message_id"] for method, payload, _ in self.bot.sent
                       if method == "editMessageReplyMarkup" and payload["reply_markup"]["inline_keyboard"] == []}
        self.assertEqual(retired_ids, {closed_id, moved_id})
        with mock.patch.object(telegram, "QUESTION_AGE", -1):
            self.gateway.process(self.callback(expired_id, expired_data))
            self.gateway.sync_notifications()
        self.gateway.flush(self.bot)
        retired_ids = {payload["message_id"] for method, payload, _ in self.bot.sent
                       if method == "editMessageReplyMarkup" and payload["reply_markup"]["inline_keyboard"] == []}
        self.assertEqual(retired_ids, {expired_id, closed_id, moved_id})
        self.assertEqual(self.gateway.db.execute("SELECT COUNT(*) FROM inbound").fetchone()[0], 0)
        self.assertEqual(self.registry.inbox(self.a["project_id"]).pending(), [])
        self.assertEqual(self.registry.inbox(self.b["project_id"]).pending(), [])

    def test_durable_pending_and_select_then_remote_instruction(self):
        self.pair()
        self.gateway.process(self.update("no target"))
        self.assertEqual(self.gateway.db.execute("SELECT COUNT(*) FROM inbound").fetchone()[0], 0)
        self.gateway.process(self.update("/select " + self.a["project_id"]))
        pending = self.update("Chạy lại integration test")
        self.gateway.process(pending)
        reopened = self.open_gateway()
        reopened.process(pending)
        self.assertEqual(reopened.db.execute("SELECT COUNT(*) FROM inbound").fetchone()[0], 1)
        self.assertEqual(len(self.registry.inbox(self.a["project_id"]).pending()), 1)
        self.assertEqual(self.registry.inbox(self.b["project_id"]).pending(), [])
        event, _ = ctl.watch_room(timeout=1, root=self.root, task_ids=[], registry=self.registry, boss=self.a)
        self.assertEqual(event["summary"], "Chạy lại integration test")
        self.assertEqual(event["delivery"]["thread_id"], THREAD_A)
        reopened.sync_notifications()
        self.assertEqual(reopened.db.execute("SELECT status FROM inbound").fetchone()[0], "DELIVERED")
        self.assertEqual(self.boss_command(self.a, "boss", "ack", event["event_id"]), 0)
        reopened.sync_notifications()
        self.assertEqual(reopened.db.execute("SELECT status FROM inbound").fetchone()[0], "ACKNOWLEDGED")

    def test_pausing_and_explicit_reply_target_override_selection(self):
        self.pair()
        self.gateway.process(self.update("/select " + self.a["project_id"]))
        self.gateway.sync_notifications()
        self.gateway.flush(self.bot)
        origin = self.gateway.db.execute("SELECT telegram_message FROM outbound WHERE project=?",
                                         (self.b["project_id"],)).fetchone()[0]
        self.gateway.process(self.update("/pause", reply_to_message={"message_id": origin}))
        event = self.registry.inbox(self.b["project_id"]).pending()[0]
        self.assertEqual(event["intent"], "checkpoint_then_pause")
        self.assertEqual(self.registry.inbox(self.a["project_id"]).pending(), [])
        self.assertEqual(self.boss_command(self.b, "boss", "state", "PAUSED"), 0)
        self.assertEqual(self.registry.binding(THREAD_B)["status"], "PAUSED")

    def test_progress_is_change_only_and_outbound_ambiguity_is_not_replayed(self):
        self.pair()
        self.registry.notice(self.a, "PROGRESS", "First milestone", key="one")
        start = time.time()
        self.gateway.sync_notifications(now=start)
        self.gateway.sync_notifications(now=start + 899)
        self.assertEqual(self.gateway.db.execute("SELECT COUNT(*) FROM outbound WHERE id LIKE '%progress-%'").fetchone()[0], 0)
        self.gateway.sync_notifications(now=start + 900)
        self.gateway.sync_notifications(now=start + 1900)
        self.assertEqual(self.gateway.db.execute("SELECT COUNT(*) FROM outbound WHERE id LIKE '%progress-%'").fetchone()[0], 1)
        ambiguous = BotFixture(TelegramError(ambiguous=True))
        self.gateway.flush(ambiguous)
        restarted = self.open_gateway()
        restarted.flush(self.bot)
        self.assertGreater(len(ambiguous.sent), 0)
        self.assertEqual(self.bot.sent, [])
        self.assertEqual(restarted.db.execute("SELECT DISTINCT status FROM outbound").fetchone()[0], "UNKNOWN")

    def test_html_statuses_and_coalesced_progress(self):
        self.pair()
        cases = {
            "ACTIVE": "Tiến độ", "ACCEPTANCE": "Đã nghiệm thu", "READY_FOR_REVIEW": "Sẵn sàng review",
            "BLOCKED": "Đang vướng", "NEEDS_INPUT": "Cần ý kiến", "FAILED": "Thất bại",
            "COMPLETED": "Đã hoàn thành", "REPORT_READY": "Báo cáo đã sẵn sàng",
        }
        notices = {}
        for kind in cases:
            details = {}
            if kind == "BLOCKED":
                details = {"reason": "Thiếu bản <staging>", "remaining": "Xác nhận A & B", "task_id": "staging"}
            notices[kind] = self.registry.notice(self.a, kind, "Cập nhật <A> & B", key="layout", **details)
        start = time.time()
        self.gateway.sync_notifications(now=start)
        self.gateway.sync_notifications(now=start + 900)
        self.gateway.flush(self.bot)
        messages = [(payload["text"], self.formatted_payload(payload)) for _, payload, _ in self.bot.sent]
        self.assertTrue(any("🚀 <b>Alpha</b>\n<b>Đã bắt đầu</b>" in html for html, _ in messages))
        for kind, title in cases.items():
            with self.subTest(kind=kind):
                html, body = next(pair for pair in messages if f"<b>{title}</b>" in pair[0])
                self.assertIn("<b>Alpha</b>", html)
                self.assertIn("Cập nhật &lt;A&gt; &amp; B", html)
                self.assert_no_routing_metadata(body, self.a, notices[kind])
        blocked = next(body for _, body in messages if "Đang vướng" in body)
        self.assertIn("Task · staging", blocked)
        self.assertIn("Lý do\nThiếu bản <staging>", blocked)
        self.assertIn("Việc cần làm tiếp\nXác nhận A & B", blocked)
        self.assertNotIn("Hãy reply", blocked)

    def test_native_markdown_is_safe_legible_and_source_stays_durable(self):
        self.pair()
        body = (
            f"# Kết quả <A> & B\n\n"
            f"Đọc tại `{self.root}/scripts/devroom_telegram.py`.\n\n"
            "## Điểm chính\n"
            "- **Giữ nguyên** dữ liệu gốc\n"
            "- *Không hiển thị* HTML thô <script>alert(1)</script>\n\n"
            "```python\nprint('<b>safe</b>')\n```\n\n"
            "[Tài liệu Telegram](https://core.telegram.org/bots/api) và "
            "[liên kết không an toàn](javascript:alert(1))."
        )
        notice = self.registry.notice(self.a, "BOSS_FINAL", "Kết quả có định dạng", key="markdown",
                                      body=body)
        self.gateway.sync_notifications()
        self.gateway.flush(self.bot)
        payload = next(payload for method, payload, _ in reversed(self.bot.sent)
                       if method == "sendMessage" and "Kết quả có định dạng" in payload.get("text", ""))
        self.assertIn("<b>Kết quả &lt;A&gt; &amp; B</b>", payload["text"])
        self.assertIn("<b>Giữ nguyên</b>", payload["text"])
        self.assertIn("<i>Không hiển thị</i>", payload["text"])
        self.assertIn("<pre>print('&lt;b&gt;safe&lt;/b&gt;')</pre>", payload["text"])
        self.assertIn("<code>scripts/devroom_telegram.py</code>", payload["text"])
        text = self.formatted_payload(payload)
        self.assertIn("Kết quả <A> & B", text)
        self.assertIn("scripts/devroom_telegram.py", text)
        self.assertNotIn(str(self.root), text)
        self.assertIn("\n• Giữ nguyên dữ liệu gốc", text)
        self.assertIn("\n• Không hiển thị HTML thô <script>alert(1)</script>", text)
        self.assertIn("print('<b>safe</b>')", text)
        self.assertIn("Tài liệu Telegram", text)
        document = ElementTree.fromstring("<message>" + payload["text"] + "</message>")
        links = [element.attrib.get("href") for element in document.iter("a")]
        self.assertEqual(links, ["https://core.telegram.org/bots/api"])
        self.assertNotIn("javascript:", links)
        stored = json.loads(self.gateway.db.execute(
            "SELECT payload FROM outbound WHERE payload LIKE ? ORDER BY rowid DESC LIMIT 1",
            ("%" + notice["event_id"] + "%",)).fetchone()[0])
        self.assertEqual(stored["notice"]["body"], body)
        durable = json.loads(self.registry.notices(self.a["project_id"]).joinpath(
            notice["event_id"] + ".json").read_text(encoding="utf-8"))
        self.assertEqual(durable["body"], body)

    def test_blocked_owner_question_and_friendly_project_selection(self):
        self.pair()
        project = self.b["project_id"]
        checkpoint = self.registry.checkpoint(project)
        self.registry.checkpoint_path(project).write_text(json.dumps(dict(checkpoint, display_name="Beta <R&D>")))
        self.gateway.process(self.update("/projects"))
        self.gateway.process(self.update("/select beta <R&D>"))
        self.assertEqual(self.gateway.get("selected"), project)
        self.assertEqual(self.boss_command(
            self.b, "boss", "question", "test-owner-blocker", "Cho phép thử lại <B>?",
            "--blocked", "--reason", "Thiếu cấu hình A & B", "--next-action", "Chọn một phương án.",
            "--option", "Thử lại", "--option", "Tạm dừng", "--recommendation", "Thử lại",
        ), 0)
        self.gateway.process(self.update("/pending"))
        self.gateway.sync_notifications()
        self.gateway.flush(self.bot)
        messages = [self.formatted_payload(payload) for _, payload, _ in self.bot.sent]
        self.assertTrue(any("/select Beta <R&D>" in body for body in messages))
        self.assertTrue(any("Câu hỏi đang chờ" in body and "Cho phép thử lại <B>?" in body for body in messages))
        question = next(body for body in messages if "Hãy reply trực tiếp tin nhắn này" in body)
        self.assertIn("Beta <R&D>\nĐang vướng", question)
        self.assertIn("Lý do\nThiếu cấu hình A & B", question)
        self.assertIn("Lựa chọn\n• 1 — Thử lại\n• 2 — Tạm dừng", question)
        self.assertIn("Đề xuất\nThử lại", question)
        mapping = self.gateway.db.execute("SELECT * FROM outbound WHERE question IS NOT NULL").fetchone()
        self.assert_no_routing_metadata(question, self.b, {"event_id": mapping["question"]})
        self.gateway.process(self.update("/select Alpha"))
        self.gateway.process(self.update("Thử lại", reply_to_message={"message_id": mapping["telegram_message"]}))
        answer, _ = ctl.watch_room(timeout=1, root=self.root, task_ids=[], registry=self.registry, boss=self.b)
        self.assertEqual((answer["type"], answer["question_id"]), ("OWNER_ANSWER", mapping["question"]))
        self.assertEqual(self.boss_command(self.b, "boss", "ack", answer["event_id"]), 0)
        self.gateway.sync_notifications()
        first = len(self.bot.sent)
        self.gateway.flush(self.bot)
        receipts = [self.formatted_payload(payload) for method, payload, _ in self.bot.sent[first:]
                    if method == "sendMessage"]
        self.assertTrue(any("Đã lưu yêu cầu" in body for body in receipts))
        self.assertTrue(any("BOSS đã nhận yêu cầu" in body for body in receipts))
        for body in receipts:
            self.assert_no_routing_metadata(body, self.b, answer)

    def test_worker_needs_input_retains_technical_question_in_room(self):
        self.pair()
        inbox = ctl._event_inbox(self.root)
        event = inbox.make_event(
            "NEEDS_INPUT", task_id="verify-flow", attempt=1, worker_id="worker-fixture",
            thread_id=THREAD_C, turn_id="turn-fixture", summary="Internal context",
            question={"question_id": "fixture", "question": "Internal worker question", "options": []},
        )
        inbox.enqueue(event)
        with mock.patch.object(ctl, "_reconcile_pending_events", return_value=[event]):
            delivered, _ = ctl.watch_room(timeout=1, root=self.root, task_ids=["verify-flow"],
                                          registry=self.registry, boss=self.a)
        self.assertEqual(delivered["question"], event["question"])
        self.gateway.sync_notifications()
        self.gateway.flush(self.bot)
        body = next(self.formatted_payload(payload) for _, payload, _ in self.bot.sent
                    if "Cần ý kiến" in payload["text"])
        self.assertIn("Task · verify-flow", body)
        for internal in ("Internal worker question", "worker-fixture", "Hãy reply"):
            self.assertNotIn(internal, body)
        self.assert_no_routing_metadata(body, self.a, event)

    def test_report_html_caption_limits_and_local_fallback(self):
        self.pair()
        project = self.a["project_id"]
        reports = self.registry.checkpoint_path(project).parent / "reports"
        reports.mkdir()
        (reports / "telegram-allowlist.json").write_text('{"schema_version":1,"paths":["milestone.md"]}')
        report = reports / "milestone.md"
        report.write_text("# Fixture")
        summary = "<🚀&>" * 500
        reason, next_action = "A" * 1000, "B" * 1000
        notice = self.registry.notice(
            self.a, "REPORT_READY", summary, key="report", report=report.name,
            reason=reason, remaining=next_action, task_id="verify",
        )
        self.gateway.sync_notifications()
        with mock.patch("export_handover._scan_staged_files") as scanner:
            self.gateway.flush(self.bot)
            scanner.assert_called_once()
        documents = [(payload, kwargs) for method, payload, kwargs in self.bot.sent if method == "sendDocument"]
        self.assertEqual(len(documents), 1)
        payload, kwargs = documents[0]
        self.assertEqual(kwargs["document"], (report.name, report.read_bytes()))
        caption = self.formatted_payload(payload, "caption")
        self.assertLessEqual(len(caption.encode("utf-16-le")) // 2, 1024)
        self.assertIn("<🚀&>", caption)
        self.assert_no_routing_metadata(caption, self.a, notice)
        expected = ("📄 Alpha\nBáo cáo đã sẵn sàng\n\nTask · verify\n\n" + summary
                    + "\n\nLý do\n" + reason + "\n\nViệc cần làm tiếp\n" + next_action)
        combined = "".join(self.formatted_payload(part).split("\n\n", 1)[1].rsplit("\n\nPhần ", 1)[0]
                           for method, part, _ in self.bot.sent
                           if method == "sendMessage" and "Phần " in part["text"])
        self.assertEqual(combined, expected)

        first = len(self.bot.sent)
        report.unlink()
        self.gateway.process(self.update("/report Alpha"))
        self.gateway.flush(self.bot)
        method, payload, kwargs = self.bot.sent[-1]
        self.assertEqual((method, kwargs), ("sendMessage", {}))
        body = self.formatted_payload(payload)
        self.assertIn("Kiểm tra tệp báo cáo trên MacBook.", body)
        self.assert_no_routing_metadata(body, self.a, notice)
        resent = "".join(self.formatted_payload(part).split("\n\n", 1)[1].rsplit("\n\nPhần ", 1)[0]
                         for method, part, _ in self.bot.sent[first:]
                         if method == "sendMessage" and "Phần " in part["text"])
        self.assertEqual(resent, expected)

    def test_publish_full_markdown_once_and_continue_parts_after_restart(self):
        self.pair()
        self.gateway.sync_notifications()
        self.gateway.flush(self.bot)
        first = len(self.bot.sent)
        report = Path(self.a["workspace"]) / "milestone.md"
        body = "# Kết quả nghiệm thu & bàn giao\n\n" + "".join(
            f"- Mục {index:03d} · <đã kiểm thử> & 🧪🚀\n" for index in range(1400)
        ) + "\n## Bước tiếp theo\nTrả lời trước khi triển khai.\n"
        report.write_text(body, encoding="utf-8")
        self.assertEqual(self.boss_command(self.a, "boss", "notify", "REPORT_READY", "long-report",
                                           "--body-file", str(report)), 0)
        self.gateway.sync_notifications()
        self.gateway.flush(self.bot)
        self.assertGreater(self.gateway.db.execute(
            "SELECT COUNT(*) FROM outbound WHERE status='QUEUED'",
        ).fetchone()[0], 0)
        sent_before_restart = self.bot.sent[first:].copy()
        report.unlink()
        restarted = self.open_gateway()
        restarted.sync_notifications()
        for _ in range(5):
            restarted.flush(self.bot)
        sent = self.bot.sent[first:]
        self.assertEqual(sent[:len(sent_before_restart)], sent_before_restart)
        chunks = []
        for index, (method, payload, _) in enumerate(sent, 1):
            self.assertEqual(method, "sendMessage")
            text = self.formatted_payload(payload)
            self.assertLessEqual(len(text.encode("utf-16-le")) // 2, 4096)
            self.assert_no_routing_metadata(text, self.a)
            _, content = text.split("\n\n", 1)
            body_part, marker = content.rsplit("\n\n", 1)
            self.assertEqual(marker, f"Phần {index}/{len(sent)}")
            chunks.append(body_part)
        self.assertEqual("".join(chunks),
                         "📄 Alpha\nBáo cáo đã sẵn sàng\n\n" + telegram.unescape(
                             telegram.HTML_TAG.sub("", telegram.render_markdown(body))))

    def test_unconfirmed_report_part_recovers_same_report_once_as_markdown(self):
        self.pair()
        self.gateway.sync_notifications()
        self.gateway.flush(self.bot)
        project = self.a["project_id"]
        body = "# Báo cáo gốc <A> & B\n\n" + "".join(
            f"- Dòng {i:03d}: còn toàn văn và emoji 🧪.\n" for i in range(285)
        )
        first = self.registry.notice(self.a, "REPORT_READY", "Bản gốc", key="original",
                                     body=body, reason="Lý do gốc", remaining="Bước tiếp theo gốc")
        self.gateway.sync_notifications()
        original_call = self.bot.call
        uncertain = []
        def lose_middle_receipt(method, payload, **kwargs):
            if "Phần 2/" in payload.get("text", ""):
                uncertain.append(payload["text"])
                raise TelegramError(ambiguous=True)
            return original_call(method, payload, **kwargs)
        with mock.patch.object(self.bot, "call", side_effect=lose_middle_receipt):
            self.gateway.flush(self.bot)
        self.assertEqual(len(uncertain), 1)
        warning_id = next(i for i, (_, payload, _) in enumerate(self.bot.sent, 1)
                          if "Markdown đầy đủ của lần gửi này" in payload.get("text", ""))
        self.registry.notice(self.a, "REPORT_READY", "Bản mới", key="newer", body="Nội dung mới")
        restarted = self.open_gateway()
        restarted.sync_notifications()
        for _ in range(2):
            restarted.process(self.update("/report", reply_to_message={"message_id": warning_id}))
        restarted.flush(self.bot)
        documents = [record for method, _, record in self.bot.sent if method == "sendDocument"]
        self.assertEqual(len(documents), 1)
        expected = "📄 Alpha\nBáo cáo đã sẵn sàng\n\nBản gốc\n\n" + body
        expected += "\n\nLý do\nLý do gốc\n\nViệc cần làm tiếp\nBước tiếp theo gốc"
        self.assertEqual(documents[0]["document"], ("bao-cao-khoi-phuc.md", expected.encode("utf-8")))
        with mock.patch.dict(os.environ, {"CODEX_HOME": str(self.root / "config/codex/boss"),
                                         "CODEX_THREAD_ID": THREAD_A}):
            self.assertEqual(restarted.recover_report(first["event_id"]), {"status": "SENT"})
            receipts = restarted.receipt(first["event_id"])
        self.assertEqual(receipts["deliveries"][1]["status"], "UNKNOWN")
        self.assertEqual(receipts["recovery"]["receipt"]["document_bytes"], len(expected.encode("utf-8")))
        reopened = self.open_gateway()
        reopened.flush(self.bot)
        self.assertEqual(len([1 for method, _, _ in self.bot.sent if method == "sendDocument"]), 1)
        self.assertEqual(self.registry.inbox(project).pending(), [])

    def test_single_report_warning_recovers_exact_original_not_latest(self):
        self.pair()
        self.gateway.sync_notifications()
        self.gateway.flush(self.bot)
        project = self.a["project_id"]
        reports = self.registry.checkpoint_path(project).parent / "reports"
        reports.mkdir()
        (reports / "telegram-allowlist.json").write_text(
            '{"schema_version":1,"paths":["original.md","newer.md"]}', encoding="utf-8")
        original = ("# ORIGINAL-ROOM-REPORT\n\n"
                    "[Liên kết](https://example.test/a?x=1&y=2)\n\nĐịnh dạng 🧪 giữ nguyên.\n").encode()
        (reports / "original.md").write_bytes(original)
        (reports / "newer.md").write_text("# NEW-ROOM-REPORT\n", encoding="utf-8")
        notice = self.registry.notice(
            self.a, "REPORT_READY", "Bản gốc", key="original-report",
            report="original.md", body="Nội dung gốc")

        self.gateway.sync_notifications()
        original_call = self.bot.call

        def lose_original_receipt(method, payload, **kwargs):
            if method == "sendDocument" and kwargs.get("document", (None, None))[0] == "original.md":
                raise TelegramError(ambiguous=True)
            return original_call(method, payload, **kwargs)

        with (mock.patch.object(self.bot, "call", side_effect=lose_original_receipt),
              mock.patch("export_handover._scan_staged_files")):
            self.gateway.flush(self.bot)
        self.registry.notice(
            self.a, "REPORT_READY", "Bản mới", key="newer-report",
            report="newer.md", body="Nội dung mới")
        self.gateway.sync_notifications()
        with mock.patch("export_handover._scan_staged_files"):
            self.gateway.flush(self.bot)

        warning = self.gateway.db.execute("""
            SELECT telegram_message,payload,status FROM outbound
            WHERE project=? AND id LIKE ?
            ORDER BY rowid DESC LIMIT 1
        """, (project, "%:delivery-warning-%")).fetchone()
        self.assertIsNotNone(warning)
        self.assertEqual(warning["status"], "SENT")
        self.assertEqual(json.loads(warning["payload"])["recovery_notice"], notice["event_id"])
        with mock.patch.dict(os.environ, {
            "CODEX_HOME": str(self.root / "config/codex/boss"),
            "CODEX_THREAD_ID": self.a["thread_id"],
        }):
            self.assertEqual(
                self.gateway.recover_report(notice["event_id"]), {"status": "QUEUED"})
        start = len(self.bot.sent)
        for _ in range(2):
            self.gateway.process(self.update(
                "/report", reply_to_message={"message_id": warning["telegram_message"]}))
        with mock.patch("export_handover._scan_staged_files"):
            self.gateway.flush(self.bot)
        documents = [kwargs["document"] for method, _, kwargs in self.bot.sent[start:]
                     if method == "sendDocument"]
        self.assertEqual(documents, [("original.md", original)])
        recovery = self.gateway.db.execute(
            "SELECT status FROM outbound WHERE id=? AND project=?",
            (f'{self.gateway.get("owner")["epoch"]}:report-recovery-{notice["event_id"]}', project),
        ).fetchone()
        self.assertEqual(recovery["status"], "SENT")

    def test_hidden_project_is_not_selected_but_exact_reply_recovery_remains(self):
        self.claim(THREAD_D, "gamma")
        self.pair()
        beta = self.b["project_id"]
        reports = self.registry.checkpoint_path(beta).parent / "reports"
        reports.mkdir()
        (reports / "telegram-allowlist.json").write_text(
            '{"schema_version":1,"paths":["beta.md"]}', encoding="utf-8")
        beta_bytes = b"# BETA-OLD-FIXTURE\n"
        (reports / "beta.md").write_bytes(beta_bytes)
        notice = self.registry.notice(
            self.b, "REPORT_READY", "Fixture Beta", key="beta-report", report="beta.md")
        self.gateway.sync_notifications()
        with mock.patch("export_handover._scan_staged_files"):
            self.gateway.flush(self.bot)
        source = self.gateway.db.execute(
            "SELECT telegram_message FROM outbound WHERE project=? AND id=?",
            (beta, f'{self.gateway.get("owner")["epoch"]}:{notice["event_id"]}'),
        ).fetchone()["telegram_message"]

        self.gateway.process(self.update("/select beta"))
        self.assertEqual(self.gateway.get("selected"), beta)
        pending = self.registry.enqueue_owner(
            self.b, update_key="completed-fixture-pending", text="Giữ nguyên sự kiện Owner này.")
        visibility = self.root / "config" / "telegram-project-visibility.json"
        visibility.parent.mkdir()
        visibility.write_text(json.dumps({
            "schema_version": 1, "hidden_project_ids": [beta],
        }), encoding="utf-8")

        start = len(self.bot.sent)
        self.gateway.process(self.update("/projects"))
        self.gateway.process(self.update("/select beta"))
        self.gateway.process(self.update("/report"))
        self.gateway.flush(self.bot)
        replies = [self.formatted_payload(payload) for method, payload, _ in self.bot.sent[start:]
                   if method == "sendMessage"]
        projects = next(body for body in replies if "📁 Dự án" in body)
        self.assertIn("Alpha", projects)
        self.assertIn("Gamma", projects)
        self.assertNotIn("Beta", projects)
        self.assertTrue(any("Dùng /projects" in body for body in replies))
        self.assertIsNone(self.gateway.get("selected"))
        self.assertFalse(any(method == "sendDocument" for method, _, _ in self.bot.sent[start:]))
        self.assertIn(pending["event_id"],
                      [event["event_id"] for event in self.registry.inbox(beta).pending()])

        start = len(self.bot.sent)
        self.gateway.process(self.update(
            "/report Alpha", reply_to_message={"message_id": source}))
        self.gateway.flush(self.bot)
        self.assertFalse(any(method == "sendDocument" for method, _, _ in self.bot.sent[start:]))

        start = len(self.bot.sent)
        self.gateway.process(self.update(
            "/report", reply_to_message={"message_id": source}))
        with mock.patch("export_handover._scan_staged_files"):
            self.gateway.flush(self.bot)
        documents = [kwargs["document"] for method, _, kwargs in self.bot.sent[start:]
                     if method == "sendDocument"]
        self.assertEqual(documents, [("beta.md", beta_bytes)])
        self.assertIn(pending["event_id"],
                      [event["event_id"] for event in self.registry.inbox(beta).pending()])

    def test_legacy_warning_and_tampered_recovery_metadata_fail_closed(self):
        self.pair()
        notices = {}
        for record, name, data in (
            (self.a, "alpha", b"# ALPHA-EXACT\n"),
            (self.b, "beta", b"# BETA-TAMPER\n"),
        ):
            project = record["project_id"]
            reports = self.registry.checkpoint_path(project).parent / "reports"
            reports.mkdir()
            (reports / "telegram-allowlist.json").write_text(
                json.dumps({"schema_version": 1, "paths": [f"{name}.md"]}), encoding="utf-8")
            (reports / f"{name}.md").write_bytes(data)
            notices[name] = self.registry.notice(
                record, "REPORT_READY", name, key=f"{name}-report", report=f"{name}.md")
        self.gateway.sync_notifications()
        with mock.patch("export_handover._scan_staged_files"):
            self.gateway.flush(self.bot)

        alpha = notices["alpha"]
        beta = notices["beta"]
        row = self.gateway.db.execute(
            "SELECT id,epoch,chat FROM outbound WHERE project=? AND id=?",
            (self.a["project_id"], f'{self.gateway.get("owner")["epoch"]}:{alpha["event_id"]}'),
        ).fetchone()
        warning_id = f'{row["epoch"]}:delivery-warning-{alpha["event_id"]}'
        with self.gateway.db:
            self.gateway.db.execute(
                "UPDATE outbound SET status='UNKNOWN' WHERE id=?", (row["id"],))
            self.gateway.db.execute("""
                INSERT INTO outbound(
                    id,epoch,chat,text,project,status,telegram_message,parse_mode,payload)
                VALUES(?,?,?,?,?,'SENT',5000,'HTML',?)
            """, (warning_id, row["epoch"], row["chat"], "Legacy warning",
                  self.a["project_id"], json.dumps({
                      "notice": {"type": "INCIDENT", "summary": "Biên nhận cũ chưa xác định."}
                  })))

        start = len(self.bot.sent)
        self.gateway.process(self.update("/report", reply_to_message={"message_id": 5000}))
        with mock.patch("export_handover._scan_staged_files"):
            self.gateway.flush(self.bot)
        documents = [kwargs["document"] for method, _, kwargs in self.bot.sent[start:]
                     if method == "sendDocument"]
        self.assertEqual(documents, [("alpha.md", b"# ALPHA-EXACT\n")])

        with self.gateway.db:
            self.gateway.db.execute("UPDATE outbound SET payload=? WHERE id=?", (json.dumps({
                "recovery_notice": beta["event_id"], "source_project": self.b["project_id"],
            }), warning_id))
        start = len(self.bot.sent)
        self.gateway.process(self.update("/report", reply_to_message={"message_id": 5000}))
        self.gateway.flush(self.bot)
        replies = [self.formatted_payload(payload) for method, payload, _ in self.bot.sent[start:]
                   if method == "sendMessage"]
        self.assertTrue(any("không khớp dự án" in body for body in replies))
        self.assertFalse(any(method == "sendDocument" for method, _, _ in self.bot.sent[start:]))

        start = len(self.bot.sent)
        self.gateway.process(self.update("/report", reply_to_message={"message_id": 999999}))
        self.gateway.flush(self.bot)
        self.assertFalse(any(method == "sendDocument" for method, _, _ in self.bot.sent[start:]))

    def test_ambiguous_question_can_be_requested_again_without_automatic_replay(self):
        self.pair()
        self.gateway.sync_notifications()
        self.gateway.flush(self.bot)
        project = self.a["project_id"]
        notice = self.registry.notice(self.a, "QUESTION", "Khôi phục câu hỏi <A>?",
                                      key="recover", question={"options": ["Có", "Không"]})
        self.gateway.sync_notifications()
        original = self.bot.call

        def uncertain_question(method, payload, **kwargs):
            if "Khôi phục câu hỏi" in payload.get("text", ""):
                raise TelegramError(ambiguous=True)
            return original(method, payload, **kwargs)

        with mock.patch.object(self.bot, "call", side_effect=uncertain_question):
            self.gateway.flush(self.bot)
        self.assertTrue(any("Telegram chưa xác nhận" in self.formatted_payload(payload)
                            for method, payload, _ in self.bot.sent if method == "sendMessage"))
        restarted = self.open_gateway()
        started = len(self.bot.sent)
        restarted.flush(self.bot)
        self.assertEqual(len(self.bot.sent), started)
        restarted.process(self.update("/pending"))
        restarted.flush(self.bot)
        question = next(payload for method, payload, _ in self.bot.sent[started:]
                        if method == "sendMessage" and payload.get("reply_markup"))
        self.assertIn("Khôi phục câu hỏi <A>?", self.formatted_payload(question))
        recovered = restarted.db.execute("""SELECT telegram_message FROM outbound
                                          WHERE question=? AND status='SENT' AND project=?""",
                                         (notice["event_id"], project)).fetchone()[0]
        restarted.process(self.update("1", reply_to_message={"message_id": recovered}))
        answer, = self.registry.inbox(project).pending()
        self.assertEqual(answer["summary"], "Có")

    def test_legacy_outbox_row_is_escaped_after_upgrade(self):
        self.pair()
        with self.gateway.db:
            self.gateway.db.execute("UPDATE outbound SET text='Legacy <plain> & text'")
            self.gateway.db.execute("ALTER TABLE outbound DROP COLUMN parse_mode")
        reopened = self.open_gateway()
        reopened.flush(self.bot)
        _, payload, _ = self.bot.sent[-1]
        self.assertIn("Legacy <plain> & text", self.formatted_payload(payload))

    def test_queued_legacy_question_renders_from_notice_and_keeps_reply_mapping(self):
        self.pair()
        self.gateway.flush(self.bot)
        project = self.b["project_id"]
        event = self.registry.notice(self.b, "QUESTION", "Xác nhận <B>?", key="old",
                                     question={"options": [], "recommendation": ""})
        self.gateway.sync_notifications()
        with self.gateway.db:
            self.gateway.db.execute(
                "UPDATE outbound SET text=?,payload=NULL,parse_mode=NULL WHERE question=?",
                (f"{project} · {self.b['boss_id']} · QUESTION\n{event['timestamp']}", event["event_id"]),
            )
        filepath = self.registry.checkpoint_path(project)
        checkpoint = self.registry.checkpoint(project)
        filepath.write_text(json.dumps(dict(checkpoint, display_name="Bản B & C")))
        restarted = self.open_gateway()
        restarted.flush(self.bot)
        restarted.flush(self.bot)
        self.assertEqual(len(self.bot.sent), 4)
        mapping = restarted.db.execute("SELECT * FROM outbound WHERE question=?", (event["event_id"],)).fetchone()
        method, payload, _ = self.bot.sent[mapping["telegram_message"] - 1]
        self.assertEqual(method, "sendMessage")
        text = self.formatted_payload(payload)
        self.assertIn("Bản B & C\nCần ý kiến", text)
        self.assertIn("Xác nhận <B>?", text)
        self.assert_no_routing_metadata(text, self.b, event)
        restarted.process(self.update("Xác nhận", reply_to_message={"message_id": mapping["telegram_message"]}))
        answer, = self.registry.inbox(project).pending()
        self.assertEqual(answer["question_id"], event["event_id"])
        self.assertEqual(self.registry.inbox(self.a["project_id"]).pending(), [])

    def test_poll_renders_projects_and_status_after_checkpoint_rename(self):
        self.gateway.bot({"id": 9001, "is_bot": True, "username": "RoomBot"})
        self.pair()
        updates = [self.update("/projects@RoomBot"), self.update("/status")]
        self.gateway.flush(self.bot)
        poll_api = mock.Mock()
        poll_api.call.return_value = list(reversed(updates)) + [updates[0], None]
        self.gateway.poll(poll_api)
        self.assertEqual(self.gateway.get("offset"), updates[-1]["update_id"] + 1)
        self.assertIsNotNone(self.gateway.get("last_poll"))
        poll_api.call.assert_called_once_with("getUpdates", {
            "offset": updates[0]["update_id"], "timeout": 12, "allowed_updates": ["message", "callback_query"],
        })
        project = self.a["project_id"]
        checkpoint = self.registry.checkpoint(project)
        self.registry.checkpoint_path(project).write_text(json.dumps(dict(checkpoint, display_name="A & B")))
        self.gateway.flush(self.bot)
        replies = [self.formatted_payload(payload) for _, payload, _ in self.bot.sent[1:]]
        self.assertEqual(len(replies), 2)
        self.assertIn("📁 Dự án", replies[0])
        self.assertIn("📊 Trạng thái dự án", replies[1])
        for reply in replies:
            self.assertIn("A & B", reply)
            self.assert_no_routing_metadata(reply, self.a, self.b)

    def test_stop_waits_for_exact_pid_and_receiver_lock(self):
        receipt = {"pid": 8123, "birth": "fixture", "source_sha256": telegram.SOURCE_SHA256}
        with (mock.patch.object(telegram, "receiver_receipt", return_value=receipt),
              mock.patch.object(telegram, "receiver_matches", return_value=True),
              mock.patch.object(telegram, "receiver_running", side_effect=[True, True, False, False]),
              mock.patch.object(telegram, "process_birth", side_effect=["fixture", ""]),
              mock.patch.object(telegram.os, "kill") as kill,
              mock.patch.object(telegram.time, "sleep") as sleep):
            telegram.control(self.gateway, "stop")
        kill.assert_called_once_with(receipt["pid"], telegram.signal.SIGTERM)
        self.assertEqual(sleep.call_count, 2)

    def test_receiver_polls_while_a_send_is_waiting(self):
        self.pair()
        sending, polled, finished = (threading.Event() for _ in range(3))
        command = self.update("/projects")
        calls = 0

        def call(method, payload, **kwargs):
            nonlocal calls
            if method == "getUpdates":
                calls += 1
                if calls == 1:
                    self.assertTrue(sending.wait(3))
                    polled.set()
                    return [command]
                self.assertTrue(finished.wait(3))
                raise TelegramError(status_code=409)
            sending.set()
            self.assertTrue(polled.wait(3))
            finished.set()
            return {"message_id": 1}

        api = mock.Mock()
        api.call.side_effect = call
        with (mock.patch.object(telegram.signal, "signal"),
              mock.patch.object(telegram, "process_birth", return_value="fixture"),
              mock.patch.object(telegram, "check_bot", return_value=(api, {}))):
            with self.assertRaises(TelegramError) as error:
                telegram.run(self.gateway)
        self.assertEqual(error.exception.status_code, 409)
        self.assertEqual(self.gateway.get("offset"), command["update_id"] + 1)
        self.assertEqual(self.gateway.get("last_connection_error"), 409)

    def test_report_allowlist_and_credentials(self):
        reports = self.registry.checkpoint_path(self.a["project_id"]).parent / "reports"
        reports.mkdir()
        (reports / "telegram-allowlist.json").write_text('{"schema_version":1,"paths":["milestone.md"]}')
        report = reports / "milestone.md"
        report.write_text("# Milestone\nVerified fixture")
        project = self.a["project_id"]
        with mock.patch("export_handover._scan_staged_files") as scanner:
            name, content = report_document(self.root, project, report.name)
            self.assertEqual((name, content), (report.name, report.read_bytes()))
            scanner.assert_called_once()
        for path in ("../milestone.md", "unlisted.md", "telegram_token.txt"):
            with self.assertRaises(ReportError):
                report_document(self.root, project, path)
        report.unlink()
        report.symlink_to(self.registry.checkpoint_path(project))
        with self.assertRaises(ReportError):
            report_document(self.root, project, report.name)
        report.unlink()
        report.write_bytes(b"1:" + b"a" * 35)
        with mock.patch("export_handover._scan_staged_files"):
            with self.assertRaises(ReportError):
                report_document(self.root, project, report.name)

    def test_credential_mode_and_exact_room_identity(self):
        token_path = self.root / "telegram_token.txt"
        data = b"1:" + b"a" * 35
        token_path.write_bytes(data)
        token_path.chmod(0o644)
        with self.assertRaises(TelegramError):
            read_token(self.root)
        token_path.chmod(0o600)
        self.assertTrue(contains_telegram_token(read_token(self.root).encode()))
        token_path.rename(self.root / "private")
        token_path.symlink_to(self.root / "private")
        with self.assertRaises(TelegramError):
            read_token(self.root)
        with mock.patch.dict(os.environ, {"CODEX_HOME": str(self.root / "config/codex/boss"), "CODEX_THREAD_ID": THREAD_A}):
            self.assertEqual(thread_identity(self.root), THREAD_A)
        with mock.patch.dict(os.environ, {"CODEX_HOME": str(self.root / "worker"), "CODEX_THREAD_ID": THREAD_A}):
            self.assertIsNone(thread_identity(self.root))

    def test_project_leases_allow_parallel_bosses_but_not_two_same_project(self):
        with ListenerLease(self.registry.inbox(self.a["project_id"])):
            with ListenerLease(self.registry.inbox(self.b["project_id"])):
                with self.assertRaises(EventError):
                    with ListenerLease(self.registry.inbox(self.a["project_id"])):
                        self.fail("duplicate listener")
        with ListenerLease(self.registry.inbox(self.b["project_id"])):
            pass

    def test_admission_shares_key_rotation_capacity_and_project_fairness(self):
        store = AdmissionStore(self.root, resource_provider=lambda: {"cpu_count": 1, "cpu_available": 1})
        def packet(task_id, record):
            worktree = self.root / task_id
            worktree.mkdir()
            return {"task_id": task_id, "project_id": record["project_id"], "attempt": 1,
                    "cwd": str(worktree), "worktree": str(worktree), "write_paths": [task_id],
                    "output_dirs": [str(worktree / "output")], "resource_requirements": {"cpu": 1},
                    "shared_resources": ["laboratory"]}
        store.register_tasks([packet("alpha-first", self.a), packet("alpha-second", self.a), packet("beta-first", self.b)])
        keys = ["key-first", "key-second"]
        first = store.try_acquire("alpha-first", keys=keys, owner="boss-a")
        self.assertEqual(first["key_id"], "key-first")
        self.assertIsNone(store.try_acquire("beta-first", keys=keys, owner="boss-b"))
        store.release(first["reservation_id"], owner="boss-a", owned_processes_stopped=True)
        store.mark_accepted("alpha-first")
        self.assertIsNone(store.try_acquire("alpha-second", keys=keys, owner="boss-a"))
        second = store.try_acquire("beta-first", keys=keys, owner="boss-b")
        self.assertEqual(second["key_id"], "key-second")

    def test_project_scope_rejects_draining_or_accepting_other_task(self):
        packet = {"task_id": "foreign", "project_id": self.b["project_id"], "attempt": 1,
                  "cwd": str(self.root / "beta"), "worktree": str(self.root / "beta"),
                  "dependencies": [], "write_paths": ["out"], "output_dirs": [str(self.root / "beta" / "out")]}
        AdmissionStore(self.root).register_task(packet)
        with self.assertRaises(AdmissionError):
            AdmissionStore(self.root).register_task(dict(packet, project_id=self.a["project_id"]))
        for action in (("accept", "foreign"), ("status", "foreign"), ("drain", "--task-id", "foreign")):
            self.assertEqual(self.boss_command(self.a, *action), 2)


if __name__ == "__main__":
    unittest.main()
