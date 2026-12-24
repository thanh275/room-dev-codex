"""Isolated acceptance tests for authenticated Telegram scheduler commands."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import time
import types
import unittest
from unittest import mock
from xml.etree import ElementTree

EVIDENCE = Path(__file__).resolve().parent
ROOM = EVIDENCE.parent
SCRIPTS = ROOM / "scripts"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(EVIDENCE))

from devroom_boss import BossRegistry
from devroom_telegram import Gateway
from devroom_telegram_menu import COMMANDS, ROUTES

THREAD_A = "aaaa0000-0000-4000-8000-000000000001"
THREAD_B = "bbbb0000-0000-4000-8000-000000000002"
OWNER = 50


def plain(markup):
    document = ElementTree.fromstring("<message>" + markup + "</message>")
    return "".join(document.itertext())


class SchedulerControlStub:
    def __init__(self):
        self.mode = "MULTI_BOSS"
        self.solo_project = None
        self.generation = 7
        self.status_calls = []
        self.set_calls = []
        self.active = [
            {"project_id": "alpha-fixture-0123456789ab", "task_id": "task-alpha"},
            {"project_id": "beta-fixture-0123456789ab", "task_id": "task-beta"},
        ]

    def status(self, root):
        self.status_calls.append(Path(root))
        return {
            "scheduler_mode": self.mode,
            "solo_project": self.solo_project,
            "solo_boss": "boss-current" if self.solo_project else None,
            "generation": self.generation,
            "solo_target_current": True,
            "active_workloads": [dict(item) for item in self.active],
            "waiting_other": 3,
            "running": len(self.active),
        }

    def set_mode(self, root, mode, project_id=None, actor="telegram_owner"):
        self.set_calls.append({
            "root": Path(root),
            "mode": mode,
            "project_id": project_id,
            "actor": actor,
        })
        self.mode = mode
        self.solo_project = project_id if mode == "SOLO" else None
        self.generation += 1
        return self.status(root)


class BotMustNotBeCalled:
    def __init__(self):
        self.calls = []

    def call(self, method, payload, **kwargs):
        self.calls.append((method, payload, kwargs))
        raise AssertionError("scheduler command invoked Telegram Bot API")


class SoloModeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.registry = BossRegistry(self.root)
        self.alpha_record = self.claim(THREAD_A, "alpha", "Alpha")
        self.beta_record = self.claim(THREAD_B, "beta", "Beta")
        self.alpha = self.alpha_record["project_id"]
        self.beta = self.beta_record["project_id"]
        self.controller = SchedulerControlStub()
        self.controller.active = [
            {"project_id": self.alpha, "task_id": "task-alpha"},
            {"project_id": self.beta, "task_id": "task-beta"},
        ]
        self.gateway = Gateway(self.root)
        self.addCleanup(self.gateway.db.close)
        self.gateway.bot({"id": 9001, "is_bot": True, "username": "RoomBot"})
        self.discard_queries = []
        self.update_id = 0
        self.pair()

    def claim(self, thread, folder, display_name):
        source = self.root / folder
        source.mkdir()
        record = self.registry.claim(thread, source)
        checkpoint_path = self.registry.checkpoint_path(record["project_id"])
        checkpoint_path.write_text(json.dumps(dict(
            self.registry.checkpoint(record["project_id"]),
            display_name=display_name,
        )), encoding="utf-8")
        return record

    def pair(self):
        code = self.gateway.pair()
        self.gateway.process(self.update("/start " + code, user=OWNER))
        with self.gateway.db:
            self.gateway.db.execute("DELETE FROM outbound")

    def update(self, text, *, user=OWNER, **fields):
        self.update_id += 1
        return {"update_id": self.update_id, "message": {
            "date": int(time.time()),
            "from": {"id": user, "is_bot": False},
            "chat": {"id": user, "type": "private"},
            "message_id": 1000 + self.update_id,
            "text": text,
            **fields,
        }}

    def controller_patch(self):
        module = types.ModuleType("devroom_scheduler_control")
        module.status = self.controller.status
        module.set_mode = self.controller.set_mode
        return mock.patch.dict(sys.modules, {"devroom_scheduler_control": module})

    def process(self, update):
        with self.controller_patch():
            self.gateway.process(update)

    def select(self, project, title):
        self.process(self.update(f"/select {title}"))
        self.assertEqual(self.gateway.get("selected"), project)
        with self.gateway.db:
            self.gateway.db.execute("DELETE FROM outbound")

    def outbound_count(self):
        return self.gateway.db.execute("SELECT COUNT(*) FROM outbound").fetchone()[0]

    def clear_replies(self):
        with self.gateway.db:
            self.gateway.db.execute("DELETE FROM outbound WHERE instr(id, ':reply-')>0")

    def scheduler_reply(self):
        rows = self.gateway.db.execute(
            "SELECT project,text FROM outbound WHERE instr(id, ':reply-')>0 ORDER BY rowid"
        ).fetchall()
        self.assertEqual(len(rows), 1)
        return rows[0]["project"], plain(rows[0]["text"])

    def add_mapping(self, project, message_id, *, question=None, payload=None):
        owner = self.gateway.get("owner")
        with self.gateway.db:
            self.gateway.db.execute("""
                INSERT INTO outbound(
                    id,epoch,chat,text,project,question,status,telegram_message,
                    parse_mode,payload
                ) VALUES(?,?,?,?,?,?, 'SENT',?,'HTML',?)
            """, (
                f'{owner["epoch"]}:fixture-{message_id}', owner["epoch"], owner["chat"],
                "Fixture", project, question, message_id,
                json.dumps(payload or {}),
            ))

    def test_status_on_off_use_facade_and_queue_one_safe_reply_without_workload_ids(self):
        bot = BotMustNotBeCalled()
        self.select(self.alpha, "Alpha")
        pending_before = {
            project: [event["event_id"] for event in self.registry.inbox(project).pending()]
            for project in (self.alpha, self.beta)
        }

        self.process(self.update("/scheduler status"))
        project, text = self.scheduler_reply()
        self.assertIsNone(project)
        self.assertIn("MULTI_BOSS", text)
        self.assertIn("Đang chạy 2", text)
        self.assertEqual(self.controller.set_calls, [])

        with self.gateway.db:
            self.gateway.db.execute("DELETE FROM outbound")
        self.process(self.update("/scheduler off"))
        project, text = self.scheduler_reply()
        self.assertEqual(project, self.alpha)
        self.assertIn("Đã cấp SOLO", text)
        self.assertIn("Alpha", text)
        self.assertEqual(self.controller.set_calls, [{
            "root": self.root,
            "mode": "SOLO",
            "project_id": self.alpha,
            "actor": "telegram_owner",
        }])

        with self.gateway.db:
            self.gateway.db.execute("DELETE FROM outbound")
        self.process(self.update("/scheduler on"))
        project, text = self.scheduler_reply()
        self.assertIsNone(project)
        self.assertIn("Đã bật chia sẻ công bằng.", text)
        self.assertIn("Beta", text)
        self.assertEqual(self.controller.set_calls[-1]["mode"], "MULTI_BOSS")
        self.assertIsNone(self.controller.set_calls[-1]["project_id"])

        self.assertNotIn(self.alpha, text)
        self.assertNotIn(self.beta, text)
        self.assertNotIn("task-alpha", text)
        self.assertNotIn("task-beta", text)
        self.assertNotIn("boss-current", text)
        self.assertEqual(bot.calls, [])
        self.assertEqual(self.gateway.db.execute(
            "SELECT COUNT(*) FROM inbound"
        ).fetchone()[0], 0)
        self.assertEqual(pending_before, {
            project: [event["event_id"] for event in self.registry.inbox(project).pending()]
            for project in (self.alpha, self.beta)
        })

    def test_duplicate_update_survives_restart_and_is_mode_idempotent(self):
        self.select(self.alpha, "Alpha")
        update = self.update("/scheduler off")
        self.process(update)
        self.process(update)
        self.assertEqual(len(self.controller.set_calls), 1)
        self.assertEqual(self.outbound_count(), 1)

        reopened = Gateway(self.root)
        self.addCleanup(reopened.db.close)
        with reopened.db:
            reopened.set("offset", 0)
        with self.controller_patch():
            reopened.process(update)
            reopened.process(update)
        self.assertEqual(len(self.controller.set_calls), 1)
        self.assertEqual(reopened.db.execute(
            "SELECT COUNT(*) FROM scheduler_request"
        ).fetchone()[0], 1)
        self.assertEqual(reopened.db.execute(
            "SELECT COUNT(*) FROM outbound WHERE id LIKE ?",
            (f'%:reply-{update["update_id"]}',),
        ).fetchone()[0], 1)

    def test_exact_reply_mapping_agrees_or_refuses_ambiguity(self):
        self.select(self.alpha, "Alpha")
        self.add_mapping(self.beta, 5001)

        mismatch = self.update(
            "/scheduler off Alpha", reply_to_message={"message_id": 5001})
        self.process(mismatch)
        _, text = self.scheduler_reply()
        self.assertIn("không khớp", text)
        self.assertEqual(self.controller.set_calls, [])
        self.clear_replies()

        unknown = self.update(
            "/scheduler off Alpha", reply_to_message={"message_id": 999999})
        self.process(unknown)
        _, text = self.scheduler_reply()
        self.assertIn("Reply vào thông báo", text)
        self.assertEqual(self.controller.set_calls, [])
        self.clear_replies()

        exact = self.update("/scheduler off", reply_to_message={"message_id": 5001})
        self.process(exact)
        project, text = self.scheduler_reply()
        self.assertEqual(project, self.beta)
        self.assertIn("Beta", text)
        self.assertEqual(self.controller.set_calls[-1]["project_id"], self.beta)

    def test_no_selection_does_not_default_to_a_fixture_project(self):
        self.process(self.update("/scheduler off"))
        _, text = self.scheduler_reply()
        self.assertIn("Chọn dự án", text)
        self.assertEqual(self.controller.set_calls, [])
        self.clear_replies()

        visibility = self.root / "config" / "telegram-project-visibility.json"
        visibility.parent.mkdir(parents=True, exist_ok=True)
        visibility.write_text(json.dumps({
            "schema_version": 1,
            "hidden_project_ids": [self.beta],
        }), encoding="utf-8")
        self.process(self.update("/select Beta"))
        self.assertIsNone(self.gateway.get("selected"))
        with self.gateway.db:
            self.gateway.db.execute("DELETE FROM outbound")
        self.process(self.update("/scheduler off"))
        _, text = self.scheduler_reply()
        self.assertIn("Chọn dự án", text)
        self.assertEqual(self.controller.set_calls, [])
        self.clear_replies()

        self.add_mapping(self.beta, 6001)
        self.process(self.update(
            "/scheduler off", reply_to_message={"message_id": 6001}))
        project, _ = self.scheduler_reply()
        self.assertEqual(project, self.beta)
        self.assertEqual(self.controller.set_calls[-1]["project_id"], self.beta)

    def test_question_reply_is_an_answer_not_a_mode_mutation(self):
        notice = self.registry.notice(
            self.alpha_record, "QUESTION", "Chọn cách tiếp tục?",
            key="scheduler-question", question={"options": ["Có", "Không"]},
        )
        self.add_mapping(self.alpha, 7001, question=notice["event_id"])
        pending_before = self.registry.inbox(self.alpha).pending()

        self.process(self.update(
            "/scheduler off Beta", reply_to_message={"message_id": 7001}))
        self.assertEqual(self.controller.set_calls, [])
        pending = self.registry.inbox(self.alpha).pending()
        self.assertEqual(len(pending), len(pending_before) + 1)
        answer = next(item for item in pending if item["type"] == "OWNER_ANSWER")
        self.assertEqual(answer["question_id"], notice["event_id"])
        self.assertEqual(answer["summary"], "/scheduler off Beta")

    def test_unpaired_and_legacy_routes_do_not_reach_scheduler_facade(self):
        bot = BotMustNotBeCalled()
        with self.controller_patch():
            self.gateway.process(self.update("/scheduler off", user=99))
        self.assertEqual(self.controller.status_calls, [])
        self.assertEqual(self.controller.set_calls, [])
        self.assertEqual(self.outbound_count(), 0)

        self.process(self.update("/status"))
        owner = self.gateway.get("owner")
        row = self.gateway.db.execute(
            "SELECT payload FROM outbound WHERE id=?",
            (f'{owner["epoch"]}:reply-{self.update_id}',),
        ).fetchone()
        self.assertEqual(json.loads(row["payload"]), {"view": "/status"})
        self.assertEqual(self.controller.status_calls, [])
        self.assertEqual(bot.calls, [])

    def test_paired_gateway_controls_real_admission_store(self):
        from devroom_admission import AdmissionStore
        from devroom_scheduler_control import status

        self.gateway.process(self.update("/scheduler off Beta"))
        selection = AdmissionStore(self.root).scheduler_mode()
        self.assertEqual(selection["project_id"], self.beta)
        self.assertEqual(selection["actor"], "telegram_owner")
        self.assertEqual(selection["revision"], 1)
        self.clear_replies()
        self.gateway.process(self.update("/scheduler status"))
        _, text = self.scheduler_reply()
        self.assertIn("SOLO", text)
        self.assertIn("Beta", text)
        self.assertNotIn(self.beta, text)
        self.clear_replies()
        self.gateway.process(self.update("/scheduler on"))
        self.assertEqual(status(self.root)["scheduler_mode"], "MULTI_BOSS")

    def test_command_catalog_keeps_status_metadata_and_adds_scheduler_handler(self):
        commands = {name: (authorization, handler, hint)
                    for name, _, hint, authorization, handler in COMMANDS}
        self.assertEqual(commands["status"][:2], ("owner", "metadata"))
        self.assertEqual(commands["scheduler"][:2], ("owner", "scheduler"))
        self.assertEqual(ROUTES["/scheduler"], ("owner", "scheduler"))
        self.assertEqual(ROUTES["/status"], ("owner", "metadata"))


if __name__ == "__main__":
    unittest.main()
