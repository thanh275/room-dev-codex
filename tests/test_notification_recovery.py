"""Isolated notification contract with synthetic rooms and a mock Telegram API."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import devroom as ctl
from devroom_boss import BossRegistry, event_id
from devroom_events import EventInbox
from devroom_native_wake import publish_visible_message, _relay_completed_items
from devroom_telegram import Gateway, TelegramError, visible_units
from devroom_progress import card_sample
from test_multiboss_telegram import THREAD_A, THREAD_B, THREAD_C, THREAD_D


class Sender:
    def __init__(self):
        self.requests = []
        self.sequence = 0
        self.failure = None

    def call(self, method, payload, **kwargs):
        self.requests.append((method, payload.copy()))
        if self.failure:
            raise self.failure
        self.sequence += 1
        return {"message_id": payload.get("message_id", self.sequence)}


class Recovery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.registry = BossRegistry(self.root)
        for name in ("alpha", "beta"):
            (self.root/name).mkdir()
        self.a = self.registry.claim(THREAD_A, self.root/"alpha")
        self.b = self.registry.claim(THREAD_B, self.root/"beta")
        self.gateway = self.open()
        self.sender = Sender()
        with self.gateway.db:
            self.gateway.set("owner", {"epoch": "ab"*12, "user": 42, "chat": 42})
        self.drain()
        self.sender.requests.clear()

    def open(self):
        g = Gateway(self.root)
        self.addCleanup(g.db.close)
        return g

    def drain(self, g=None, now=None):
        g = g or self.gateway
        g.sync_notifications(now=now)
        g.flush(self.sender)

    def worker(self, n=0, attempt=1, kind="FAILED"):
        return EventInbox(self.root).make_event(
            kind, task_id=f"WORK-{n}", attempt=attempt, worker_id="fixture",
            thread_id="fixture", turn_id=f"turn-{attempt}", summary="internal fixture",
        )

    def native(self, body, phase="commentary", key="item-1", record=None):
        return publish_visible_message(self.registry, record or self.a, phase=phase,
            turn_id="turn", item_key=key, text=body, turn_timestamp=time.time())

    def card(self, n, *, kind="build", total=100, **extra):
        sample = card_sample(dict(kind=kind, run="job-1", started=100, at=100+n,
                                  completed=n, total=total, **extra))
        self.registry.notice(self.a, "PROGRESS", "Sample", task_id="BUILD",
                             key=f"sample-{n}", progress_sample=sample)

    def test_T01_startup_100_legacy(self):
        events = [self.worker(i) for i in range(100)]
        for ev in events:
            self.registry.notice(self.a, "FAILED", "old", key=ev["event_id"], task_id=ev["task_id"])
        for _ in range(9):
            self.drain()
        self.assertEqual(len(self.sender.requests), 100)
        moved = self.registry.handoff(self.a, THREAD_C)
        for ev in events:
            ctl._publish_worker_notice(self.registry, moved, ev)
        self.drain(self.open())
        self.assertEqual(len(self.sender.requests), 101)
        self.assertIn("bàn giao", self.sender.requests[-1][1]["text"].lower())

    def test_T02_restart_new_only(self):
        self.native("first")
        self.drain()
        self.native("second", key="item-2")
        self.drain(self.open())
        self.assertEqual(len(self.sender.requests), 2)
        self.assertIn("second", self.sender.requests[-1][1]["text"])

    def test_T03_handoff(self):
        ev = self.worker()
        ctl._publish_worker_notice(self.registry, self.a, ev)
        self.drain()
        moved = self.registry.handoff(self.a, THREAD_C)
        ctl._publish_worker_notice(self.registry, moved, ev)
        self.drain()
        self.assertEqual(sum("WORK-0" in x["text"] for _,x in self.sender.requests),1)

    def test_T04_generation(self):
        ev = self.worker()
        ctl._publish_worker_notice(self.registry, self.a, ev)
        self.drain()
        moved = self.registry.handoff(self.a, THREAD_C)
        moved = self.registry.handoff(moved, THREAD_D)
        ctl._publish_worker_notice(self.registry, moved, ev)
        self.drain()
        self.assertEqual(sum("WORK-0" in x["text"] for _,x in self.sender.requests),1)

    def test_T05_two_consumers(self):
        self.native("concurrency")
        self.gateway.sync_notifications()
        def consume(_):
            g = Gateway(self.root)
            try:
                g.flush(self.sender)
            finally:
                g.db.close()
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(consume,range(2)))
        self.assertEqual(len(self.sender.requests), 1)
        self.assertEqual(self.gateway.status()["outbound"].get("UNKNOWN",0),0)

    def test_T06_new_attempt(self):
        ev = self.worker()
        ctl._publish_worker_notice(self.registry, self.a, ev)
        self.drain()
        rt = self.root/"tasks/WORK-0/runtime.json"
        rt.parent.mkdir(parents=True)
        rt.write_text(json.dumps({"attempt":2,"status":"ACK"}))
        ctl._publish_worker_notice(self.registry, self.a, ev)
        ctl._publish_worker_notice(self.registry, self.a, self.worker(attempt=2,kind="READY_FOR_REVIEW"))
        self.drain()
        self.assertEqual(len(self.sender.requests),2)
        self.assertIn("#2",self.sender.requests[-1][1]["text"])

    def test_T07_progress(self):
        body = "Đã biên dịch QtSvg 🚀"
        self.native(body)
        self.drain()
        text = self.sender.requests[0][1]["text"]
        self.assertIn(body,text)
        self.assertIn("Alpha",text)

    def test_T08_long_final(self):
        self.native(("Đoạn văn bản 🚀 & <kết quả>\n"*520)+"KẾT THÚC",phase="final_answer")
        self.drain()
        parts = [p["text"] for _,p in self.sender.requests]
        self.assertGreater(len(parts),1)
        self.assertEqual(sum(p.count("Đoạn văn bản") for p in parts),520)
        self.assertIn("KẾT THÚC",parts[-1])
        for i,body in enumerate(parts,1):
            self.assertIn(f"Phần {i}/{len(parts)}",body)
            self.assertLessEqual(visible_units(body),4096)

    def question(self):
        return self.registry.notice(self.a,"OWNER_QUESTION","Chọn phương án",key="choice",
            task_id="TASK",reason="Cần quyết định",question={"options":["Một","Hai","Ba"],
            "recommendation":"Hai"})

    def test_T09_three_choices(self):
        self.question()
        self.drain()
        payload=self.sender.requests[0][1]
        for key in ("Một","Hai","Ba","TASK","Đề xuất","Cần quyết định","UTC+7"):
            self.assertIn(key,payload["text"])
        self.assertEqual(len(payload["reply_markup"]["inline_keyboard"][0]),3)

    def test_T10_old_question(self):
        q=self.question()
        self.drain()
        self.registry.handoff(self.a,THREAD_C)
        self.assertIsNone(self.gateway._open_question(self.a["project_id"],q["event_id"]))

    def test_T11_backoff(self):
        self.native("backoff")
        self.gateway.sync_notifications()
        self.sender.failure=TelegramError(status_code=429,retry_after=30)
        with self.assertRaises(TelegramError):
            self.gateway.flush(self.sender)
        self.gateway.flush(self.sender)
        self.assertEqual(len(self.sender.requests),1)
        self.sender.failure=None
        with patch("devroom_telegram.time.time",return_value=time.time()+40):
            self.gateway.flush(self.sender)
        self.assertEqual(len(self.sender.requests),2)
        self.assertEqual(self.gateway.db.execute("SELECT max(attempts) FROM outbound").fetchone()[0],2)

    def test_T12_ambiguous(self):
        self.native("ambiguous")
        self.sender.failure=TelegramError(ambiguous=True)
        self.drain()
        self.sender.failure=None
        self.drain(self.open())
        self.assertEqual(sum("ambiguous" in item["text"] for _,item in self.sender.requests),1)
        self.assertGreaterEqual(self.gateway.status()["outbound"]["UNKNOWN"],1)

    def test_T13_build_card(self):
        self.card(10)
        self.drain()
        self.card(20)
        self.drain()
        self.assertEqual(len(self.sender.requests),1)
        self.drain(now=time.time()+50)
        self.assertEqual([m for m,_ in self.sender.requests],["sendMessage","editMessageText"])
        self.assertIn("60.0 bước/phút",self.sender.requests[-1][1]["text"])

    def test_T14_wait_no_eta(self):
        self.card(0,kind="waiting",total=None,target="Windows VM")
        self.drain()
        body=self.sender.requests[0][1]["text"]
        self.assertNotIn("Ước tính còn",body)
        self.assertNotIn("treo",body)
        self.assertNotIn("%",body)

    def test_T15_redaction(self):
        self.native("Đang xử lý\npassword = fixture-example-private\nCookie: fake-session")
        self.drain()
        body=self.sender.requests[0][1]["text"]
        self.assertNotIn("fixture-example-private",body)
        self.assertNotIn("fake-session",body)

    def test_T16_two_projects(self):
        self.native("one")
        self.native("two",record=self.b)
        self.drain()
        self.assertEqual(len(self.sender.requests),2)
        for _,item in self.sender.requests:
            self.assertEqual(item["chat_id"],42)
            self.assertEqual("Alpha" in item["text"],"one" in item["text"])

    def test_T17_active_turn_without_workers(self):
        turn={"id":"turn","status":"inProgress","items":[
            {"id":"a","type":"agentMessage","phase":"commentary","text":"Đã cấu hình"},
            {"id":"b","type":"agentMessage","phase":"commentary","status":"in_progress","text":"chưa xong"},
        ]}
        hist={}
        _relay_completed_items(self.registry,self.a,hist,[turn],backfill=False)
        _relay_completed_items(self.registry,self.a,hist,[turn],backfill=False)
        self.drain()
        self.assertEqual(len(self.sender.requests),1)
        self.assertIn("Đã cấu hình",self.sender.requests[0][1]["text"])

    def test_T18_restart_progress_card(self):
        self.card(5,kind="download",route="Internet")
        self.drain()
        self.card(18,kind="download",route="Internet")
        self.drain(self.open(),now=time.time()+70)
        self.assertEqual(self.sender.requests[-1][0],"editMessageText")
        self.assertEqual(self.sender.requests[-1][1]["message_id"],3)
        self.assertIn("Mbps",self.sender.requests[-1][1]["text"])

    def test_T19_historical_pending(self):
        self.registry.notice(self.a,"BLOCKED","old",task_id="OLD",key="historic")
        self.registry.handoff(self.a,THREAD_C)
        self.drain()
        self.assertEqual(self.gateway.db.execute("SELECT count(*) FROM notification_hold").fetchone()[0],1)
        self.assertFalse(any("OLD" in request["text"] for _,request in self.sender.requests))

    def test_T20_manual_and_native(self):
        self.registry.notice(self.a,"BOSS_MESSAGE","Đã ghi nhận",key="manual")
        self.native("Đã ghi nhận")
        self.drain()
        self.assertEqual(len(self.sender.requests),1)

    def test_public_after_history_gap_keeps_owner_cursor(self):
        from devroom_native_wake import _visible_after_gap, _project_state
        from test_devroom_native_wake import FakeNative, FakePresence, agent_turn
        native = FakeNative(thread_id=THREAD_A)
        native.live(native.arm_receipt)
        presence = FakePresence(thread_id=THREAD_A)
        native.turns = [agent_turn("old", "old summary")]
        self.assertEqual(_visible_after_gap(
            self.root, self.registry, self.a, native, presence, {"receipt": native.arm_receipt}
        ), [])
        native.turns.append(agent_turn("new", "new summary"))
        sent = _visible_after_gap(
            self.root, self.registry, self.a, native, presence, {"receipt": native.arm_receipt}
        )
        self.assertEqual(len(sent), 1)
        self.drain()
        self.assertIn("new summary", self.sender.requests[0][1]["text"])
        state = _project_state(self.root, self.a["project_id"])
        self.assertIsNone(state["history"]["initialized_at"])
        self.assertEqual(native.queue_calls, [])

    def test_same_body_distinct_item_same_turn(self):
        self.native("Đang chờ", key="item-a")
        self.native("Đang chờ", key="item-b")
        self.drain()
        self.assertEqual(len(self.sender.requests), 2)

    def test_no_resend_after_ambiguous_progress_send(self):
        self.card(10)
        self.sender.failure = TelegramError(ambiguous=True)
        self.drain()
        self.sender.failure = None
        self.card(30)
        self.drain(self.open(), now=time.time()+80)
        self.assertEqual(len(self.sender.requests), 1)

    def test_counter_journal_latest_only(self):
        project = self.a["project_id"]
        folder = self.root / "runtime/staging" / project
        folder.mkdir(parents=True)
        path = folder / "fixture.jsonl"
        path.write_text(json.dumps({"cl": 3, "line": {"value": "[20/100] Building CXX object fixture.cpp.obj"}}))
        data = {"run": "run", "started": 10, "at": 10, "kind": "build", "observe": str(path)}
        self.registry.notice(self.a, "PROGRESS", "test", key="live-progress",
                             task_id="BUILD", progress_sample=data)
        self.drain()
        text = self.sender.requests[0][1]["text"]
        self.assertIn("20/100", text)
        self.assertIn("fixture.cpp.obj", text)
        self.assertIn("Compiler · 3", text)
        self.assertNotIn(str(folder), text)

    def test_retry_budget(self):
        self.native("Retry")
        self.gateway.sync_notifications()
        self.sender.failure = TelegramError(status_code=429,retry_after=1)
        at = time.time()
        for i in range(5):
            with patch("devroom_telegram.time.time", return_value=at+60*i):
                with self.assertRaises(TelegramError):
                    self.gateway.flush(self.sender)
        status = self.gateway.db.execute("SELECT status FROM outbound WHERE attempts=5").fetchone()
        self.assertEqual(status[0], "FAILED")

    def test_stale_legacy_queued_before_upgrade(self):
        self.registry.notice(self.a, "FAILED", "Historical example", key="legacy", task_id="EXAMPLE")
        self.gateway.sync_notifications()
        root = self.root/"tasks"/"EXAMPLE"
        root.mkdir(parents=True)
        (root/"runtime.json").write_text('{"status":"STOPPED"}')
        self.drain(self.open())
        self.assertFalse(self.sender.requests)
        self.assertEqual(self.gateway.status()["notification_hold_count"],1)
