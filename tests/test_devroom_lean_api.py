"""Scoped acceptance for the authenticated read-only Telegram /api view."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
import socket
import sys
import tempfile
import time
import unittest
from unittest import mock
from xml.etree import ElementTree

EVIDENCE = Path(__file__).resolve().parent
ROOT = EVIDENCE.parent
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(EVIDENCE))

from devroom_admission import AdmissionStore  # noqa: E402
from devroom_telegram import Gateway  # noqa: E402
from devroom_telegram_menu import COMMANDS, ROUTES  # noqa: E402


OWNER = 50
UNAUTHORIZED = 99


def plain(markup: str) -> str:
    document = ElementTree.fromstring("<message>" + markup + "</message>")
    return "".join(document.itertext())


class TelegramStub:
    def __init__(self):
        self.calls = []
        self.next_message_id = time.time_ns() % 1_000_000_000 + 1_000_000_000

    def call(self, method, payload, **kwargs):
        self.calls.append((method, payload, kwargs))
        value = {"message_id": self.next_message_id, "entities": []}
        self.next_message_id += 1
        if method == "sendMessage":
            value["text"] = payload["text"]
        return value


class LeanApiTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        for relative in ("config", "runtime/boss", "tasks"):
            (self.root / relative).mkdir(parents=True, exist_ok=True)
        (self.root / "config/room.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "workers": {
                        "v3": {
                            "schema_version": 1,
                            "mode": "admission",
                            "provider_capacity": {"deepseek": 2},
                        }
                    },
                    "scheduler": {
                        "resource_policy": {
                            "measurement_max_age_seconds": 60,
                            "owner_reserve": {
                                "cpu": 0,
                                "memory_mb": 0,
                                "disk_mb": 0,
                            },
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        (self.root / "config/worker-login.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "enabled": True,
                    "project_ids": [],
                    "include_registered_projects": False,
                    "excluded_project_ids": [],
                    "verified_account_models": [],
                }
            ),
            encoding="utf-8",
        )
        self.now = time.time()
        self.resources = {
            "measured_at": datetime.fromtimestamp(
                self.now, timezone.utc
            ).isoformat(),
            "cpu_total": 64,
            "cpu_count": 64,
            "cpu_available": 64,
            "cpu_busy": 0,
            "memory_total_mb": 65536,
            "memory_available_mb": 65536,
            "memory_used_mb": 0,
            "disk_total_mb": 1048576,
            "disk_free_mb": 1048576,
            "disk_used_mb": 0,
            "memory_pressure_state": "normal",
            "unknowns": [],
        }
        self.store = AdmissionStore(
            self.root,
            clock=lambda: self.now,
            resource_provider=lambda: dict(self.resources),
        )
        self.gateway = Gateway(self.root)
        self.addCleanup(self.gateway.db.close)
        self.gateway.bot(
            {"id": 9001, "is_bot": True, "username": "RoomBot"}
        )
        self.update_id = 0
        self.pair()
        self.fixture_admission()

    def pair(self):
        code = self.gateway.pair()
        self.gateway.process(self.update("/start " + code))
        with self.gateway.db:
            self.gateway.db.execute("DELETE FROM outbound")

    def update(self, text, *, user=OWNER):
        self.update_id += 1
        return {
            "update_id": self.update_id,
            "message": {
                "date": int(time.time()),
                "from": {"id": user, "is_bot": False},
                "chat": {"id": user, "type": "private"},
                "message_id": 1000 + self.update_id,
                "text": text,
            },
        }

    def task(self, task_id, provider, project="fixture-deepseek"):
        worktree = self.root / "worktrees" / task_id
        worktree.mkdir(parents=True)
        return {
            "task_id": task_id,
            "project_id": project,
            "attempt": 1,
            "provider": provider,
            "cwd": str(worktree),
            "worktree": str(worktree),
            "write_paths": [str(worktree)],
            "output_dirs": [str(worktree / "out")],
            "dependencies": [],
            "resource_requirements": {
                "cpu": 1,
                "memory_mb": 128,
                "disk_mb": 16,
            },
        }

    def acquire(self, task, key):
        self.store.register_task(task)
        reservation = self.store.try_acquire(
            task["task_id"],
            keys=[key],
            owner=f"owner-{task['task_id']}",
        )
        self.assertIsNotNone(
            reservation,
            self.store.read_queue(
                keys=[key], resources=self.resources
            )["tasks"],
        )
        return reservation

    def write_runtime(self, task_id, provider, reservation_id, *, ack=True):
        directory = self.root / "tasks" / task_id
        directory.mkdir(parents=True, exist_ok=True)
        turn_id = f"turn-{task_id}"
        (directory / "runtime.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "task_id": task_id,
                    "attempt": 1,
                    "model_provider": provider,
                    "credential_binding": {"provider": provider},
                    "status": "ACK",
                    "turn_id": turn_id,
                    "reservation_id": reservation_id,
                    "pending_turn_send": {
                        "state": "ACK" if ack else "SENDING",
                        "turn_id": turn_id,
                        "prompt_sha256": "fixture-digest",
                    },
                }
            ),
            encoding="utf-8",
        )

    def fixture_admission(self):
        deepseek = self.task("DEEPSEEK-ACTIVE", "deepseek")
        released = self.task(
            "DEEPSEEK-RELEASED", "deepseek", project="fixture-released"
        )
        login = self.task(
            "LOGIN-ACTIVE", "openai-login", project="fixture-login"
        )
        released_reservation = self.acquire(
            released,
            {
                "id": "deepseek-key-1",
                "provider": "deepseek",
                "max_concurrency": 2,
            },
        )
        self.store.release(
            released_reservation["reservation_id"],
            owner="owner-DEEPSEEK-RELEASED",
            owned_processes_stopped=True,
        )
        live_deepseek = self.acquire(
            deepseek,
            {
                "id": "deepseek-key-1",
                "provider": "deepseek",
                "max_concurrency": 2,
            },
        )
        live_login = self.acquire(
            login,
            {
                "id": "openai-login-account",
                "provider": "openai-login",
                "max_concurrency": 1,
            },
        )
        self.store.set_key_cooldown(
            "deepseek-key-1",
            cooldown_until=self.now + 300,
            reason="fixture rate limit",
        )
        self.store.mark_launched(
            live_deepseek["reservation_id"], owner="owner-DEEPSEEK-ACTIVE",
            owned_processes=[{"pid": 10001, "fingerprint": "fixture"}],
        )
        self.write_runtime("DEEPSEEK-ACTIVE", "deepseek", live_deepseek["reservation_id"])
        self.write_runtime("LOGIN-ACTIVE", "openai-login", live_login["reservation_id"], ack=False)
        self.write_runtime("DEEPSEEK-RELEASED", "deepseek", released_reservation["reservation_id"])

    def flush_reply(self):
        rows = self.gateway.db.execute(
            "SELECT id,text,payload,telegram_message FROM outbound "
            "WHERE status='QUEUED' ORDER BY rowid"
        ).fetchall()
        self.assertEqual(len(rows), 1, [dict(row) for row in rows])
        self.assertIsNone(rows[0]["telegram_message"])
        api = TelegramStub()
        self.gateway.flush(api)
        self.assertEqual(len(api.calls), 1)
        method, payload, _ = api.calls[0]
        self.assertEqual(method, "sendMessage")
        return plain(payload["text"])

    def test_released_provider_slot_and_other_reservation_ack_are_excluded(self):
        from devroom_api_accounting import _active_reservations, _matched_turn_acks

        live = {
            "state": "launched", "task_id": "DEEPSEEK-ACTIVE",
            "attempt": 1, "provider": "deepseek", "reservation_id": "different-reservation",
        }
        terminal = dict(live, provider_slot_release={"released_at": "fixture"})
        reservations = _active_reservations({"reservations": {"a": live, "b": terminal}})
        self.assertEqual(reservations, [live])
        self.assertEqual(_matched_turn_acks(self.root, reservations)[0]["deepseek"], 0)

    def test_owner_api_is_compact_read_only_and_labels_unknowns(self):
        self.assertIn("/api", ROUTES)
        self.assertEqual(ROUTES["/api"], ("owner", "metadata"))
        command = next(item for item in COMMANDS if item[0] == "api")
        self.assertEqual(command[3:], ("owner", "metadata"))

        with mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("network call")
        ):
            api_update = self.update("/api")
            self.gateway.process(api_update)
            self.gateway.process(api_update)
            self.gateway.process(self.update("/api", user=UNAUTHORIZED))
            text = self.flush_reply()

        self.assertIn("API · Admission", text)
        self.assertRegex(text, r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+07:00")
        self.assertIn("DeepSeek", text)
        self.assertIn("ChatGPT Login", text)
        self.assertIn("giữ chỗ 1 · slot khả dụng ?", text)
        self.assertIn("cooldown 1", text)
        self.assertIn("giữ chỗ 1/1", text)
        self.assertIn("khả dụng 0", text)
        self.assertIn("Request HTTP provider · UNKNOWN", text)
        self.assertIn("Quota provider · UNKNOWN", text)
        self.assertIn("ACK lượt Host 1", text)
        self.assertNotIn("DEEPSEEK-RELEASED", text)
        self.assertNotIn("deepseek-key", text)
        self.assertNotIn("openai-login-account", text)
        self.assertNotIn(str(self.root), text)
        self.assertNotIn("fixture rate limit", text)
        self.assertNotIn("fixture-digest", text)
        self.assertLessEqual(len(text.splitlines()), 10)

        outbound = self.gateway.db.execute(
            "SELECT COUNT(*) FROM outbound"
        ).fetchone()[0]
        self.assertEqual(outbound, 1)

        with mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("network call")
        ):
            self.gateway.process(self.update("/api"))
            text = self.flush_reply()
        self.assertIn("giữ chỗ 1 · slot khả dụng ?", text)
        self.assertNotIn("giữ chỗ 2", text)


if __name__ == "__main__":
    unittest.main()
