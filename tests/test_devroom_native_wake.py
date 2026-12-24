from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from devroom_boss import BossRegistry, event_id, stable_project_id
from devroom_events import ListenerLease
from devroom_telegram_report import store_owner_document
from devroom_native_wake import (
    FILES_READY_DELIMITER,
    NativeWakeError,
    arm_native,
    assert_native_handoff_safe,
    filter_owner_events,
    inbox_owner_entries,
    pending_native_receipts,
    receive_native,
    route_owner_event,
    wake_tick,
)


THREAD = "11111111-2222-3333-4444-555555555555"
NEW_THREAD = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def user_turn(
    turn_id: str,
    text: str,
    *,
    client_id: str | None = None,
    status: str = "completed",
) -> dict:
    item = {
        "id": f"user-{turn_id}",
        "type": "userMessage",
        "status": "completed",
        "content": [{"type": "input_text", "text": text}],
    }
    if client_id is not None:
        item["clientId"] = client_id
    return {"id": turn_id, "status": status, "items": [item]}


def agent_turn(
    turn_id: str,
    text: str,
    phase: str = "final_answer",
    *,
    status: str = "completed",
    item_status: str = "completed",
) -> dict:
    return {
        "id": turn_id,
        "status": status,
        "createdAt": "2026-12-10T00:00:00Z",
        "items": [
            {
                "id": f"agent-{turn_id}",
                "type": "agentMessage",
                "phase": phase,
                "status": item_status,
                "content": [{"type": "output_text", "text": text}],
            }
        ],
    }


class FakeNative:
    def __init__(
        self,
        *,
        queue_error: Exception | None = None,
        thread_id: str = THREAD,
    ):
        self.thread_id = thread_id
        self.turns: list[dict] = []
        self.queue_error = queue_error
        self.queue_calls: list[tuple[str, str, str]] = []
        self.return_receipts = True
        self.thread_calls = 0
        self.live_calls = 0
        self.arm_calls = 0
        self.thread_hook = None
        self.arm_receipt = {
            "thread_id": thread_id,
            "pid": 101,
            "ppid": 100,
            "ancestry": [101, 100],
            "tty": "/dev/ttys001",
            "fd": 7,
            "rollout": "/tmp/rollout.jsonl",
            "writable": True,
        }

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return None

    def thread(self, thread_id, limit=8, cursor=None):
        if self.live_calls == 0:
            raise AssertionError("thread called before live receipt installation")
        if thread_id != self.thread_id:
            raise AssertionError("wrong thread")
        self.thread_calls += 1
        if self.thread_hook is not None:
            self.thread_hook(self.thread_calls, self)
        newest_first = list(reversed(self.turns))
        offset = int(cursor or 0)
        page = newest_first[offset:offset + limit]
        next_cursor = (
            str(offset + limit)
            if offset + limit < len(newest_first)
            else None
        )
        return {"id": thread_id}, page, next_cursor

    def arm(self):
        self.arm_calls += 1
        return dict(self.arm_receipt)

    def live(self, receipt):
        self.live_calls += 1
        return (
            receipt.get("thread_id") == self.thread_id
            and receipt.get("stale") is not True
        )

    def queue(self, thread_id, text, *, client_message_id):
        if thread_id != self.thread_id:
            raise AssertionError("wrong thread")
        self.queue_calls.append((thread_id, text, client_message_id))
        if self.queue_error is not None:
            raise self.queue_error
        if not self.return_receipts:
            return None
        return f"native-{len(self.queue_calls)}"


class FakePresence:
    def __init__(
        self,
        *,
        loaded=True,
        discover=True,
        thread_id: str = THREAD,
    ):
        self.thread_id = thread_id
        self.loaded = loaded
        self.discover = discover
        self.loaded_calls = 0
        self.discovery_calls = 0
        self.receipt = {
            "thread_id": thread_id,
            "pid": 202,
            "app_server_pid": 303,
            "fd": 9,
            "rollout": "/tmp/codex-rollout.jsonl",
            "writable": True,
        }

    def loaded_thread(self, root, receipt, meta):
        self.loaded_calls += 1
        return (
            self.loaded
            and receipt.get("thread_id") == self.thread_id
            and meta.get("id") == self.thread_id
        )

    def discover_loaded(self, root, thread_id):
        self.discovery_calls += 1
        return dict(self.receipt) if self.discover else None


class NativeWakeTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.room = Path(self.temporary.name)
        self.workspace = self.room / "workspace"
        self.workspace.mkdir()
        helper_dir = self.room / "scripts"
        helper_dir.mkdir()
        (helper_dir / "deepseek_credential.py").symlink_to(
            SCRIPTS / "deepseek_credential.py"
        )
        self.project = stable_project_id(self.workspace.resolve())
        self.registry = BossRegistry(self.room)
        self.record = self.registry.claim(THREAD, self.workspace, self.project)

    def tearDown(self):
        self.temporary.cleanup()

    def enable_trial(self):
        write_json(
            self.room / "runtime/boss/native-wake-policy.json",
            {
                "schema_version": 1,
                "mode": "trial",
                "project_ids": [self.project],
            },
        )

    def owner_event(
        self,
        text: str,
        *,
        key: str = "owner-1",
        event_type: str = "OWNER_MESSAGE",
        **fields,
    ):
        event = {
            "schema_version": 1,
            "event_id": event_id("test", self.project, key),
            "type": event_type,
            "timestamp": "2026-01-01T00:00:00Z",
            **{
                field: self.record[field]
                for field in (
                    "project_id",
                    "boss_id",
                    "thread_id",
                    "session_id",
                    "generation",
                )
            },
            "summary": text,
            "source": "paired_telegram_owner",
            "delivery": {
                "state": "pending",
                "delivered_at": None,
                "acknowledged_at": None,
            },
            **fields,
        }
        self.registry.inbox(self.project).enqueue(event)
        return event

    def tick(self, native, presence=None):
        return wake_tick(
            self.room,
            native=native,
            presence=presence or FakePresence(),
        )

    def test_policy_absent_does_not_call_transport_or_publish(self):
        native = FakeNative()
        result = wake_tick(
            self.room, native=native, presence=FakePresence()
        )
        self.assertEqual(result["status"], "DISABLED")
        self.assertFalse(result["enabled"])
        self.assertEqual(native.queue_calls, [])

    def test_enabled_mode_requires_owner_authorization_then_scopes_registry(self):
        write_json(
            self.room / "runtime/boss/native-wake-policy.json",
            {"schema_version": 1, "mode": "enabled"},
        )
        denied = wake_tick(
            self.room, native=FakeNative(), presence=FakePresence()
        )
        self.assertEqual(denied["status"], "OWNER_AUTHORIZATION_REQUIRED")

        write_json(
            self.room / "runtime/boss/native-wake-policy.json",
            {
                "schema_version": 1,
                "mode": "enabled",
                "owner_authorization": {
                    "written": True,
                    "authorized_by": "Owner",
                    "scope": "automatic_publication",
                },
            },
        )
        native = FakeNative()
        native.turns.append(agent_turn("turn-ready", "ready"))
        self.owner_event("enabled instruction")
        allowed = self.tick(native)
        self.assertTrue(allowed["enabled"])
        self.assertEqual(allowed["outcomes"][0]["status"], "ISSUED")

    def test_owner_events_after_skips_old_without_hiding_fallback(self):
        old = self.owner_event("old fixture", key="old", timestamp=1000)
        new = self.owner_event("new trial event", key="new", timestamp=2000)
        native = FakeNative()
        native.turns.append(agent_turn("turn-ready", "ready"))
        write_json(
            self.room / "runtime/boss/native-wake-policy.json",
            {
                "schema_version": 1,
                "mode": "trial",
                "project_ids": [self.project],
                "owner_events_after": 1500,
            },
        )
        result = self.tick(native)
        self.assertEqual(result["outcomes"][0]["status"], "ISSUED")
        candidate = json.loads(
            (self.room / "runtime/boss/native-wake.json").read_text()
        )["projects"][self.project]["candidate"]
        self.assertEqual(candidate["event_id"], new["event_id"])
        self.assertEqual(native.queue_calls[0][1], "new trial event")
        pending = self.registry.inbox(self.project).pending()
        self.assertEqual(
            {event["event_id"] for event in pending},
            {old["event_id"], new["event_id"]},
        )
        self.assertEqual(
            [event["event_id"] for event in filter_owner_events(
                self.room, self.record, pending
            )],
            [old["event_id"]],
        )
        entries = inbox_owner_entries(self.room, self.record, pending)
        self.assertEqual(
            {event["event_id"] for event in entries},
            {old["event_id"], new["event_id"]},
        )

    def test_invalid_owner_events_after_keeps_policy_invalid(self):
        write_json(
            self.room / "runtime/boss/native-wake-policy.json",
            {
                "schema_version": 1,
                "mode": "trial",
                "project_ids": [self.project],
                "owner_events_after": True,
            },
        )
        result = self.tick(FakeNative())
        self.assertEqual(result["status"], "POLICY_INVALID")
        self.assertFalse(result["enabled"])

    def test_owner_events_after_is_rechecked_before_candidate_reservation(self):
        self.owner_event("new before race", key="new", timestamp=2000)
        native = FakeNative()
        native.turns.append(agent_turn("turn-ready", "ready"))
        write_json(
            self.room / "runtime/boss/native-wake-policy.json",
            {
                "schema_version": 1,
                "mode": "trial",
                "project_ids": [self.project],
                "owner_events_after": 1500,
            },
        )

        def hook(call_number, fake):
            if call_number == 2:
                write_json(
                    self.room / "runtime/boss/native-wake-policy.json",
                    {
                        "schema_version": 1,
                        "mode": "trial",
                        "project_ids": [self.project],
                        "owner_events_after": 2500,
                    },
                )

        native.thread_hook = hook
        result = self.tick(native)
        self.assertEqual(result["outcomes"][0]["status"], "TOOL_ROUTE_WON")
        self.assertEqual(native.queue_calls, [])

    def test_owner_events_after_preserves_paused_resume_selection(self):
        write_json(
            self.registry.path,
            {
                "schema_version": 1,
                "projects": {
                    self.project: {
                        **self.record,
                        "status": "PAUSED",
                    }
                },
            },
        )
        self.owner_event(
            "/resume",
            key="resume-old",
            timestamp=1000,
            intent="resume_project",
        )
        newer = self.owner_event(
            "/resume",
            key="resume-new",
            timestamp=2000,
            intent="resume_project",
        )
        native = FakeNative()
        native.turns.append(agent_turn("turn-ready", "ready"))
        write_json(
            self.room / "runtime/boss/native-wake-policy.json",
            {
                "schema_version": 1,
                "mode": "trial",
                "project_ids": [self.project],
                "owner_events_after": 1500,
            },
        )
        result = self.tick(native)
        self.assertEqual(result["outcomes"][0]["status"], "ISSUED")
        candidate = json.loads(
            (self.room / "runtime/boss/native-wake.json").read_text()
        )["projects"][self.project]["candidate"]
        self.assertEqual(candidate["event_id"], newer["event_id"])

    def test_auto_discovery_queues_exact_text_with_uuid5_client_id(self):
        self.enable_trial()
        native = FakeNative()
        native.turns.append(agent_turn("turn-ready", "ready"))
        text = "  Preserve this instruction exactly.\n"
        event = self.owner_event(text)
        presence = FakePresence()

        first = self.tick(native, presence)
        second = self.tick(native, presence)

        self.assertEqual(first["outcomes"][0]["status"], "ISSUED")
        self.assertEqual(second["outcomes"][0]["status"], "OUTSTANDING")
        self.assertEqual(len(native.queue_calls), 1)
        _, payload, client_id = native.queue_calls[0]
        self.assertEqual(payload, text)
        self.assertEqual(first["outcomes"][0]["client_message_id"], client_id)
        candidate = json.loads(
            (self.room / "runtime/boss/native-wake.json").read_text()
        )["projects"][self.project]["candidate"]
        self.assertNotIn("payload", candidate)
        self.assertEqual(candidate["client_message_id"], client_id)
        self.assertEqual(
            candidate["payload_sha256"],
            hashlib.sha256(text.encode()).hexdigest(),
        )
        self.assertEqual(event["event_id"], candidate["event_id"])
        self.assertGreaterEqual(presence.loaded_calls, 2)

    def test_live_saved_receipt_is_honored_before_discovery(self):
        self.enable_trial()
        native = FakeNative()
        native.turns.append(agent_turn("turn-ready", "ready"))
        arm_native(self.room, thread_id=THREAD, native=native)
        presence = FakePresence()
        result = self.tick(native, presence)
        self.assertEqual(result["outcomes"][0]["status"], "IDLE")
        self.assertEqual(presence.discovery_calls, 0)
        self.assertGreaterEqual(presence.loaded_calls, 1)

    def test_authorized_handoff_resets_anchor_without_backfill(self):
        self.enable_trial()
        old_native = FakeNative()
        old_native.turns.append(agent_turn("old-ready", "old ready"))
        event = self.owner_event("old candidate")
        self.tick(old_native)
        _, payload, client_id = old_native.queue_calls[0]
        old_native.turns.append(
            user_turn("old-delivered", payload, client_id=client_id)
        )
        delivered = receive_native(
            self.room,
            thread_id=THREAD,
            native=old_native,
            presence=FakePresence(),
        )
        self.assertEqual(delivered["status"], "DELIVERED")
        self.registry.inbox(self.project).acknowledge(
            event["event_id"],
            "OWNER_REQUEST_ACCEPTED",
            details={
                "thread_id": self.record["thread_id"],
                "boss_id": self.record["boss_id"],
            },
        )
        updated = self.registry.handoff(self.record, NEW_THREAD)
        new_native = FakeNative(thread_id=NEW_THREAD)
        new_native.turns.append(agent_turn("new-historical", "must not backfill"))
        result = wake_tick(
            self.room,
            native=new_native,
            presence=FakePresence(thread_id=NEW_THREAD),
        )
        self.assertEqual(result["outcomes"][0]["status"], "IDLE")
        self.assertEqual(result["outcomes"][0]["published_event_ids"], [])
        state = json.loads(
            (self.room / "runtime/boss/native-wake.json").read_text()
        )["projects"][self.project]
        self.assertEqual(state["history"]["thread_id"], NEW_THREAD)
        self.assertEqual(new_native.queue_calls, [])
        self.assertEqual(updated["thread_id"], NEW_THREAD)

    def test_receive_rearms_stale_exact_caller_before_thread(self):
        native = FakeNative()
        write_json(
            self.room / "runtime/boss/native-wake.json",
            {
                "schema_version": 1,
                "projects": {
                    self.project: {
                        "schema_version": 1,
                        "project_id": self.project,
                        "attestation": {
                            "state": "ATTESTED",
                            **{
                                field: self.record[field]
                                for field in (
                                    "project_id",
                                    "boss_id",
                                    "thread_id",
                                    "session_id",
                                    "generation",
                                )
                            },
                            "receipt": {
                                "thread_id": THREAD,
                                "stale": True,
                            },
                        },
                        "history": {},
                        "candidate": None,
                    }
                },
            },
        )
        presence = FakePresence()
        result = receive_native(
            self.room,
            thread_id=THREAD,
            native=native,
            presence=presence,
        )
        self.assertEqual(result["status"], "CUTOFF_ESTABLISHED")
        self.assertEqual(native.arm_calls, 1)
        self.assertGreaterEqual(native.live_calls, 1)
        self.assertGreaterEqual(native.thread_calls, 1)
        self.assertEqual(presence.discovery_calls, 0)

    def test_unloaded_route_keeps_event_queued(self):
        self.enable_trial()
        native = FakeNative()
        native.turns.append(agent_turn("turn-ready", "ready"))
        self.owner_event("not sent while unloaded")
        presence = FakePresence(loaded=False)
        result = self.tick(native, presence)
        self.assertEqual(result["outcomes"][0]["status"], "QUEUED")
        self.assertEqual(result["outcomes"][0]["reason"], "UNLOADED")
        self.assertEqual(native.queue_calls, [])

    def test_active_wait_still_relays_but_does_not_queue(self):
        self.enable_trial()
        native = FakeNative()
        native.turns.append(agent_turn("turn-ready", "ready"))
        wake_tick(self.room, native=native, presence=FakePresence())
        native.turns.append(
            agent_turn("turn-live", "relay while active wait")
        )
        self.owner_event("queue after lease")
        inbox = self.registry.inbox(self.project)
        with ListenerLease(inbox):
            result = wake_tick(
                self.room, native=native, presence=FakePresence()
            )
        self.assertEqual(result["outcomes"][0]["status"], "ACTIVE_WAIT")
        self.assertEqual(
            len(result["outcomes"][0]["published_event_ids"]), 1
        )
        self.assertEqual(native.queue_calls, [])

    def test_candidate_outstanding_still_relays_and_fences_only_own_event(self):
        self.enable_trial()
        native = FakeNative()
        native.turns.append(agent_turn("turn-ready", "ready"))
        own = self.owner_event("first instruction", key="first")
        other = self.owner_event("second instruction", key="second")
        first = self.tick(native)
        self.assertEqual(first["outcomes"][0]["status"], "ISSUED")
        native.turns.append(agent_turn("turn-relay", "relayed during candidate"))

        second = self.tick(native)
        self.assertEqual(second["outcomes"][0]["status"], "OUTSTANDING")
        self.assertEqual(len(second["outcomes"][0]["published_event_ids"]), 1)
        candidate = json.loads(
            (self.room / "runtime/boss/native-wake.json").read_text()
        )["projects"][self.project]["candidate"]
        remaining = other if candidate["event_id"] == own["event_id"] else own
        available = filter_owner_events(
            self.room, self.record, [own, other]
        )
        self.assertEqual(
            [event["event_id"] for event in available],
            [remaining["event_id"]],
        )

    def test_exact_client_id_and_content_sha_are_required(self):
        self.enable_trial()
        native = FakeNative()
        native.turns.append(agent_turn("turn-ready", "ready"))
        self.owner_event("correlated payload")
        self.tick(native)
        client_id = native.queue_calls[0][2]

        native.turns.append(
            user_turn(
                "turn-wrong-client",
                "correlated payload",
                client_id="00000000-0000-0000-0000-000000000000",
            )
        )
        wrong = receive_native(
            self.room,
            thread_id=THREAD,
            native=native,
            presence=FakePresence(),
        )
        self.assertEqual(wrong["status"], "NO_EXACT_ITEM")

        native.turns.append(
            user_turn(
                "turn-exact",
                "correlated payload",
                client_id=client_id,
            )
        )
        exact = receive_native(
            self.room,
            thread_id=THREAD,
            native=native,
            presence=FakePresence(),
        )
        self.assertEqual(exact["status"], "DELIVERED")
        self.assertEqual(exact["delivery"]["state"], "delivered")
        self.assertNotEqual(exact["delivery"]["state"], "acknowledged")

    def test_duplicate_exact_client_items_are_ambiguous(self):
        self.enable_trial()
        native = FakeNative()
        native.turns.append(agent_turn("turn-ready", "ready"))
        event = self.owner_event("ambiguous exact")
        self.tick(native)
        client_id = native.queue_calls[0][2]
        native.turns.append(
            user_turn("turn-one", "ambiguous exact", client_id=client_id)
        )
        native.turns.append(
            user_turn("turn-two", "ambiguous exact", client_id=client_id)
        )
        result = receive_native(
            self.room,
            thread_id=THREAD,
            native=native,
            presence=FakePresence(),
        )
        delivery = self.registry.inbox(self.project).get(event["event_id"])["delivery"]
        self.assertEqual(result["status"], "AMBIGUOUS")
        self.assertEqual(delivery["state"], "pending")

    def test_delivered_candidate_replays_without_ack(self):
        self.enable_trial()
        native = FakeNative()
        native.turns.append(agent_turn("turn-ready", "ready"))
        self.owner_event("replay")
        self.tick(native)
        client_id = native.queue_calls[0][2]
        native.turns.append(user_turn("turn-replay", "replay", client_id=client_id))
        first = receive_native(
            self.room,
            thread_id=THREAD,
            native=native,
            presence=FakePresence(),
        )
        replay = receive_native(
            self.room,
            thread_id=THREAD,
            native=native,
            presence=FakePresence(),
        )
        self.assertEqual(first["status"], "DELIVERED")
        self.assertEqual(replay["status"], "DELIVERED")
        self.assertEqual(replay["delivery"]["state"], "delivered")

    def test_missing_receipt_is_fenced_and_visible_without_delivery(self):
        self.enable_trial()
        native = FakeNative()
        native.return_receipts = False
        native.turns.append(agent_turn("turn-ready", "ready"))
        event = self.owner_event("missing receipt")
        result = self.tick(native)
        self.assertEqual(result["outcomes"][0]["status"], "UNKNOWN")

        pending = pending_native_receipts(self.room, self.record)
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["event_id"], event["event_id"])
        entries = inbox_owner_entries(
            self.room, self.record, [event]
        )
        self.assertEqual(entries[0]["native"]["state"], "UNKNOWN")
        self.assertEqual(entries[0]["delivery"]["state"], "pending")
        with self.assertRaises(NativeWakeError):
            assert_native_handoff_safe(self.room, self.record)

        self.registry.inbox(self.project).acknowledge(
            event["event_id"], "OWNER_REQUEST_ACCEPTED"
        )
        self.assertEqual(pending_native_receipts(self.room, self.record), [])

    def test_exact_native_item_can_resolve_unknown_queue_outcome(self):
        self.enable_trial()
        native = FakeNative(queue_error=RuntimeError("unknown submission"))
        native.turns.append(agent_turn("turn-ready", "ready"))
        self.owner_event("resolve unknown")
        unknown = self.tick(native)
        self.assertEqual(unknown["outcomes"][0]["status"], "UNKNOWN")
        self.assertEqual(len(native.queue_calls), 1)
        client_id = native.queue_calls[0][2]
        native.turns.append(
            user_turn("turn-resolve", "resolve unknown", client_id=client_id)
        )
        resolved = receive_native(
            self.room,
            thread_id=THREAD,
            native=native,
            presence=FakePresence(),
        )
        self.assertEqual(resolved["status"], "DELIVERED")
        self.assertEqual(resolved["delivery"]["state"], "delivered")

    def test_missing_event_does_not_prove_terminal_receipt(self):
        self.enable_trial()
        native = FakeNative()
        native.turns.append(agent_turn("turn-ready", "ready"))
        event = self.owner_event("will disappear")
        self.tick(native)
        (
            self.registry.inbox(self.project).events_dir
            / f"{event['event_id']}.json"
        ).unlink()
        with self.assertRaises(NativeWakeError):
            assert_native_handoff_safe(self.room, self.record)
        result = receive_native(
            self.room,
            thread_id=THREAD,
            native=native,
            presence=FakePresence(),
        )
        self.assertEqual(result["status"], "UNRESOLVED_RECEIPT")

    def test_retired_candidate_remains_fenced_without_exact_ack(self):
        self.enable_trial()
        native = FakeNative()
        native.turns.append(agent_turn("turn-ready", "ready"))
        event = self.owner_event("retire after queue")
        self.tick(native)
        self.registry.inbox(self.project).retire(
            event["event_id"],
            "test_retirement",
        )
        self.assertEqual(len(pending_native_receipts(self.room, self.record)), 1)
        with self.assertRaises(NativeWakeError):
            assert_native_handoff_safe(self.room, self.record)
        fenced = receive_native(
            self.room,
            thread_id=THREAD,
            native=native,
            presence=FakePresence(),
        )
        self.assertEqual(fenced["status"], "RETIRED_FENCED")

    def test_optional_event_id_must_match_candidate(self):
        self.enable_trial()
        native = FakeNative()
        native.turns.append(agent_turn("turn-ready", "ready"))
        event = self.owner_event("candidate")
        self.tick(native)
        with self.assertRaises(NativeWakeError):
            receive_native(
                self.room,
                thread_id=THREAD,
                native=native,
                presence=FakePresence(),
                event_id=event_id("different", self.project),
            )
        client_id = native.queue_calls[0][2]
        native.turns.append(
            user_turn(
                "turn-requested",
                "candidate",
                client_id=client_id,
            )
        )
        delivered = receive_native(
            self.room,
            thread_id=THREAD,
            native=native,
            presence=FakePresence(),
            event_id=event["event_id"],
        )
        self.assertEqual(delivered["status"], "DELIVERED")

    def test_disabled_manual_receive_does_not_publish_capture(self):
        native = FakeNative()
        native.turns.append(agent_turn("turn-ready", "ready"))
        arm_native(self.room, thread_id=THREAD, native=native)
        first = receive_native(
            self.room,
            thread_id=THREAD,
            native=native,
            presence=FakePresence(),
        )
        self.assertEqual(first["status"], "CUTOFF_ESTABLISHED")
        native.turns.append(agent_turn("turn-new", "must not publish"))
        second = receive_native(
            self.room,
            thread_id=THREAD,
            native=native,
            presence=FakePresence(),
        )
        self.assertEqual(second["published_event_ids"], [])
        notices = [
            json.loads(path.read_text())
            for path in self.registry.notices(self.project).glob("*.json")
        ]
        self.assertEqual(
            [
                notice
                for notice in notices
                if notice.get("type") in {"BOSS_MESSAGE", "BOSS_FINAL"}
            ],
            [],
        )

    def test_rapid_turn_between_read_and_queue_keeps_queued(self):
        self.enable_trial()
        native = FakeNative()
        native.turns.append(agent_turn("turn-ready", "ready"))
        self.owner_event("wait for rapid turn")

        def hook(call_number, fake):
            if call_number == 2:
                fake.turns.append(
                    agent_turn(
                        "turn-rapid",
                        "still running",
                        status="in_progress",
                        item_status="in_progress",
                    )
                )

        native.thread_hook = hook
        result = self.tick(native)
        self.assertEqual(result["outcomes"][0]["status"], "QUEUED")
        self.assertEqual(
            result["outcomes"][0]["reason"],
            "rapid native turn is not completed",
        )
        self.assertEqual(native.queue_calls, [])

    def test_disable_before_candidate_reservation_keeps_queued(self):
        self.enable_trial()
        native = FakeNative()
        native.turns.append(agent_turn("turn-ready", "ready"))
        self.owner_event("must not queue after disable")

        def hook(call_number, fake):
            if call_number == 2:
                (self.room / "runtime/boss/native-wake-policy.json").unlink()

        native.thread_hook = hook
        result = self.tick(native)
        self.assertEqual(result["outcomes"][0]["status"], "QUEUED")
        self.assertEqual(
            result["outcomes"][0]["reason"],
            "native wake policy was disabled",
        )
        self.assertEqual(native.queue_calls, [])

    def test_incomplete_visible_item_is_not_marked_seen(self):
        self.enable_trial()
        native = FakeNative()
        native.turns.append(agent_turn("turn-ready", "ready"))
        self.tick(native)
        turn = agent_turn(
            "turn-later",
            "completed later",
            item_status="in_progress",
        )
        native.turns.append(turn)
        first = self.tick(native)
        self.assertEqual(first["outcomes"][0]["published_event_ids"], [])
        turn["items"][0]["status"] = "completed"
        second = self.tick(native)
        self.assertEqual(len(second["outcomes"][0]["published_event_ids"]), 1)

    def test_same_text_in_rapid_separate_turns_publishes_twice(self):
        self.enable_trial()
        native = FakeNative()
        native.turns.append(agent_turn("turn-ready", "ready"))
        self.tick(native)
        native.turns.append(agent_turn("turn-one", "same final"))
        self.tick(native)
        native.turns.append(agent_turn("turn-two", "same final"))
        result = self.tick(native)
        self.assertEqual(len(result["outcomes"][0]["published_event_ids"]), 1)
        notices = [
            json.loads(path.read_text())
            for path in self.registry.notices(self.project).glob("*.json")
        ]
        finals = [notice for notice in notices if notice.get("type") == "BOSS_FINAL"]
        self.assertEqual([notice["body"] for notice in finals].count("same final"), 2)
        self.assertEqual(
            {notice["native_origin"]["turn_id"] for notice in finals},
            {"turn-one", "turn-two"},
        )

    def test_history_gap_fails_closed_without_advancing(self):
        self.enable_trial()
        native = FakeNative()
        native.turns.append(agent_turn("turn-ready", "ready"))
        self.tick(native)
        for index in range(64):
            native.turns.append(agent_turn(f"turn-{index}", f"message {index}"))
        result = self.tick(native)
        self.assertEqual(result["outcomes"][0]["status"], "HISTORY_GAP")

    def test_legacy_message_without_session_id_keeps_watcher_fallback(self):
        event = self.owner_event("legacy")
        event.pop("session_id")
        available = filter_owner_events(self.room, self.record, [event])
        self.assertEqual([item["event_id"] for item in available], [event["event_id"]])

    def test_handoff_preserves_unseen_ordinary_owner_message_only(self):
        ordinary = self.owner_event("old ordinary", key="ordinary")
        updated = self.registry.handoff(self.record, NEW_THREAD)
        delivered = self.owner_event("delivered elsewhere", key="delivered")
        delivered["delivery"] = {
            "state": "delivered",
            "thread_id": THREAD,
            "delivered_at": "2026-01-01T00:00:00Z",
            "acknowledged_at": None,
        }
        write_json(
            self.registry.inbox(self.project).events_dir
            / f"{delivered['event_id']}.json",
            delivered,
        )
        answer = self.owner_event(
            "old answer",
            key="answer",
            event_type="OWNER_ANSWER",
        )
        visible = filter_owner_events(
            self.room,
            updated,
            [ordinary, delivered, answer],
        )
        self.assertEqual(
            [event["event_id"] for event in visible],
            [ordinary["event_id"]],
        )
        entries = inbox_owner_entries(
            self.room,
            updated,
            [ordinary, answer],
        )
        self.assertEqual(
            [event["event_id"] for event in entries],
            [ordinary["event_id"]],
        )
        self.enable_trial()
        native = FakeNative(thread_id=NEW_THREAD)
        native.turns.append(agent_turn("new-ready", "ready"))
        woken = wake_tick(
            self.room,
            native=native,
            presence=FakePresence(thread_id=NEW_THREAD),
        )
        self.assertEqual(woken["outcomes"][0]["status"], "IDLE")
        self.assertEqual(native.queue_calls, [])

    def test_legacy_v3_387_and_retired_events_are_non_action(self):
        old = self.owner_event("old", key="old", legacy_v3_event_id=387)
        retired = self.owner_event("retired", key="retired")
        retired["delivery"] = {
            "state": "retired",
            "delivered_at": None,
            "acknowledged_at": None,
            "non_action": True,
        }
        write_json(
            self.registry.inbox(self.project).events_dir
            / f"{retired['event_id']}.json",
            retired,
        )
        self.assertEqual(
            filter_owner_events(self.room, self.record, [old, retired]),
            [],
        )

    def test_stale_owner_generation_is_not_routed(self):
        event = self.owner_event("stale")
        event["generation"] += 1
        with self.assertRaises(NativeWakeError):
            route_owner_event(self.record, event)

    def test_question_route_uses_original_answer(self):
        event = {
            **self.record,
            "event_id": event_id("question", self.project),
            "type": "OWNER_ANSWER",
            "summary": "display form",
            "original_answer": "Original answer exactly.\n",
            "delivery": {"state": "pending"},
        }
        built = route_owner_event(self.record, event)
        self.assertEqual(built["route"], "question")
        self.assertEqual(built["payload"], "Original answer exactly.\n")

    def test_files_ready_preserves_declaration_and_verified_manifest(self):
        self.enable_trial()
        content = b"review body\n"
        with mock.patch("devroom_telegram_report._scan_artifact"):
            metadata = store_owner_document(
                self.room,
                self.project,
                7001,
                "review.md",
                content,
            )
        self.assertEqual(
            metadata["relative_path"],
            f"PROJECTS/{self.project}/events/telegram-incoming/tg-7001/review.md",
        )
        staged = {
            **metadata,
            "update_id": 7001,
            "telegram_message_id": 8001,
            "caption": "exact caption",
        }
        declaration = "These are the exact files I prepared."
        event = self.registry.enqueue_files_ready(
            self.record,
            collection_id="collection1",
            owner_epoch="epoch1",
            declaration_text=declaration,
            declaration_update_id=7002,
            declaration_message_id=8002,
            files=[staged],
        )
        built = route_owner_event(self.record, event, root=self.room)
        delimiter = FILES_READY_DELIMITER.format(event_id=event["event_id"])
        self.assertTrue(built["payload"].startswith(declaration + delimiter))
        self.assertIn(event["event_id"], built["payload"])
        self.assertIn(metadata["sha256"], built["payload"])
        self.assertIn("exact caption", built["payload"])
        self.assertIn("7001", built["payload"])
        self.assertEqual(built["route"], "files_ready")
        native = FakeNative()
        native.turns.append(agent_turn("turn-ready", "ready"))
        queued = self.tick(native)
        self.assertEqual(queued["outcomes"][0]["status"], "ISSUED")
        self.assertEqual(native.queue_calls[0][1], built["payload"])

    def test_pause_resume_routes_keep_exact_text_and_project_scope(self):
        pause = self.owner_event(
            "/pause",
            key="pause",
            intent="checkpoint_then_pause",
            original_text="  checkpoint exactly\n",
        )
        built = route_owner_event(self.record, pause)
        self.assertEqual(built["route"], "pause")
        self.assertEqual(built["payload"], "  checkpoint exactly\n")
        self.assertEqual(built["scope"]["project_id"], self.project)
        resume = {
            **pause,
            "event_id": event_id("resume", self.project),
            "summary": "/resume",
            "intent": "resume_project",
            "original_text": "resume exact",
        }
        resumed = route_owner_event(self.record, resume)
        self.assertEqual(resumed["route"], "resume")
        self.assertEqual(resumed["payload"], "resume exact")

    def test_owner_message_uses_original_text_when_present(self):
        event = self.owner_event(
            "display summary",
            key="original",
            intent="instruction",
            original_text="  original Owner text\n",
        )
        built = route_owner_event(self.record, event)
        self.assertEqual(built["route"], "instruction")
        self.assertEqual(built["payload"], "  original Owner text\n")

    def test_missing_thread_argument_does_not_select_arbitrary_project(self):
        native = FakeNative()
        with self.assertRaises(NativeWakeError):
            arm_native(self.room, native=native)

    def test_stop_bound_ends_tick_before_project_work(self):
        self.enable_trial()
        native = FakeNative()
        stop = type("Stop", (), {"is_set": lambda self: True})()
        result = wake_tick(
            self.room,
            native=native,
            presence=FakePresence(),
            stop=stop,
        )
        self.assertEqual(result["status"], "STOPPED")
        self.assertEqual(native.thread_calls, 0)


if __name__ == "__main__":
    unittest.main()
