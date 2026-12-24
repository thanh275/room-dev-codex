#!/usr/bin/env python3
"""Durable event inbox and room-listener primitives for the local dev room."""

from __future__ import annotations

import contextlib
import copy
import fcntl
import hashlib
import json
import os
import re
from pathlib import Path
import stat
import tempfile
import time
from typing import Any, Iterable


EVENT_SCHEMA_VERSION = 1
ACTION_EVENT_TYPES = {
    "TASK_STARTED",
    "ADMISSION_BLOCKED",
    "READY_FOR_REVIEW",
    "NEEDS_INPUT",
    "BLOCKED",
    "FAILED",
    "RUNTIME_PROBLEM",
}


class EventError(RuntimeError):
    """Expected event-store failure with a safe message."""


def event_timestamp() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _atomic_write_json(path: Path, value: Any, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temp = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write((json.dumps(value, indent=2, sort_keys=False) + "\n").encode("utf-8"))
            handle.flush()
            os.fsync(handle.fileno())
        temp.chmod(mode)
        os.replace(temp, path)
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if temp.exists():
            temp.unlink()


def _read_json(path: Path, default: dict[str, Any]) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return copy.deepcopy(default)
    except (OSError, json.JSONDecodeError) as exc:
        raise EventError(f"Invalid event runtime JSON: {path}") from exc
    if not isinstance(value, dict):
        raise EventError(f"Event runtime JSON must be an object: {path}")
    return value


def stable_event_id(
    event_type: str,
    task_id: str,
    attempt: int,
    thread_id: str,
    turn_id: str,
    question_id: str | None = None,
    content_key: str | None = None,
) -> str:
    identity = "\0".join(
        [
            str(EVENT_SCHEMA_VERSION),
            event_type,
            task_id,
            str(attempt),
            thread_id,
            turn_id,
            question_id or "",
            content_key or "",
        ]
    )
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()[:32]


class EventInbox:
    """Small atomic JSON inbox stored under tasks/runtime."""

    def __init__(self, root: str | Path, *, project: str | None = None):
        self.root = Path(root).resolve(strict=False)
        if project is not None and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", project):
            raise EventError("Invalid event namespace")
        self.room_dir = (self.root / "PROJECTS" / project / "events" if project
                         else self.root / "tasks" / "runtime")
        if project and self.room_dir.resolve() != self.room_dir:
            raise EventError("Event namespace escapes its project")
        self.events_dir = self.room_dir / "events"
        self.decisions_dir = self.room_dir / "decisions"
        self.cancellations_dir = self.room_dir / "cancellations"
        self.answers_dir = self.room_dir / "answers"
        self.incidents_path = self.room_dir / "incidents.json"
        self.rejections_path = self.room_dir / "rejections.json"
        self.lock_path = self.room_dir / "room.lock"
        self.listener_lock_path = self.room_dir / "listener.lock"
        self._ensure_layout()

    def _ensure_layout(self) -> None:
        for directory in (
            self.room_dir,
            self.events_dir,
            self.decisions_dir,
            self.cancellations_dir,
            self.answers_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            directory.chmod(0o700)
        for path in (self.incidents_path, self.rejections_path):
            if not path.exists():
                _atomic_write_json(path, {})

    @contextlib.contextmanager
    def locked(self) -> Iterable[None]:
        with self.lock_path.open("a+") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def _event_path(self, event_id: str) -> Path:
        return self.events_dir / f"{event_id}.json"

    def get(self, event_id: str) -> dict[str, Any]:
        if not isinstance(event_id, str) or not event_id:
            raise EventError("Event ID must be a non-empty string")
        event = _read_json(self._event_path(event_id), {})
        if not event:
            raise EventError(f"Unknown event: {event_id}")
        return event

    def make_event(
        self,
        event_type: str,
        *,
        task_id: str,
        attempt: int,
        worker_id: str,
        thread_id: str,
        turn_id: str,
        summary: str,
        result_path: str | None = None,
        result_sha256: str | None = None,
        identity_key: str | None = None,
        evidence_paths: list[str] | None = None,
        question: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if event_type not in ACTION_EVENT_TYPES:
            raise EventError(f"Unsupported event type: {event_type}")
        question_id = None
        question_event: dict[str, Any] | None = None
        if question is not None:
            question_id = question.get("question_id")
            if not isinstance(question_id, str) or not question_id:
                raise EventError("Question metadata requires question_id")
            question_event = {
                "question_id": question_id,
                "question": str(question.get("question") or "")[:4000],
                "options": [
                    str(item)[:500]
                    for item in question.get("options", [])
                    if isinstance(item, str)
                ][:20],
                "recommendation": str(question.get("recommendation") or "")[:1000],
                "checkpoint": str(question.get("checkpoint") or "")[:2000],
            }
        event_id = stable_event_id(
            event_type,
            task_id,
            attempt,
            thread_id,
            turn_id,
            question_id,
            "\0".join(part for part in (result_sha256, identity_key) if part),
        )
        return {
            "schema_version": EVENT_SCHEMA_VERSION,
            "event_id": event_id,
            "type": event_type,
            "timestamp": event_timestamp(),
            "task_id": task_id,
            "attempt": attempt,
            "worker_id": worker_id,
            "thread_id": thread_id,
            "turn_id": turn_id,
            "summary": str(summary).strip()[:500],
            "identity_key": identity_key,
            "result_path": result_path,
            "result_sha256": result_sha256,
            "evidence_paths": list(dict.fromkeys(evidence_paths or []))[:50],
            **({"question": question_event} if question_event is not None else {}),
            "delivery": {
                "state": "pending",
                "delivered_at": None,
                "acknowledged_at": None,
            },
        }

    def enqueue(self, event: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        event_id = event.get("event_id")
        if not isinstance(event_id, str) or not event_id:
            raise EventError("Event has no stable event_id")
        with self.locked():
            existing = _read_json(self._event_path(event_id), {})
            if existing:
                return existing, False
            _atomic_write_json(self._event_path(event_id), event)
            return event, True

    def pending(self, *, task_id: str | None = None) -> list[dict[str, Any]]:
        values: list[dict[str, Any]] = []
        for path in sorted(self.events_dir.glob("*.json")):
            event = _read_json(path, {})
            if not event:
                continue
            delivery = event.get("delivery") or {}
            if delivery.get("state") in {"acknowledged", "retired"}:
                continue
            if task_id is not None and event.get("task_id") != task_id:
                continue
            values.append(event)
        values.sort(key=lambda item: (str(item.get("timestamp")), str(item.get("event_id"))))
        return values

    def mark_delivered(self, event_id: str) -> dict[str, Any]:
        with self.locked():
            event = self.get(event_id)
            delivery = dict(event.get("delivery") or {})
            if delivery.get("state") not in {"acknowledged", "retired"}:
                delivery["state"] = "delivered"
                delivery["delivered_at"] = delivery.get("delivered_at") or event_timestamp()
                event["delivery"] = delivery
                _atomic_write_json(self._event_path(event_id), event)
            return event

    def save_answer(self, event_id: str, answer: str) -> Path:
        if not isinstance(answer, str) or not answer.strip():
            raise EventError("Answer must be a non-empty string")
        event = self.get(event_id)
        if event.get("type") != "NEEDS_INPUT":
            raise EventError("Only NEEDS_INPUT events accept an answer")
        path = self.answers_dir / f"{event_id}.md"
        if path.exists():
            if path.read_text(encoding="utf-8") != answer:
                raise EventError("A different durable answer already exists for this event")
            return path
        fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
        temp = Path(temp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(answer)
                handle.flush()
                os.fsync(handle.fileno())
            temp.chmod(0o600)
            os.replace(temp, path)
            directory_fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            if temp.exists():
                temp.unlink()
        return path

    def answer_path(self, event_id: str) -> Path:
        return self.answers_dir / f"{event_id}.md"

    def decision(self, event_id: str) -> dict[str, Any]:
        return _read_json(self.decisions_dir / f"{event_id}.json", {})

    def record_cancellation(self, event_id: str, reason: str) -> dict[str, Any]:
        if not isinstance(reason, str) or not reason.strip():
            raise EventError("Cancellation reason must be a non-empty string")
        event = self.get(event_id)
        if event.get("type") != "NEEDS_INPUT":
            raise EventError("Explicit cancellation is only for NEEDS_INPUT")
        path = self.cancellations_dir / f"{event_id}.json"
        value = {
            "schema_version": EVENT_SCHEMA_VERSION,
            "event_id": event_id,
            "task_id": event.get("task_id"),
            "attempt": event.get("attempt"),
            "thread_id": event.get("thread_id"),
            "turn_id": event.get("turn_id"),
            "question_id": (event.get("question") or {}).get("question_id"),
            "decision": "CANCELLED_BY_BOSS",
            "reason": reason[:300],
            "cancelled_at": event_timestamp(),
        }
        with self.locked():
            existing = _read_json(path, {})
            if existing and existing.get("reason") != reason[:300]:
                raise EventError("A different cancellation already exists for this event")
            if not existing:
                _atomic_write_json(path, value)
                existing = value
            return existing

    def record_decision(
        self,
        event_id: str,
        decision: str,
        *,
        actor: str = "BOSS",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not isinstance(decision, str) or not decision.strip():
            raise EventError("Decision must be a non-empty string")
        event = self.get(event_id)
        path = self.decisions_dir / f"{event_id}.json"
        with self.locked():
            existing = _read_json(path, {})
            if existing:
                if existing.get("decision") != decision:
                    raise EventError("A different durable decision already exists for this event")
                return existing
            value = {
                "schema_version": EVENT_SCHEMA_VERSION,
                "event_id": event_id,
                "type": event.get("type"),
                "task_id": event.get("task_id"),
                "attempt": event.get("attempt"),
                "thread_id": event.get("thread_id"),
                "turn_id": event.get("turn_id"),
                "question_id": (event.get("question") or {}).get("question_id"),
                "decision": decision,
                "actor": actor,
                "decided_at": event_timestamp(),
                "details": details or {},
            }
            _atomic_write_json(path, value)
            return value

    def acknowledge(
        self,
        event_id: str,
        decision: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        current = self.get(event_id)
        if (current.get("delivery") or {}).get("state") == "retired":
            return current
        decision_path = self.decisions_dir / f"{event_id}.json"
        existing_decision = _read_json(decision_path, {})
        if not existing_decision:
            self.record_decision(event_id, decision, details=details)
        elif (
            existing_decision.get("decision") != decision
            and existing_decision.get("decision") != "ANSWERED"
        ):
            raise EventError("A different durable decision already exists for this event")
        with self.locked():
            event = self.get(event_id)
            delivery = dict(event.get("delivery") or {})
            if delivery.get("state") == "retired":
                return event
            if delivery.get("state") != "acknowledged":
                now = event_timestamp()
                delivery.update(
                    {
                        "state": "acknowledged",
                        "delivered_at": delivery.get("delivered_at") or now,
                        "acknowledged_at": now,
                    }
                )
                event["delivery"] = delivery
                _atomic_write_json(self._event_path(event_id), event)
            return event

    def acknowledge_matching(
        self,
        *,
        task_id: str,
        attempt: int,
        types: set[str],
        decision: str,
        details: dict[str, Any] | None = None,
    ) -> list[str]:
        acknowledged: list[str] = []
        for event in self.pending(task_id=task_id):
            if event.get("attempt") != attempt or event.get("type") not in types:
                continue
            self.acknowledge(str(event["event_id"]), decision, details=details)
            acknowledged.append(str(event["event_id"]))
        return acknowledged

    def retire(
        self,
        event_id: str,
        reason: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not isinstance(reason, str) or not reason.strip():
            raise EventError("Retirement reason must be a non-empty string")
        with self.locked():
            event = self.get(event_id)
            delivery = dict(event.get("delivery") or {})
            if delivery.get("state") == "acknowledged":
                return event
            if delivery.get("state") == "retired":
                return event
            now = event_timestamp()
            delivery.update(
                {
                    "state": "retired",
                    "non_action": True,
                    "retired_at": now,
                    "retire_reason": reason[:300],
                }
            )
            event["delivery"] = delivery
            event["rejection"] = {
                "reason": reason[:300],
                "retired_at": now,
                "details": details or {},
            }
            _atomic_write_json(self._event_path(event_id), event)
            rejections = _read_json(self.rejections_path, {})
            key = hashlib.sha256(
                f"{event_id}\0{reason}".encode("utf-8")
            ).hexdigest()[:24]
            rejections[key] = {
                "timestamp": now,
                "event_id": event_id,
                "task_id": event.get("task_id"),
                "attempt": event.get("attempt"),
                "thread_id": event.get("thread_id"),
                "turn_id": event.get("turn_id"),
                "method": "event/reconcile",
                "reason": reason[:300],
            }
            if len(rejections) > 100:
                oldest = sorted(
                    rejections,
                    key=lambda item: rejections[item].get("timestamp", ""),
                )
                for event_key in oldest[: len(rejections) - 100]:
                    rejections.pop(event_key, None)
            _atomic_write_json(self.rejections_path, rejections)
            return event

    def incident_generation(self, incident_key: str) -> int:
        with self.locked():
            incidents = _read_json(self.incidents_path, {})
            existing = incidents.get(incident_key)
            if not isinstance(existing, dict):
                return 1
            generation = existing.get("generation")
            if not isinstance(generation, int) or generation < 1:
                generation = 1
            return generation if existing.get("state") == "active" else generation + 1

    def reject_message(
        self,
        *,
        task_id: str,
        attempt: Any,
        thread_id: Any,
        turn_id: Any,
        reason: str,
        method: Any,
    ) -> None:
        key = hashlib.sha256(
            "\0".join(
                [
                    str(task_id),
                    str(attempt),
                    str(thread_id),
                    str(turn_id),
                    str(method),
                    reason,
                ]
            ).encode("utf-8")
        ).hexdigest()[:24]
        with self.locked():
            values = _read_json(self.rejections_path, {})
            if key in values:
                return
            values[key] = {
                "timestamp": event_timestamp(),
                "task_id": task_id,
                "attempt": attempt,
                "thread_id": thread_id,
                "turn_id": turn_id,
                "method": method,
                "reason": reason[:300],
            }
            if len(values) > 100:
                oldest = sorted(values, key=lambda item: values[item].get("timestamp", ""))
                for event_key in oldest[: len(values) - 100]:
                    values.pop(event_key, None)
            _atomic_write_json(self.rejections_path, values)

    def record_incident(
        self,
        incident_key: str,
        event: dict[str, Any],
        *,
        details: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], bool]:
        with self.locked():
            incidents = _read_json(self.incidents_path, {})
            existing = incidents.get(incident_key)
            if isinstance(existing, dict) and existing.get("state") == "active":
                return self.get(str(existing["event_id"])), False
            event_id = str(event["event_id"])
            stored_event = _read_json(self._event_path(event_id), {})
            created = not bool(stored_event)
            if not stored_event:
                _atomic_write_json(self._event_path(event_id), event)
                stored_event = event
            incidents[incident_key] = {
                "state": "active",
                "event_id": stored_event["event_id"],
                "generation": int((details or {}).get("generation", 1)),
                "updated_at": event_timestamp(),
                "details": details or {},
            }
            _atomic_write_json(self.incidents_path, incidents)
            return stored_event, created

    def resolve_incidents(self, prefix: str) -> None:
        with self.locked():
            incidents = _read_json(self.incidents_path, {})
            changed = False
            for key, value in incidents.items():
                if key.startswith(prefix) and value.get("state") == "active":
                    value["state"] = "resolved"
                    value["updated_at"] = event_timestamp()
                    event_id = value.get("event_id")
                    if isinstance(event_id, str):
                        event = _read_json(self._event_path(event_id), {})
                        delivery = dict(event.get("delivery") or {})
                        if event and delivery.get("state") not in {
                            "acknowledged",
                            "retired",
                        }:
                            delivery.update(
                                {
                                    "state": "retired",
                                    "non_action": True,
                                    "retired_at": event_timestamp(),
                                    "retire_reason": "incident_recovered",
                                }
                            )
                            event["delivery"] = delivery
                            event["rejection"] = {
                                "reason": "incident_recovered",
                                "retired_at": delivery["retired_at"],
                                "details": {"incident_key": key},
                            }
                            _atomic_write_json(self._event_path(event_id), event)
                    changed = True
            if changed:
                _atomic_write_json(self.incidents_path, incidents)


class ListenerLease:
    """One room-level listener lock with an ownership receipt."""

    def __init__(self, inbox: EventInbox):
        self.path = inbox.listener_lock_path
        self._handle: Any = None

    @staticmethod
    def inspect(path: Path) -> tuple[bool, int | None]:
        """Check for an exclusive listener without taking its receipt or writing a lock file."""
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return False, None
        with os.fdopen(fd, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise EventError("Invalid listener lease file")
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                fields = handle.readline(128).split(maxsplit=1)
                pid = int(fields[0]) if fields and fields[0].isdigit() else None
                return True, pid if pid and pid > 1 else None
            return False, None

    def __enter__(self) -> "ListenerLease":
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._handle = self.path.open("a+")
        try:
            fcntl.flock(
                self._handle.fileno(),
                fcntl.LOCK_EX | fcntl.LOCK_NB,
            )
        except BlockingIOError as exc:
            self._handle.close()
            self._handle = None
            raise EventError("Another room listener already owns ACTIVE_WAIT") from exc
        self._handle.seek(0)
        self._handle.truncate()
        self._handle.write(f"{os.getpid()} {event_timestamp()}\n")
        self._handle.flush()
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        if self._handle is not None:
            fcntl.flock(self._handle.fileno(), fcntl.LOCK_UN)
            self._handle.close()
            self._handle = None
