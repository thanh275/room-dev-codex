"""Project ownership and the Owner-facing side of the dev room event journal."""
from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import time

from devroom_binding import IDENTIFIER as IDENTIFIER, identifier as identifier, registry_directory, registry_lock
from devroom_events import EventError, EventInbox, ListenerLease, _atomic_write_json, _read_json
from devroom_telegram_api import contains_telegram_token

THREAD = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
EVENT_ID = re.compile(r"[a-f0-9]{32}")
OWNER_EVENTS = {"OWNER_MESSAGE", "OWNER_ANSWER", "FILES_READY"}
EXACT_OWNER_FIELDS = ("boss_id", "thread_id", "session_id", "generation")
OWNER_FILE_FIELDS = ("filename", "bytes", "sha256", "content_type", "relative_path")
NOTICE_TYPES = {
    "PROJECT_STARTED", "ACTIVE", "PLAN", "PROGRESS", "WORKER_DONE", "READY_FOR_REVIEW",
    "QUESTION", "NEEDS_INPUT", "BLOCKED", "FAILED", "BUILD_TEST", "ACCEPTANCE",
    "COMPLETED", "REPORT_READY", "INCIDENT", "INTERRUPTED", "HANDOVER", "CLEANUP",
    "PAUSED", "RESUMED",
    "TASK_COMPLETED", "MILESTONE_COMPLETED", "PROJECT_COMPLETED", "WAITING_RESOURCE",
    "WAITING_DEPENDENCY", "OWNER_QUESTION", "TASK_STARTED",
    "BOSS_MESSAGE", "BOSS_FINAL", "BOSS_INTERRUPTED",
}
QUESTION_TYPES = {"QUESTION", "OWNER_QUESTION", "NEEDS_INPUT", "BLOCKED"}
NOTICE_TEXT_LIMIT = 128 * 1024
QUESTION_AGE = 7 * 86400


def thread_identity(root: Path) -> str | None:
    thread = os.environ.get("CODEX_THREAD_ID", "")
    home = os.environ.get("CODEX_HOME", "")
    if THREAD.fullmatch(thread) and home and Path(home).resolve() == root / "config/codex/boss":
        return thread
    return None


def stable_project_id(source: Path) -> str:
    stem = re.sub(r"[^a-z0-9]+", "-", source.name.lower()).strip("-")[:48] or "project"
    digest = hashlib.sha256(str(source).encode()).hexdigest()[:12]
    return f"{stem}-{digest}"


def event_id(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()[:32]


def safe_text(value: str, limit: int = 2500, *, preserve: bool = False) -> str:
    if (not isinstance(value, str) or len(value) > limit or not value.strip()
            or re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", value)):
        raise EventError("Expected bounded nonempty text")
    if contains_telegram_token(value.encode()) or re.search(
        r"(?i)(?:sk-[A-Za-z0-9_-]{16,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|bearer +[A-Za-z0-9._~-]{20,})",
        value,
    ):
        raise EventError("Text contains a credential pattern")
    return value if preserve else value.strip()


def _telegram_id(value: int, *, message: bool = False) -> int:
    minimum = 1 if message else 0
    if type(value) is not int or not minimum <= value < 2 ** 63:
        raise EventError("Invalid Telegram message or update ID")
    return value


def _collection_files(files: list[dict]) -> list[dict]:
    if not isinstance(files, list) or not files:
        raise EventError("A ready collection requires its ordered staged files")
    seen = set()
    normalized = []
    for item in files:
        if not isinstance(item, dict) or any(field not in item for field in OWNER_FILE_FIELDS):
            raise EventError("Collection file metadata is incomplete")
        update_id = _telegram_id(item.get("update_id"))
        if update_id in seen:
            raise EventError("Collection contains a duplicate file update")
        seen.add(update_id)
        entry = {field: item[field] for field in OWNER_FILE_FIELDS}
        if (type(entry["bytes"]) is not int or entry["bytes"] < 1
                or any(not isinstance(entry[field], str) for field in OWNER_FILE_FIELDS if field != "bytes")):
            raise EventError("Collection file metadata is invalid")
        entry["update_id"] = update_id
        if item.get("telegram_message_id") is not None:
            entry["telegram_message_id"] = _telegram_id(item["telegram_message_id"], message=True)
        if item.get("caption") not in (None, ""):
            entry["caption"] = safe_text(item["caption"], 4096, preserve=True)
        normalized.append(entry)
    return normalized


def exact_event_owner(record: dict, event: dict) -> bool:
    if type(record.get("generation")) is not int or type(event.get("generation")) is not int:
        return False
    return all(record.get(field) is not None and record[field] == event.get(field)
               for field in ("project_id", *EXACT_OWNER_FIELDS))


def _question_data(question: dict) -> dict:
    options = question.get("options", [])
    if not isinstance(options, list) or len(options) > 40:
        raise EventError("Use up to 40 question options")
    options = [safe_text(option, 8192, preserve=True) for option in options]
    if sum(len(option) for option in options) > NOTICE_TEXT_LIMIT:
        raise EventError("The combined option text is too long")
    recommendation = question.get("recommendation", "")
    if recommendation:
        recommendation = safe_text(recommendation, NOTICE_TEXT_LIMIT, preserve=True)
    return {"options": options, "recommendation": recommendation,
            **({"blocked": True} if question.get("blocked") is True else {})}


class BossRegistry:
    def __init__(self, root: Path):
        self.root = root.resolve()
        self.directory = registry_directory(self.root)
        self.path = self.directory / "registry.json"

    def lock(self, name: str, *, exclusive: bool = True, nonblocking: bool = False):
        return registry_lock(self.directory, name, exclusive=exclusive, nonblocking=nonblocking)

    def snapshot(self) -> dict:
        state = _read_json(self.path, {"schema_version": 1, "projects": {}})
        if state.get("schema_version") != 1 or not isinstance(state.get("projects"), dict):
            raise EventError("Unsupported BOSS registry")
        return state["projects"]

    def checkpoint_path(self, project: str) -> Path:
        path = self.root / "PROJECTS" / identifier(project) / "checkpoint.json"
        if path.resolve() != path:
            raise EventError("Project checkpoint must use a room-owned path")
        return path

    def checkpoint(self, project: str) -> dict:
        value = _read_json(self.checkpoint_path(project), {})
        if value and value.get("project_id") != project:
            raise EventError("Checkpoint project mismatch")
        return value

    def binding(self, thread: str | None) -> dict | None:
        return next((v for v in self.snapshot().values() if v["thread_id"] == thread), None)

    def claim(self, thread: str, source: Path, project: str | None = None, *, handoff_task: str | None = None) -> dict:
        if not THREAD.fullmatch(thread or ""):
            raise EventError("Claim requires the native room BOSS thread")
        source = source.resolve(strict=True)
        if not source.is_dir():
            raise EventError("Use the project directory")
        stable = stable_project_id(source)
        project = identifier(project) if project else stable
        if handoff_task is not None:
            record = self.snapshot().get(project)
            if not record or record["workspace"] != str(source):
                raise EventError("A prepared handoff requires the existing canonical project")
            if record["thread_id"] == thread:
                if record.get("handoff_task") != identifier(handoff_task):
                    raise EventError("This thread has a different task binding")
                return record
            return self.handoff(record, thread, prepared_task=identifier(handoff_task))
        with self.lock(f"project-{project}", nonblocking=True), self.lock("registry"):
            projects = self.snapshot()
            current = projects.get(project)
            for pid, existing in projects.items():
                if pid != project and (existing["thread_id"] == thread or existing["workspace"] == str(source)):
                    raise EventError("Thread or canonical project path already has an owner")
            if current:
                if current["thread_id"] != thread or current["workspace"] != str(source):
                    raise EventError("Project already has a BOSS owner")
                return current
            checkpoint = self.checkpoint(project)
            if (checkpoint and checkpoint.get("canonical_path") != str(source)) or (not checkpoint and project != stable):
                raise EventError("Project ID does not match the canonical path")
            if not checkpoint:
                _atomic_write_json(self.checkpoint_path(project), {
                    "schema_version": 1, "project_id": project, "canonical_path": str(source),
                    "git_root": None, "branch": None, "baseline": None, "tasks": [],
                    "verification": {}, "next_action": "Record baseline and plan",
                })
            record = {
                "project_id": project, "boss_id": "boss-" + event_id(thread)[:16],
                "thread_id": thread, "session_id": thread,
                "workspace": str(source), "status": "ACTIVE",
                "generation": 1, "claimed_at": time.time(),
                "checkpoint": str(self.checkpoint_path(project)),
            }
            projects[project] = record
            _atomic_write_json(self.path, {"schema_version": 1, "projects": projects})
            self.notice(record, "PROJECT_STARTED", "BOSS đã tiếp nhận dự án.", key="claim")
            return record

    def _assert_native_wake_resolved(self, record: dict) -> None:
        """Require an outstanding native-wake candidate to be exactly acknowledged."""
        project = record["project_id"]
        path = self.directory / "native-wake.json"
        if path.resolve() != path:
            raise EventError("Native wake registry must use a room-owned path")
        wake = _read_json(path, {})
        if not wake:
            return
        if wake.get("schema_version") != 1:
            raise EventError("Unsupported native wake registry")
        projects = wake.get("projects")
        if not isinstance(projects, dict):
            raise EventError("Unsupported native wake registry")
        if project not in projects:
            return
        entry = projects[project]
        if not isinstance(entry, dict) or "candidate" not in entry:
            raise EventError("Native wake project entry is invalid")
        candidate = entry["candidate"]
        if candidate is None:
            return
        if not isinstance(candidate, dict):
            raise EventError("Native wake candidate event ID is unresolved")
        candidate_id = candidate.get("event_id")
        if not isinstance(candidate_id, str) or not EVENT_ID.fullmatch(candidate_id):
            raise EventError("Native wake candidate event ID is invalid")

        inbox = self.inbox(project)
        event = _read_json(inbox.events_dir / f"{candidate_id}.json", {})
        if not event:
            raise EventError("Native wake candidate event is missing")
        if event.get("event_id") != candidate_id:
            raise EventError("Native wake candidate event ID does not match")
        if not exact_event_owner(record, event):
            raise EventError("Native wake candidate belongs to a different owner")
        delivery = event.get("delivery")
        if (not isinstance(delivery, dict) or delivery.get("state") != "acknowledged"
                or not isinstance(delivery.get("acknowledged_at"), str)
                or not delivery["acknowledged_at"].strip()
                or delivery.get("thread_id") != record["thread_id"]
                or delivery.get("boss_id") != record["boss_id"]):
            raise EventError("Native wake candidate event is not exactly acknowledged")
        decision = inbox.decision(candidate_id)
        if (not decision or decision.get("event_id") != candidate_id
                or decision.get("thread_id") != record["thread_id"]
                or not isinstance(decision.get("decision"), str)
                or not decision["decision"].strip()
                or not isinstance(decision.get("decided_at"), str)
                or not decision["decided_at"].strip()):
            raise EventError("Native wake candidate has no authoritative ACK decision")
        details = decision.get("details")
        if not isinstance(details, dict):
            raise EventError("Native wake candidate ACK details are invalid")
        for field in ("thread_id", "boss_id"):
            if field in details and details[field] != record[field]:
                raise EventError("Native wake candidate ACK details do not match")

    def _handoff_checkpoint(self, record: dict) -> Path:
        project = record["project_id"]
        checkpoint = self.checkpoint(project)
        if not checkpoint or checkpoint.get("canonical_path") != record["workspace"]:
            raise EventError("Save the current project checkpoint before handoff")
        self._assert_native_wake_resolved(record)
        # Only unseen general messages transfer. Answers and file collections
        # remain associated with their original BOSS.
        if any(e.get("delivery", {}).get("state") == "delivered" or e["type"] in {"OWNER_ANSWER", "FILES_READY"}
               for e in self.inbox(project).pending()):
            raise EventError("Reconcile delivered Owner events and pending answers or files before handing off")
        return self.checkpoint_path(project)

    def prepare_handoff(self, record: dict, task: str) -> dict:
        project = record["project_id"]
        task = identifier(task)
        with self.lock(f"project-{project}", nonblocking=True), self.lock("registry"):
            projects = self.snapshot()
            if projects.get(project) != record:
                raise EventError("Project ownership changed")
            checkpoint = self._handoff_checkpoint(record)
            offer = {
                "task": task,
                "generation": record["generation"],
                "checkpoint_sha256": hashlib.sha256(checkpoint.read_bytes()).hexdigest(),
            }
            projects[project] = dict(record, next_handoff=offer)
            _atomic_write_json(self.path, {"schema_version": 1, "projects": projects})
            return offer

    def handoff(self, record: dict, new_thread: str, *, summary: str = "", body: str = "",
                reason: str = "", remaining: str = "", prepared_task: str | None = None) -> dict:
        from devroom_admission import AdmissionStore, SCHEDULER_OWNER_ACTORS

        project = record["project_id"]
        if not THREAD.fullmatch(new_thread or "") or new_thread == record["thread_id"]:
            raise EventError("Handoff requires a different native BOSS thread UUID")
        store = AdmissionStore(self.root)
        with (self.lock("scheduler-dispatch"),
              self.lock(f"project-{project}", nonblocking=True),
              self.lock("registry"), store._locked()):
            projects = self.snapshot()
            if projects.get(project) != record:
                raise EventError("Project ownership changed")
            checkpoint = self._handoff_checkpoint(record)
            if any(v["thread_id"] == new_thread for v in projects.values()):
                raise EventError("The receiving BOSS already owns a project")
            if prepared_task is not None and record.get("next_handoff") != {
                "task": prepared_task, "generation": record["generation"],
                "checkpoint_sha256": hashlib.sha256(checkpoint.read_bytes()).hexdigest(),
            }:
                raise EventError("The current BOSS must prepare this exact task and saved checkpoint")
            updated = dict(record, thread_id=new_thread, session_id=new_thread,
                           boss_id="boss-" + event_id(new_thread)[:16],
                           generation=record["generation"] + 1)
            for field in ("next_handoff", "handoff_task", "solo_handoff"):
                updated.pop(field, None)
            if prepared_task is not None:
                updated["handoff_task"] = prepared_task
            state = store._read_state(resolve_handoff=False)
            raw_mode = state["scheduler_mode"]
            mode = store._handoff_scheduler_mode(raw_mode, binding=record)
            if (
                mode["mode"] == "SOLO" and mode["project_id"] == project
                and mode["actor"] in SCHEDULER_OWNER_ACTORS
                and mode["boss_id"] == record["boss_id"] and mode["generation"] == record["generation"]
            ):
                updated["solo_handoff"] = {
                    "from": raw_mode, "boss_id": updated["boss_id"], "generation": updated["generation"],
                    "updated_at": datetime.now(timezone.utc).isoformat(),
                }
            projects[project] = updated
            self.notice(updated, "HANDOVER", summary or "Đã chuyển BOSS phụ trách và lưu checkpoint.",
                        key="handoff", body=body, reason=reason, remaining=remaining)
            _atomic_write_json(self.path, {"schema_version": 1, "projects": projects})
            if "solo_handoff" in updated:
                state["scheduler_mode"] = store._handoff_scheduler_mode(raw_mode, binding=updated)
                # The registry handoff is already committed. If the process
                # stops here, admission can recover it from the exact marker.
                with contextlib.suppress(OSError):
                    store._write_state(state)
            return updated

    def inbox(self, project: str) -> EventInbox:
        self.checkpoint_path(project)
        return EventInbox(self.root, project=project)

    def notices(self, project: str) -> Path:
        return self.checkpoint_path(project).parent / "events" / "notifications"

    def _question_path(self, project: str, question_id: str, *, closed: bool = False) -> Path:
        if not EVENT_ID.fullmatch(question_id):
            raise EventError("Invalid Owner question ID")
        directory = self.notices(project)
        if closed:
            directory = directory.parent / "closed-questions"
        path = directory / f"{question_id}.json"
        if path.resolve() != path:
            raise EventError("Question metadata must use a room-owned path")
        return path

    def question_closed(self, project: str, question_id: str) -> bool:
        return self._question_path(project, question_id, closed=True).is_file()

    def close_question(self, record: dict, question_id: str) -> None:
        project = record["project_id"]
        inbox = self.inbox(project)
        with inbox.locked():
            notice = _read_json(self._question_path(project, question_id), {})
            if (notice.get("project_id") != project or notice.get("event_id") != question_id
                    or notice.get("question") is None or not self._same_question_owner(record, notice)):
                raise EventError("Question belongs to a different BOSS session or does not exist")
            path = self._question_path(project, question_id, closed=True)
            if not path.exists():
                if any(event.get("question_id") == question_id for event in inbox.pending()):
                    raise EventError("The question already has an Owner answer in this BOSS inbox")
                _atomic_write_json(path, {"question_id": question_id, "thread_id": record["thread_id"],
                                          "closed_at": datetime.now(timezone.utc).isoformat()})

    def notice(self, record: dict, category: str, summary: str, *, key: str,
               remaining: str = "", reason: str = "", task_id: str | None = None,
               question: dict | None = None, report: str | None = None, body: str = "",
               attachments: list[str] | None = None, once: bool = False,
               worker_origin: dict | None = None, native_origin: dict | None = None,
               progress_sample: dict | None = None) -> dict:
        if category not in NOTICE_TYPES:
            raise EventError("Unsupported notification type")
        if question is not None and (category not in QUESTION_TYPES or report or body or attachments):
            raise EventError("Publish questions separately from reports")
        if category in {"QUESTION", "OWNER_QUESTION"} and question is None:
            raise EventError("Question notification requires question metadata")
        if question is not None:
            question = _question_data(question)
        body = safe_text(body, NOTICE_TEXT_LIMIT, preserve=True) if body else ""
        summary = safe_text(summary, NOTICE_TEXT_LIMIT, preserve=True) if summary or not body else ""
        fields = {
            "summary": summary, "body": body,
            "remaining": safe_text(remaining, NOTICE_TEXT_LIMIT, preserve=True) if remaining else "",
            "reason": safe_text(reason, NOTICE_TEXT_LIMIT, preserve=True) if reason else "",
            "task_id": identifier(task_id) if task_id else None, "question": question, "report": report,
        }
        project = record["project_id"]
        identifier(key)
        if worker_origin is not None:
            fields["worker_origin"] = worker_origin
        if native_origin is not None:
            fields["native_origin"] = native_origin
        if progress_sample is not None:
            fields["progress_sample"] = progress_sample
        ident = event_id(project, "once" if once else str(record["generation"]), category, key)
        path = self.notices(project) / f"{ident}.json"
        self.inbox(project)
        if attachments:
            if not isinstance(attachments, list) or any(not isinstance(item, str) for item in attachments):
                raise EventError("Invalid notify attachment references")
            encoded = json.dumps(attachments).encode("ascii")
            fields["attachment_request_sha256"] = hashlib.sha256(encoded).hexdigest()
        # Serializing publication separately lets the Owner inbox advance while
        # a report's allowed files are being inspected and pinned.
        with self.lock(f"notices-{project}"):
            existing = _read_json(path, {})
            if existing:
                if not once:
                    if (any(existing.get(name, "" if name == "body" else None) != value
                            for name, value in fields.items())
                            or existing.get("attachment_request_sha256") != fields.get("attachment_request_sha256")):
                        raise EventError("Notification key already used for different content")
                return existing
            if attachments:
                from devroom_telegram_report import ReportError, prepare_attachments
                try:
                    fields["attachments"] = prepare_attachments(self.root, project, ident, attachments)
                except ReportError as error:
                    raise EventError(str(error)) from None
            notice = {
                "event_id": ident, "type": category, "project_id": project,
                "boss_id": record["boss_id"], "thread_id": record["thread_id"],
                "session_id": record["session_id"], "generation": record["generation"],
                "timestamp": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
                **fields,
            }
            _atomic_write_json(path, notice)
            return notice

    def admission_paused(self, record: dict) -> bool:
        if record["status"] == "PAUSED":
            return True
        path = self.inbox(record["project_id"]).events_dir
        resumed = record.get("scheduler_resumed_at", 0)
        for entry in path.glob("*.json"):
            request = _read_json(entry, {})
            if request.get("intent") == "pause" and request.get("request_received_at", 0) > resumed:
                return True
        return False

    def enqueue_owner(self, record: dict, *, update_key: str, text: str,
                      question_id: str | None = None, owner_epoch: str | None = None,
                      original_answer: str | None = None, original_text: str | None = None,
                      intent: str = "instruction",
                      telegram_message_id: int | None = None) -> dict:
        project = record["project_id"]
        with self.lock(f"project-{project}", exclusive=intent == "pause"):
            current = self.snapshot().get(project)
            if not current or any(current[field] != record[field] for field in ("generation", "thread_id")):
                raise EventError("Project ownership changed")
            inbox = self.inbox(project)
            ident = event_id("telegram", project, update_key)
            if question_id and owner_epoch:
                # The first answer survives a crash even when its SQLite
                # update receipt has not been committed yet.
                ident = event_id("telegram-answer", project, owner_epoch, question_id)
            event = {
                "schema_version": 1, "event_id": ident,
                "type": "OWNER_ANSWER" if question_id else "OWNER_MESSAGE",
                "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "project_id": project, "boss_id": record["boss_id"], "thread_id": record["thread_id"],
                "session_id": record["session_id"], "generation": record["generation"],
                "summary": safe_text(text, NOTICE_TEXT_LIMIT if question_id else 4096, preserve=True),
                "intent": intent,
                **({"request_received_at": time.time()} if intent == "pause" else {}),
                "question_id": question_id, "source": "paired_telegram_owner",
                "telegram_update_key": update_key,
                "delivery": {"state": "pending", "delivered_at": None, "acknowledged_at": None},
            }
            if question_id and original_answer is not None:
                event["original_answer"] = safe_text(original_answer, 4096, preserve=True)
            if original_text is not None:
                event["original_text"] = safe_text(
                    original_text, NOTICE_TEXT_LIMIT if question_id else 4096, preserve=True
                )
            if telegram_message_id is not None:
                if type(telegram_message_id) is not int or telegram_message_id < 1:
                    raise EventError("Invalid Telegram message ID")
                event["telegram_message_id"] = telegram_message_id
            if not question_id:
                return inbox.enqueue(event)[0]
            with inbox.locked():
                path = inbox.events_dir / f"{ident}.json"
                existing = _read_json(path, {})
                if existing:
                    return existing
                question = _read_json(self._question_path(project, question_id), {})
                if (question.get("question") is None or question.get("project_id") != project
                        or question.get("event_id") != question_id
                        or not self._same_question_owner(record, question)
                        or self.question_closed(project, question_id)):
                    raise EventError("The Owner question is no longer open")
                age = time.time() - datetime.fromisoformat(question["timestamp"]).timestamp()
                if not 0 <= age <= QUESTION_AGE:
                    raise EventError("The Owner question has expired")
                _atomic_write_json(path, event)
                return event

    def enqueue_files_ready(self, record: dict, *, collection_id: str, owner_epoch: str,
                            declaration_text: str, declaration_update_id: int,
                            declaration_message_id: int, files: list[dict]) -> dict:
        from devroom_telegram_report import ReportError, validate_owner_document

        project = identifier(record.get("project_id"))
        key = event_id("telegram-files-ready", project, identifier(owner_epoch), identifier(collection_id))
        text = safe_text(declaration_text, 4096, preserve=True)
        payload = {
            "type": "FILES_READY", "source": "paired_telegram_owner", "intent": "file_collection",
            "summary": text, "declaration_text": text, "collection_id": collection_id,
            "declaration_update_id": _telegram_id(declaration_update_id),
            "declaration_message_id": _telegram_id(declaration_message_id, message=True),
            "files": _collection_files(files),
        }
        with self.lock(f"project-{project}", exclusive=False):
            current = self.snapshot().get(project)
            if not current or not exact_event_owner(current, record):
                raise EventError("File collection belongs to a different BOSS session")
            inbox = self.inbox(project)
            with inbox.locked():
                path = inbox.events_dir / f"{key}.json"
                existing = _read_json(path, {})
                if existing:
                    if not exact_event_owner(current, existing) or any(existing.get(name) != value
                                                                       for name, value in payload.items()):
                        raise EventError("File collection replay did not match the saved event")
                    return existing
                try:
                    for item in payload["files"]:
                        validate_owner_document(self.root, project, item["update_id"], item)
                except ReportError:
                    raise EventError("Unable to verify all staged collection files") from None
                event = {
                    "schema_version": 1, "event_id": key, "project_id": project,
                    "timestamp": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
                    **{field: current[field] for field in EXACT_OWNER_FIELDS},
                    **payload,
                    "delivery": {"state": "pending", "delivered_at": None, "acknowledged_at": None},
                }
                _atomic_write_json(path, event)
                return event

    def files_ready_supported(self, record: dict) -> bool:
        """An older ACTIVE_WAIT must exit before its inbox gets FILES_READY."""
        project = identifier(record.get("project_id"))
        current = self.snapshot().get(project)
        if not current or not exact_event_owner(current, record):
            return False
        directory = self.checkpoint_path(project).parent / "events"
        receipt_path = directory / "active_wait.json"
        try:
            if directory.resolve() != directory or receipt_path.is_symlink():
                return False
            held, pid = ListenerLease.inspect(directory / "listener.lock")
            if not held:
                return True
            receipt = _read_json(receipt_path, {})
        except (EventError, OSError, UnicodeError):
            return False
        return (pid is not None and receipt.get("pid") == pid and receipt.get("files_ready") is True
                and exact_event_owner(current, receipt))

    @staticmethod
    def _same_question_owner(record: dict, item: dict) -> bool:
        if any(item.get(field) != record[field] for field in ("boss_id", "thread_id")):
            return False
        # Notices created before the schema gained these fields already pin
        # the BOSS and native thread IDs.
        return all(item.get(field, record[field]) == record[field] for field in ("generation", "session_id"))

    def deliver(self, record: dict, event: dict) -> dict:
        inbox = self.inbox(record["project_id"])
        ident = event["event_id"]
        # The tool runs inside the bound native thread. Record the receiver before
        # returning any text. A crashed tool can replay the same receipt and ID.
        with inbox.locked():
            current = inbox.get(ident)
            receipt = current["delivery"]
            if current["type"] == "OWNER_ANSWER" and not self._same_question_owner(record, current):
                raise EventError("Owner answer belongs to a different BOSS session")
            if current["type"] == "FILES_READY" and not exact_event_owner(record, current):
                raise EventError("File collection belongs to a different BOSS session")
            if receipt["state"] in {"acknowledged", "retired"}:
                raise EventError("Owner event is no longer pending")
            if receipt.get("thread_id") not in {None, record["thread_id"]}:
                raise EventError("Owner event was delivered to a different thread")
            receipt.update(state="delivered", thread_id=record["thread_id"],
                           boss_id=record["boss_id"],
                           delivered_at=receipt.get("delivered_at") or datetime.now(timezone.utc).isoformat())
            _atomic_write_json(inbox.events_dir / f"{ident}.json", current)
        return current


def write_wait_receipt(inbox: EventInbox, record: dict, *, background: bool = False) -> Path:
    path = inbox.room_dir / "active_wait.json"
    _atomic_write_json(path, {
        "id": event_id(record["thread_id"], str(time.time_ns())), "project_id": record["project_id"],
        **{field: record[field] for field in EXACT_OWNER_FIELDS},
        "pid": os.getpid(), "files_ready": record.get("files_ready") is True,
        "background_scheduler": background,
    })
    return path
