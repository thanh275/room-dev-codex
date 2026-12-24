#!/usr/bin/env python3
"""Single local Telegram receiver and durable delivery journal."""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
from html import escape, unescape
import inspect
import json
import os
from pathlib import Path
import re
import secrets
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from devroom_progress import card_sample, read_sample, render_card, settings

from devroom_admission import AdmissionStore
from devroom_events import _atomic_write_json
from devroom_boss import (BossRegistry, EVENT_ID, EventError, exact_event_owner, identifier,
                          safe_text, thread_identity)
from devroom_scheduler import task_state
from devroom_telegram_api import TelegramAPI, TelegramError, read_token
from devroom_telegram_collections import FileCollections, CollectionError, parse_manifest
from devroom_telegram_menu import HELP, ROUTES, register_menu
from devroom_telegram_supervisor import ReceiverSupervisor
from devroom_process_identity import birth_matches, ps_environment
from devroom_telegram_report import ReportError, owner_document_limit, report_document

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path(__file__).resolve()
SOURCE_SHA256 = hashlib.sha256(SOURCE.read_bytes()).hexdigest()
LOCAL_ERRORS = (EventError, OSError, sqlite3.Error, ValueError, KeyError)
PROGRESS = {"ACTIVE", "PROGRESS"}
PROJECT_HASH = re.compile(r"-[a-f0-9]{12}$")
NOTICE_HEADINGS = {
    "PROJECT_STARTED": ("🚀", "Đã bắt đầu"),
    "PLAN": ("🗺", "Kế hoạch"),
    "ACTIVE": ("🔄", "Đang thực hiện"),
    "PROGRESS": ("🔄", "Tiến độ"),
    "BUILD_TEST": ("🧪", "Build và kiểm thử"),
    "ACCEPTANCE": ("✅", "Đã nghiệm thu"),
    "WORKER_DONE": ("🔍", "Sẵn sàng review"),
    "READY_FOR_REVIEW": ("🔍", "Sẵn sàng review"),
    "BLOCKED": ("⛔", "Đang vướng"),
    "NEEDS_INPUT": ("❓", "Cần ý kiến"),
    "QUESTION": ("❓", "Cần ý kiến"),
    "OWNER_QUESTION": ("❓", "Cần ý kiến"),
    "FAILED": ("❌", "Thất bại"),
    "COMPLETED": ("🎉", "Đã hoàn thành"),
    "TASK_STARTED": ("▶️", "Worker đã bắt đầu"),
    "TASK_COMPLETED": ("✅", "Đã hoàn thành task"),
    "MILESTONE_COMPLETED": ("🏁", "Đã hoàn thành mốc"),
    "PROJECT_COMPLETED": ("🎉", "Đã hoàn thành dự án"),
    "WAITING_RESOURCE": ("⏳", "Đang chờ tài nguyên"),
    "WAITING_DEPENDENCY": ("⏳", "Đang chờ công việc phụ thuộc"),
    "REPORT_READY": ("📄", "Báo cáo đã sẵn sàng"),
    "BOSS_MESSAGE": ("💬", "Tin nhắn từ BOSS"),
    "BOSS_FINAL": ("📄", "Kết quả lượt làm việc"),
    "BOSS_INTERRUPTED": ("⚠️", "Lượt làm việc gián đoạn"),
    "INCIDENT": ("⚠️", "Có sự cố"),
    "INTERRUPTED": ("⚠️", "Phiên theo dõi bị gián đoạn"),
    "HANDOVER": ("🤝", "Đã bàn giao"),
    "CLEANUP": ("🧹", "Dọn dẹp"),
    "PAUSED": ("⏸", "Đã tạm dừng"),
    "RESUMED": ("▶️", "Đã tiếp tục"),
    "QUEUED": ("📥", "Đã lưu yêu cầu"),
    "DELIVERED": ("📨", "Đã chuyển đến phiên BOSS"),
    "ACKNOWLEDGED": ("✅", "BOSS đã nhận yêu cầu"),
}
VALID_REPLY_AGE = 86400
QUESTION_AGE = 7 * VALID_REPLY_AGE
OPTION_LABEL = re.compile(r"^([0-9]{1,3}|[A-Za-z])(?:[.)]\s+|\s*[-–—:]\s*)")
CALLBACK = re.compile(r"q:([a-f0-9]{32}):([1-9][0-9]{0,2}|other)")
HTML_TAG = re.compile(r"(</?(?:b|i|code|pre)>|<a href=\"[^\"]*\">|</a>)")
HTML_TAG_NAME = re.compile(r"^</?([a-z]+)(?:\s[^>]*)?>$")
SAFE_LINK = re.compile(r"https?://[^\s]+", re.IGNORECASE)
SECRET_TEXT = re.compile(
    r"(?i)(?:sk-[a-z0-9_-]{16,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|"
    r"bearer +[a-z0-9._~-]{20,}|"
    r'["\'](?:access_token|refresh_token|id_token|client_secret|api_key|password|token)["\']'
    r"\s*:\s*[\"'][^\"']{8,}[\"'])"
)
INLINE_MARKDOWN = re.compile(
    r"(?P<code>`([^`\n]+)`)"
    r"|(?P<link>\[([^\]\n]+)\]\(([^)\n]+)\))"
    r"|(?P<strong>\*\*([^*\n]+)\*\*|__([^_\n]+)__)"
    r"|(?P<emphasis>\*([^*\n]+)\*|_([^_\n]+)_)"
)
MESSAGE_LIMIT = 4096
CAPTION_LIMIT = 1024
PART_SIZE = 3800
OWNER_FILE_LIMIT = 19_000_000
OWNER_FILE_SUFFIXES = {".md", ".txt", ".json", ".pdf", ".zip", ".sha256", ".png", ".jpg", ".jpeg"}
IMPLICIT_TEXT_PREFIX = re.compile(r"^\s*(?:đã gửi|tôi đã gửi|mình đã gửi|hãy|vui lòng|kiểm tra)\b", re.IGNORECASE)
NATIVE_WAKE_INTERVAL = 2.0
NATIVE_WAKE_FAILURE_DELAY = 5.0
NATIVE_WAKE_IMPORT_DELAY = 30.0
NATIVE_JOIN_TIMEOUT = 5.0
LEGACY_FILE_MIGRATION = "incoming_files_collection_id_v4"
PROJECT_VISIBILITY_CONFIG = Path("config/telegram-project-visibility.json")
PROJECT_VISIBILITY_SCHEMA = 1
def valid_owner_filename(filename):
    try:
        value = safe_text(filename, 180, preserve=True)
    except EventError:
        return False
    path = Path(value)
    return (value == value.strip() and path.name == value and "\\" not in value
            and not value.startswith(".") and path.suffix.lower() in OWNER_FILE_SUFFIXES
            and not any(ord(char) < 32 for char in value))


def pair_hash(salt: str, code: str) -> str:
    return hmac.new(salt.encode(), code.encode(), hashlib.sha256).hexdigest()


def preview(value: str, limit: int) -> str:
    value = value.strip()
    # Count supplementary characters as two units before escaping HTML.
    encoded = value.encode("utf-16-le")
    if len(encoded) > limit * 2:
        value = encoded[:(limit - 1) * 2].decode("utf-16-le", errors="ignore").rstrip() + "…"
    return escape(value, quote=False)


def owner_path_text(value: str, root: Path | None = None) -> str:
    """Make room-owned absolute paths readable without changing durable source."""
    if not root:
        return value
    try:
        room = str(Path(root).resolve()).rstrip("/")
    except (OSError, TypeError, ValueError):
        return value
    if not room:
        return value
    value = value.replace(room + "/", "")
    return "thư mục phòng" if value == room else value


def safe_owner_text(value, root: Path | None = None) -> str:
    """Return bounded display text with credentials and room paths redacted."""
    if not isinstance(value, str):
        return ""
    value = value.replace("\r\n", "\n").replace("\r", "\n")
    value = "".join(character for character in value
                    if character in "\n\t" or ord(character) >= 32)
    value = owner_path_text(value, root)
    value = re.sub(r"(?is)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
                   "[đã ẩn]", value)
    value = SECRET_TEXT.sub("[đã ẩn]", value)
    return re.sub(r"(?im)\b(password|authorization|cookie|client_secret|api[_-]?key|access_token|refresh_token|token)\b\s*[:=]\s*[^\n]+",
                  r"\1 [đã ẩn]", value)


def sanitize_label(value, root: Path | None = None) -> str:
    """Normalize one resource label; callers remain responsible for HTML escaping."""
    value = safe_owner_text(value, root)
    return " ".join(value.split())


def _safe_href(value: str) -> str | None:
    value = value.strip()
    return value if SAFE_LINK.fullmatch(value) else None


def render_inline(value: str, root: Path | None = None) -> str:
    """Escape plain text, then apply the small Telegram Markdown subset we support."""
    value = safe_owner_text(value, root)
    result, offset = [], 0
    for match in INLINE_MARKDOWN.finditer(value):
        result.append(escape(value[offset:match.start()], quote=False))
        if match.group("code"):
            result.append(f"<code>{escape(match.group(2), quote=False)}</code>")
        elif match.group("link"):
            label = render_inline(match.group(4), root)
            target = match.group(5).strip()
            href = _safe_href(target)
            if href:
                result.append(f'<a href="{escape(href, quote=True)}">{label}</a>')
            else:
                result.append(label + " (" + escape(target, quote=False) + ")")
        elif match.group("strong"):
            body = match.group(7) if match.group(7) is not None else match.group(8)
            result.append(f"<b>{render_inline(body, root)}</b>")
        elif match.group("emphasis"):
            body = match.group(10) if match.group(10) is not None else match.group(11)
            result.append(f"<i>{render_inline(body, root)}</i>")
        offset = match.end()
    result.append(escape(value[offset:], quote=False))
    return "".join(result)


def render_markdown(value: str, root: Path | None = None) -> str:
    """Render headings, lists, emphasis and code without treating input as HTML."""
    lines = safe_owner_text(value, root).splitlines()
    output, fence = [], []
    in_fence = False
    for line in lines:
        if re.match(r"^\s*```", line):
            if in_fence:
                output.append("<pre>" + escape("\n".join(fence), quote=False) + "</pre>")
                fence = []
            in_fence = not in_fence
            continue
        if in_fence:
            fence.append(line)
            continue
        heading = re.match(r"^#{1,6}\s+(.+?)\s*#*\s*$", line)
        if heading:
            output.append(f"<b>{render_inline(heading.group(1), root)}</b>")
            continue
        bullet = re.match(r"^(\s*)[-*+]\s+(.+)$", line)
        if bullet:
            output.append(bullet.group(1) + "• " + render_inline(bullet.group(2), root))
            continue
        ordered = re.match(r"^(\s*\d{1,4}[.)])\s+(.+)$", line)
        if ordered:
            output.append(ordered.group(1) + " " + render_inline(ordered.group(2), root))
            continue
        quote = re.match(r"^\s*>\s?(.*)$", line)
        if quote:
            output.append("▎ " + render_inline(quote.group(1), root))
            continue
        output.append(render_inline(line, root))
    if in_fence:
        output.append("<pre>" + escape("\n".join(fence), quote=False) + "</pre>")
    return "\n".join(output)


def heading(icon: str, name: str, status: str = "") -> str:
    title = f"{icon} <b>{preview(name, 150)}</b>"
    return f"{title}\n<b>{status}</b>" if status else title


def option_labels(options):
    explicit = [OPTION_LABEL.match(option) for option in options]
    labels = [match[1].upper() for match in explicit if match]
    if len(labels) == len(options) and len(set(labels)) == len(options):
        return labels, True
    return [str(number) for number in range(1, len(options) + 1)], False


def reply_option(raw, options):
    labels, _ = option_labels(options)
    short = raw.strip().rstrip(".)").upper()
    if short in labels:
        return options[labels.index(short)]
    if short.isascii() and short.isdecimal() and len(short) <= 3 and 1 <= int(short) <= len(options):
        return options[int(short) - 1]
    return raw


def notification_text(event: dict, name: str, *, status: str = "",
                      root: Path | None = None) -> str:
    category = event["type"]
    icon, title = NOTICE_HEADINGS.get(category, ("📌", "Cập nhật"))
    if (event.get("question") or {}).get("blocked"):
        icon, title = NOTICE_HEADINGS["BLOCKED"]
    lines = [heading(icon, name, title)]
    if event.get("task_id"):
        lines.append(f"<b>Task</b> · {escape(event['task_id'], quote=False)}")
    if status:
        lines.append(status)

    def content(value):
        # Only routing values belonging to this notice are hidden. Dates or IDs
        # the author uses as report content are otherwise kept verbatim.
        for field in ("project_id", "event_id", "boss_id", "thread_id", "session_id", "timestamp"):
            route_value = event.get(field)
            if route_value:
                value = value.replace(route_value, name if field == "project_id" else "")
        return safe_owner_text(value, root)

    for key, label in (("summary", ""), ("body", ""), ("reason", "Lý do"),
                       ("remaining", "Việc cần làm tiếp")):
        if event.get(key):
            prefix = f"<b>{label}</b>\n" if label else ""
            value = content(event[key])
            rendered = render_markdown(value) if key in {"body", "reason", "remaining"} else escape(
                value, quote=False)
            lines.append(prefix + rendered)
    question = event.get("question")
    if question is not None:
        if event.get("timestamp"):
            created = datetime.fromisoformat(event["timestamp"]).astimezone(timezone(timedelta(hours=7)))
            lines.append(f"Đang chờ Owner · {created:%d/%m %H:%M:%S} UTC+7")
        options = question.get("options", [])
        if options:
            labels, explicit = option_labels(options)
            rendered = (option if explicit else f"{label} — {option}"
                        for label, option in zip(labels, options))
            lines.append("<b>Lựa chọn</b>\n" + "\n".join(
                "• " + render_inline(content(option)) for option in rendered))
        if question.get("recommendation"):
            lines.append("<b>Đề xuất</b>\n" + render_markdown(content(question["recommendation"])))
        instruction = ("Chọn nút bên dưới, hoặc Reply bằng số, chữ hay câu trả lời của bạn."
                       if options else "Nhập câu trả lời của bạn.")
        lines.append("<b>Hãy reply trực tiếp tin nhắn này</b>\n" + instruction)
    return "\n\n".join(lines)


def visible_units(markup):
    return len(unescape(HTML_TAG.sub("", markup)).encode("utf-16-le")) // 2


def split_html(markup):
    """Split the gateway's escaped text and supported tags into valid HTML parts."""
    parts, tags, current = [], [], []
    remaining = PART_SIZE

    def finish():
        nonlocal current, remaining
        parts.append("".join(current) + "".join(f"</{tag}>" for tag in reversed(tags)))
        current = [f"<{tag}>" for tag in tags]
        remaining = PART_SIZE

    def append(line):
        nonlocal remaining
        for fragment in HTML_TAG.split(line):
            if HTML_TAG.fullmatch(fragment):
                current.append(fragment)
                name = HTML_TAG_NAME.fullmatch(fragment).group(1)
                if fragment.startswith("</"):
                    tags.pop()
                else:
                    tags.append(name)
            else:
                current.append(fragment)
        remaining -= visible_units(line)

    for line in markup.splitlines(keepends=True):
        units = visible_units(line)
        if units > PART_SIZE:
            if current and visible_units("".join(current)) > 0:
                finish()
            plain = unescape(HTML_TAG.sub("", line))
            while plain:
                encoded = plain.encode("utf-16-le")
                piece = encoded[:remaining * 2].decode("utf-16-le", errors="ignore")
                current.append(escape(piece, quote=False))
                plain = plain[len(piece):]
                remaining -= len(piece.encode("utf-16-le")) // 2
                if plain:
                    finish()
            continue
        if current and remaining < units:
            finish()
        append(line)
    if current:
        parts.append("".join(current))
    return parts


def message_list(header: str, entries) -> str:
    # The durable outbox planner can split the complete list across parts.
    return "\n\n".join([header, *entries])


class Gateway:
    def __init__(self, root: Path):
        self.root = root.resolve()
        self.notification_policy = settings(self.root)
        self.registry = BossRegistry(root)
        self.directory = root / "runtime" / "telegram"
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.directory.resolve() != self.directory:
            raise EventError("Telegram runtime directory must be room-owned")
        self.directory.chmod(0o700)
        database = self.directory / "gateway.sqlite3"
        if database.is_symlink():
            raise EventError("Telegram database must be room-owned")
        self.db = sqlite3.connect(database, timeout=15)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS outbound (
                id TEXT PRIMARY KEY, epoch TEXT NOT NULL, chat INTEGER NOT NULL,
                text TEXT NOT NULL, project TEXT, question TEXT, report TEXT,
                status TEXT NOT NULL DEFAULT 'QUEUED', due REAL NOT NULL DEFAULT 0,
                telegram_message INTEGER, parse_mode TEXT, payload TEXT,
                previous_part TEXT, keyboard INTEGER NOT NULL DEFAULT 0, receipt TEXT,
                artifact_key TEXT, telegram_file TEXT
            );
            CREATE UNIQUE INDEX IF NOT EXISTS message_mapping
                ON outbound(epoch, chat, telegram_message) WHERE telegram_message IS NOT NULL;
            CREATE TABLE IF NOT EXISTS inbound (
                update_id INTEGER PRIMARY KEY, epoch TEXT NOT NULL, project TEXT NOT NULL,
                event_id TEXT NOT NULL, question TEXT, status TEXT NOT NULL DEFAULT 'QUEUED'
            );
            CREATE TABLE IF NOT EXISTS incoming_files (
                update_id INTEGER PRIMARY KEY, epoch TEXT NOT NULL, project TEXT NOT NULL,
                payload TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'PENDING',
                attempts INTEGER NOT NULL DEFAULT 0, due REAL NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS seen_notice (id TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS notification_hold (
                id TEXT PRIMARY KEY, project TEXT, reason TEXT NOT NULL, held_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS task_cards (
                id TEXT PRIMARY KEY, project TEXT NOT NULL, latest TEXT NOT NULL,
                published TEXT, message_id INTEGER, pending TEXT, due REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS progress (
                project TEXT PRIMARY KEY, since REAL NOT NULL,
                summary TEXT NOT NULL, remaining TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS scheduler_request (
                request_key TEXT PRIMARY KEY, project TEXT, response TEXT NOT NULL,
                result TEXT NOT NULL
            );
        """)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            columns = {row["name"] for row in self.db.execute("PRAGMA table_info(outbound)")}
            for name, definition in (
                ("queued_at", "REAL"), ("first_attempt", "REAL"), ("last_attempt", "REAL"),
                ("attempts", "INTEGER NOT NULL DEFAULT 0"), ("priority", "INTEGER NOT NULL DEFAULT 0"),
            ):
                if name not in columns:
                    self.db.execute(f"ALTER TABLE outbound ADD COLUMN {name} {definition}")
            self.db.execute("""CREATE TRIGGER IF NOT EXISTS outbound_timestamp
                AFTER INSERT ON outbound WHEN NEW.queued_at IS NULL BEGIN
                UPDATE outbound SET queued_at=(julianday('now')-2440587.5)*86400.0 WHERE id=NEW.id;
                END""")
            if "parse_mode" not in columns:
                self.db.execute("ALTER TABLE outbound ADD COLUMN parse_mode TEXT")
            if "payload" not in columns:
                self.db.execute("ALTER TABLE outbound ADD COLUMN payload TEXT")
            if "previous_part" not in columns:
                self.db.execute("ALTER TABLE outbound ADD COLUMN previous_part TEXT")
            if "keyboard" not in columns:
                self.db.execute("ALTER TABLE outbound ADD COLUMN keyboard INTEGER NOT NULL DEFAULT 0")
            if "receipt" not in columns:
                self.db.execute("ALTER TABLE outbound ADD COLUMN receipt TEXT")
            if "artifact_key" not in columns:
                self.db.execute("ALTER TABLE outbound ADD COLUMN artifact_key TEXT")
            if "telegram_file" not in columns:
                self.db.execute("ALTER TABLE outbound ADD COLUMN telegram_file TEXT")
            self.db.execute("CREATE INDEX IF NOT EXISTS telegram_artifact ON outbound(project,artifact_key)")
            self.db.execute("""CREATE INDEX IF NOT EXISTS outbound_active_keyboard
                               ON outbound(epoch) WHERE keyboard=1 AND status='SENT'""")
        with self.db:
            self.collections = FileCollections(self.db, valid_owner_filename)
        self._retire_legacy_incoming_files()
        database.chmod(0o600)

    def _retire_legacy_incoming_files(self):
        """Close pre-V4 direct-file rows without downloading or publishing them."""
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if self.get(LEGACY_FILE_MIGRATION) is True:
                return
            rows = self.db.execute("""
                SELECT update_id,payload FROM incoming_files WHERE status='PENDING'
            """).fetchall()
            for row in rows:
                try:
                    request = json.loads(row["payload"])
                except (TypeError, json.JSONDecodeError):
                    request = None
                collection_id = request.get("collection_id") if isinstance(request, dict) else None
                if not isinstance(collection_id, str) or not collection_id:
                    self.db.execute("""UPDATE incoming_files SET status='RETIRED',payload='{}'
                                       WHERE update_id=? AND status='PENDING'""",
                                    (row["update_id"],))
            self.set(LEGACY_FILE_MIGRATION, True)

    def _hidden_projects(self):
        path = self.root / PROJECT_VISIBILITY_CONFIG
        if not path.exists():
            return frozenset()
        if path.is_symlink() or not path.is_file():
            raise EventError("Telegram project visibility config must be a room-owned file")
        try:
            data = json.loads(path.read_bytes())
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise EventError("Telegram project visibility config is invalid") from exc
        if (not isinstance(data, dict) or data.get("schema_version") != PROJECT_VISIBILITY_SCHEMA
                or set(data) != {"schema_version", "hidden_project_ids"}):
            raise EventError("Unsupported Telegram project visibility config")
        projects = data.get("hidden_project_ids")
        if not isinstance(projects, list) or any(not isinstance(project, str) for project in projects):
            raise EventError("Telegram hidden project IDs must be a list")
        hidden = frozenset(identifier(project) for project in projects)
        if len(hidden) != len(projects):
            raise EventError("Telegram hidden project IDs must be unique")
        return hidden

    def _visible_projects(self, projects):
        hidden = self._hidden_projects()
        return {project: record for project, record in projects.items() if project not in hidden}

    def get(self, name: str, default=None):
        row = self.db.execute("SELECT value FROM settings WHERE name=?", (name,)).fetchone()
        return json.loads(row[0]) if row else default

    def set(self, name: str, value):
        self.db.execute("INSERT OR REPLACE INTO settings VALUES (?,?)", (name, json.dumps(value)))

    def bot(self, metadata: dict):
        if metadata.get("is_bot") is not True or type(metadata.get("id")) is not int:
            raise EventError("Telegram identity check failed")
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            previous = self.get("bot_id")
            if previous is not None and previous != metadata["id"]:
                raise EventError("Configured token belongs to a different bot")
            self.set("bot_id", metadata["id"])
            if isinstance(metadata.get("username"), str):
                self.set("bot_username", metadata["username"].casefold())

    def pair(self) -> str:
        code = secrets.token_urlsafe(12)
        salt = secrets.token_hex(24)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if self.get("owner"):
                raise EventError("Revoke the previous Owner before pairing")
            self.set("pair", {"digest": pair_hash(salt, code), "salt": salt,
                              "created": int(time.time()), "expires": time.time() + 300})
        return code

    def revoke(self):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            owner = self.get("owner")
            if owner:
                self.db.execute("UPDATE outbound SET status='FAILED',text='',payload=NULL WHERE epoch=? AND status!='SENT'",
                                (owner["epoch"],))
                self.db.execute("UPDATE incoming_files SET status='FAILED',payload='{}' WHERE epoch=? AND status='PENDING'",
                                (owner["epoch"],))
                self.collections.revoke(owner)
                # Retire queued messages while preserving receipts of work already seen.
                for row in self.db.execute("SELECT * FROM inbound WHERE epoch=?", (owner["epoch"],)):
                    inbox = self.registry.inbox(row["project"])
                    event = inbox.get(row["event_id"])
                    if event["delivery"]["state"] == "pending":
                        inbox.retire(row["event_id"], "telegram_owner_revoked")
            self.set("owner", None)
            self.set("pair", None)
            self.set("selected", None)
            self.db.execute("DELETE FROM progress")

    def send_later(self, owner: dict, key: str, text: str = "", *,
                   project=None, question=None, report=None, payload=None):
        if payload is None:
            text = safe_text(text, 24000)
        self.db.execute("""
            INSERT OR IGNORE INTO outbound(id,epoch,chat,text,project,question,report,parse_mode,payload)
            VALUES(?,?,?,?,?,?,?,'HTML',?)
        """, (f'{owner["epoch"]}:{key}', owner["epoch"], owner["chat"], text, project, question, report,
              json.dumps(payload) if payload is not None else None))

    def send_notice(self, owner, key, event, project, *, question=None, report=None):
        self.send_later(owner, key, project=project, question=question, report=report,
                        payload={"notice": event})
        anchor = f'{owner["epoch"]}:{key}'
        if question or event.get("type") in {"INCIDENT", "FAILED", "BLOCKED", "NEEDS_INPUT", "READY_FOR_REVIEW"}:
            self.db.execute("UPDATE outbound SET priority=? WHERE id=?", (3 if question else 2, anchor))
        previous = anchor
        for artifact in event.get("attachments", []):
            child = f'{key}:part:file:{artifact["order"]}'
            previous = self._queue_artifact(owner, project, child, artifact, anchor, previous)

    def _queue_artifact(self, owner, project, key, artifact, anchor, previous=None):
        ident = f'{owner["epoch"]}:{key}'
        artifact_key = f'{artifact["notice_id"]}:{artifact["order"]}'
        self.db.execute("""INSERT OR IGNORE INTO outbound
            (id,epoch,chat,text,project,parse_mode,payload,previous_part,artifact_key)
            VALUES(?,?,?,'',?,'HTML',?,?,?)""",
            (ident, owner["epoch"], owner["chat"], project,
             json.dumps({"artifact": artifact, "anchor": anchor}), previous, artifact_key))
        return ident

    def _project_names(self, projects):
        names = {}
        for project in projects:
            try:
                name = safe_text(self.registry.checkpoint(project).get("display_name"), 64)
                names[project] = " ".join(name.split())
            except EventError:
                slug = PROJECT_HASH.sub("", project)
                name = re.sub(r"[-_.]+", " ", slug).strip()
                names[project] = name[:1].upper() + name[1:]
        # Prefer a bare name. Only disambiguate names shared by multiple projects
        # or names that would select a different canonical project ID.
        counts = {}
        for name in names.values():
            counts[name.casefold()] = counts.get(name.casefold(), 0) + 1
        used = set(counts) | {project.casefold() for project in projects}
        for project, name in sorted(names.items()):
            folded = name.casefold()
            if counts[folded] == 1 and not any(
                other != project and other.casefold() == folded for other in projects
            ):
                continue
            number = 1
            label = f"{name} ({number})"
            while label.casefold() in used:
                label = f"{name} ({number})"
                number += 1
            names[project] = label
            used.add(label.casefold())
        return names

    def _scheduler_text(self, result, names, prefix=""):
        mode = result["scheduler_mode"]
        project = result["solo_project"]
        lines = [f"⚙️ <b>Scheduler · {mode}</b>"]
        if prefix:
            lines.append(prefix)
        if project:
            name = preview(names.get(project, "Dự án hiện hành"), 120)
            lines.append(f"BOSS SOLO · <b>{name}</b>")
            if not result["solo_target_current"]:
                lines.append("Binding đã đổi hoặc đang tạm dừng. Chọn lại BOSS khi sẵn sàng.")
        workloads = {}
        for item in result["active_workloads"]:
            project_id = item["project_id"]
            workloads[project_id] = workloads.get(project_id, 0) + 1
        lines.append(f"Đang chạy <b>{result['running']}</b> · Đang giữ chỗ <b>{len(result['active_workloads'])}</b>")
        ordered = sorted(workloads, key=lambda item: (-workloads[item], names.get(item, "")))
        for project_id in ordered[:3]:
            label = preview(names.get(project_id, "Dự án khác"), 80)
            lines.append(f"• {label} · {workloads[project_id]}")
        if len(ordered) > 3:
            lines.append(f"+ {len(ordered) - 3} dự án đang giữ chỗ")
        if mode == "SOLO":
            lines.append(f"Hàng đợi BOSS khác <b>{result['waiting_other']}</b>")
        return "\n".join(lines)

    def _scheduler_command(self, owner, update_id, message, arg, mapping,
                           all_projects, projects, resolve_project, reply):
        from devroom_admission import AdmissionError
        from devroom_scheduler_control import set_mode, status

        words = arg.split(maxsplit=1)
        action = words[0].casefold() if words else ""
        project_arg = words[1].strip() if len(words) > 1 else ""
        if action not in {"status", "on", "off"} or project_arg and action != "off":
            reply("Dùng /scheduler status, /scheduler on hoặc /scheduler off [tên dự án].")
            return

        request_key = f'{owner["epoch"]}:{update_id}'
        previous = self.db.execute(
            "SELECT project,response FROM scheduler_request WHERE request_key=?",
            (request_key,),
        ).fetchone()
        if previous:
            reply(previous["response"], project=previous["project"])
            return

        target = None
        if action == "off":
            mapped = mapping["project"] if mapping else None
            if "reply_to_message" in message and mapped not in all_projects:
                reply("Hãy Reply vào thông báo của dự án cần cấp SOLO.")
                return
            explicit = resolve_project(project_arg) if project_arg else None
            if project_arg and not explicit:
                reply("Tên dự án không khớp. Dùng /projects để xem danh sách.")
                return
            if mapped and explicit and mapped != explicit:
                reply("Dự án trong Reply không khớp tên đã ghi.")
                return
            selected = self.get("selected")
            target = explicit or mapped or (selected if selected in projects else None)
            if not target:
                reply("Chọn dự án bằng /select hoặc ghi tên sau /scheduler off.")
                return
        try:
            if action == "status":
                result = status(self.root)
            elif action == "on":
                result = set_mode(self.root, "MULTI_BOSS", actor="telegram_owner")
            else:
                result = set_mode(self.root, "SOLO", target, actor="telegram_owner")
        except (AdmissionError, EventError, OSError, ValueError):
            reply("Chưa xác nhận được yêu cầu. Dùng /scheduler status để đối chiếu.")
            return

        prefix = {"on": "Đã bật chia sẻ công bằng.", "off": "Đã cấp SOLO."}.get(action, "")
        response = self._scheduler_text(result, self._project_names(all_projects), prefix)
        self.db.execute(
            "INSERT INTO scheduler_request(request_key,project,response,result) VALUES(?,?,?,?)",
            (request_key, target, response, result["scheduler_mode"]),
        )
        reply(response, target)

    def _private_message(self, update: dict):
        message = update.get("message")
        if not isinstance(message, dict):
            return None
        sender = message.get("from", {})
        chat = message.get("chat", {})
        if (not isinstance(sender, dict) or not isinstance(chat, dict)
                or chat.get("type") != "private" or sender.get("is_bot") is not False
                or type(sender.get("id")) is not int or sender["id"] <= 0
                or type(chat.get("id")) is not int or chat["id"] != sender["id"]
                or any(k in message for k in {"forward_origin", "forward_from", "forward_date",
                                               "is_automatic_forward", "sender_chat", "via_bot"})
                or message.get("is_from_offline") is True):
            return None
        date = message.get("date")
        if type(date) is not int or not (time.time() - VALID_REPLY_AGE <= date <= time.time() + 30):
            return None
        if not isinstance(message.get("text"), str) and "document" not in message and "photo" not in message:
            return None
        return message

    def process(self, update: dict):
        update_id = update.get("update_id")
        if type(update_id) is not int or update_id < 0:
            return
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            offset = self.get("offset", 0)
            if update_id < offset:
                return
            message = self._private_message(update)
            if message:
                self._process_message(update_id, message)
            elif isinstance(update.get("callback_query"), dict):
                self._process_callback(update_id, update["callback_query"])
            self.set("offset", update_id + 1)

    def _process_message(self, update_id: int, message: dict):
        sender = message["from"]["id"]
        chat = message["chat"]["id"]
        owner = self.get("owner")
        raw = message.get("text") or ""
        words = raw.split(maxsplit=1)
        command = words[0].casefold() if words else ""
        arg = words[1] if len(words) > 1 else ""
        addressed_here = True
        if command.startswith("/") and "@" in command:
            command, address = command.split("@", 1)
            addressed_here = address == self.get("bot_username")
        if not owner:
            if not addressed_here:
                return
            pairing = self.get("pair")
            private_start = command == "/pair" or ROUTES.get(command) == ("pair_or_owner", "help")
            if (pairing and private_start and 0 < len(arg) <= 64
                    and pairing["created"] <= message["date"] and time.time() < pairing["expires"]
                    and hmac.compare_digest(pairing["digest"], pair_hash(pairing["salt"], arg.strip()))):
                owner = {"user": sender, "chat": chat, "epoch": secrets.token_hex(12)}
                self.set("owner", owner)
                self.set("pair", None)
                self.send_later(owner, f"pair-{update_id}", "✅ <b>Đã ghép nối Owner</b>\n\n" + HELP)
            return
        if owner["user"] != sender or owner["chat"] != chat:
            return

        def reply(text, project=None, report=None, question=None):
            self.send_later(owner, f"reply-{update_id}", text,
                            project=project, report=report, question=question)

        language = message["from"].get("language_code")
        if isinstance(language, str):
            language = language.split("-", 1)[0].lower()
            if re.fullmatch("[a-z]{2}", language) and language != owner.get("language"):
                owner["language"] = language
                self.set("owner", owner)
        reference = message.get("reply_to_message")
        mapping = self._message_mapping(owner, reference)
        if "document" in message or "photo" in message:
            self._queue_incoming_file(owner, update_id, message)
            return
        message_id = message.get("message_id")
        if mapping and mapping["question"]:
            target = mapping["project"]
            notice = self._open_question(target, mapping["question"])
            if not notice:
                reply("Câu hỏi đã hết hiệu lực hoặc đã nhận câu trả lời.", target)
                return
            options = notice["question"].get("options", [])
            self._enqueue_answer(owner, update_id, target, reply_option(raw, options),
                                 question=mapping["question"], original=raw, message_id=message_id)
            return

        if not addressed_here:
            return
        handler = ROUTES.get(command, ("owner", None))[1]
        if handler == "help":
            reply(HELP)
            return
        if self._collection_command(owner, update_id, message_id, raw, arg, handler, mapping, reply):
            return
        if handler == "metadata":
            self.send_later(owner, f"reply-{update_id}", payload={"view": command})
            self.set("last_readonly_command", {"name": command, "at": time.time()})
            if command == "/pending":
                self._recover_questions(owner, update_id)
            return

        all_projects = self.registry.snapshot()
        projects = self._visible_projects(all_projects)
        names = self._project_names(projects)

        def resolve_project(value):
            value = value.strip()
            if value in projects:
                return value
            folded = " ".join(value.split()).casefold()
            return next((project for project, name in names.items() if name.casefold() == folded), None)

        if handler == "scheduler":
            self._scheduler_command(
                owner, update_id, message, arg, mapping, all_projects, projects,
                resolve_project, reply,
            )
            return
        if handler == "select":
            target = resolve_project(arg)
            if target:
                self.set("selected", target)
                chosen = self.collections.choose(owner, projects[target])
                text = heading("📍", names[target], "Đã chọn dự án")
                if chosen:
                    text += "\nGửi lại tệp trùng tên để chuyển vào phiên của dự án này."
                reply(text, target)
            else:
                reply("Dùng /projects để xem tên dự án.")
            return
        if handler == "interval":
            value = arg.strip()
            if value.isdecimal() and len(value) <= 3 and 1 <= int(value) <= 240:
                self.set("interval", int(value) * 60)
                reply(f"🔄 Chu kỳ bản tin · <b>{int(value)} phút</b>")
            else:
                reply("Dùng /interval với số phút từ 1 đến 240.")
            return
        if command.startswith("/") and handler not in {"pause", "resume", "report"}:
            reply(HELP)
            return

        if handler in {"pause", "resume"} and not arg.strip() and not mapping:
            reply(f"Dùng {command} &lt;tên dự án&gt; hoặc Reply vào thông báo của dự án.")
            return
        explicit = None
        if handler in {"pause", "resume", "report"} and arg.strip():
            explicit = resolve_project(arg)
            if not explicit or mapping and explicit != mapping["project"]:
                reply("Tên dự án không khớp. Dùng /projects để xem danh sách.")
                return
        if "reply_to_message" in message and (not mapping or not mapping["project"]):
            reply("Reply thông báo dự án đã được Bot gửi, hoặc dùng /select rồi gửi tin mới.")
            return
        selected = self.get("selected")
        if selected not in projects:
            selected = None
            self.set("selected", None)
        mapped = mapping["project"] if mapping else None
        if mapped and mapped not in all_projects:
            reply("Thông báo không còn trỏ tới dự án đã đăng ký. Hãy dùng /projects.")
            return
        target = explicit or mapped or selected
        if target not in all_projects and len(projects) == 1 and not target:
            target = next(iter(projects))
        if target not in all_projects:
            reply("Dùng /projects để xem tên, rồi chọn dự án bằng /select.")
            return
        name = names.get(target) or self._project_names(all_projects).get(target, "Dự án")

        if handler == "report":
            try:
                payload = json.loads(mapping["payload"] or "{}") if mapping else {}
            except (TypeError, json.JSONDecodeError):
                reply("Thông báo không có mapping khôi phục hợp lệ. Hãy Reply đúng cảnh báo ban đầu.", target)
                return
            if not isinstance(payload, dict):
                reply("Thông báo không có mapping khôi phục hợp lệ. Hãy Reply đúng cảnh báo ban đầu.", target)
                return
            artifact = payload.get("recovery_artifact")
            if artifact:
                if not isinstance(artifact, dict) or not isinstance(payload.get("anchor"), str):
                    reply("Không thể xác định chính xác tệp của cảnh báo cũ. Hãy Reply đúng cảnh báo đó.", target)
                    return
                source_project = payload.get("source_project")
                if source_project is not None and source_project != target:
                    reply("Thông báo khôi phục không khớp dự án. Hãy Reply đúng cảnh báo ban đầu.", target)
                    return
                notice = self._read_notice(target, artifact.get("notice_id"))
                if not notice or not any(
                    item.get("order") == artifact.get("order")
                    and item.get("filename") == artifact.get("filename")
                    and item.get("sha256") == artifact.get("sha256")
                    for item in notice.get("attachments", [])
                ):
                    reply("Không thể xác định chính xác tệp của cảnh báo cũ. Hãy Reply đúng cảnh báo đó.", target)
                    return
                stable = f'artifact-recovery-{artifact["notice_id"]}-{artifact["order"]}'
                self._queue_artifact(owner, target, stable, artifact, payload["anchor"])
                return
            recovery = payload.get("recovery_notice")
            if recovery:
                source_project = payload.get("source_project")
                if source_project is not None and source_project != target:
                    reply("Thông báo khôi phục không khớp dự án. Hãy Reply đúng cảnh báo ban đầu.", target)
                    return
                notice = self._read_notice(target, recovery)
                if notice:
                    status = self._queue_report_recovery(owner, notice)
                    if status != "QUEUED":
                        reply("Đã có yêu cầu khôi phục cho báo cáo này. BOSS có thể đối chiếu biên nhận.", target)
                    return
                reply("Không thể xác định chính xác báo cáo của cảnh báo cũ. Hãy Reply đúng cảnh báo ban đầu.", target)
                return
            if mapping:
                source = self._exact_notice_for_mapping(mapping)
                if source["state"] == "EXACT":
                    status = self._queue_report_recovery(owner, source["notice"])
                    if status != "QUEUED":
                        reply("Đã có yêu cầu khôi phục cho báo cáo này. BOSS có thể đối chiếu biên nhận.", target)
                    return
                if source["state"] == "AMBIGUOUS":
                    reply("Không thể xác định chính xác báo cáo của thông báo này. Hãy Reply đúng cảnh báo ban đầu.", target)
                    return
            self._report(target, name, owner, f"reply-{update_id}")
            return
        intent = {"/pause": "checkpoint_then_pause", "/resume": "resume_project"}.get(command, "instruction")
        text = {
            "/pause": "Lưu checkpoint và tạm dừng dự án an toàn.",
            "/resume": "Tiếp tục dự án từ checkpoint.",
        }.get(command, raw)
        self._enqueue_answer(
            owner, update_id, target, text, intent=intent,
            original_text=raw if handler in {"pause", "resume"} else None,
            message_id=message_id,
        )

    def _collection_progress(self, item, project_name):
        text = heading("📎", project_name, "Phiên chờ tệp")
        text += f"\n\nĐã kiểm tra <b>{item['received']}/{item['total']}</b> tệp."
        if item["missing"]:
            text += "\n<b>Còn thiếu</b>\n" + "\n".join(
                "• " + escape(name, quote=False) for name in item["missing"])
        else:
            text += "\nĐang ghi bộ tệp vào inbox của BOSS."
        return text

    def _send_collection_progress(self, owner, key, text, project=None):
        for index, part in enumerate(split_html(text)):
            self.send_later(owner, f"{key}-progress-{index}", part, project=project)

    def _collection_anchor_matches(self, mapping, record):
        payload = json.loads(mapping["payload"] or "{}")
        notice = payload.get("notice") or payload.get("exact_report")
        if not notice:
            source = payload.get("source_notice") or (payload.get("artifact") or {}).get("notice_id")
            notice = self._read_notice(record["project_id"], source) if isinstance(source, str) else None
        return bool(notice and exact_event_owner(record, notice))

    def _collection_command(self, owner, update_id, message_id, raw, arg, handler, mapping, reply):
        explicit = handler in {"files", "files_cancel"}
        mapped_project = mapping["project"] if mapping and not mapping["question"] else None
        if not explicit and (not mapped_project or raw.lstrip().startswith("/") or IMPLICIT_TEXT_PREFIX.match(raw)):
            return False
        if handler == "files" and not arg.strip():
            projects = self.registry.snapshot()
            names = self._project_names(projects)
            states = [item for item in self.collections.status(owner, projects)
                      if not mapped_project or item["project_id"] == mapped_project]
            for index, item in enumerate(states):
                self._send_collection_progress(owner, f"reply-{update_id}-{index}",
                                               self._collection_progress(item, names[item["project_id"]]),
                                               item["project_id"])
            if not states:
                reply("Chưa có phiên chờ tệp.")
            return True
        if explicit and not mapped_project:
            reply("Reply thông báo đúng dự án. Dùng /files rồi liệt kê mỗi tên tệp trên một dòng, hoặc dùng /files_cancel.")
            return True
        if not mapped_project:
            return False
        if handler != "files_cancel":
            manifest_text = arg if explicit else raw
            try:
                manifest = parse_manifest(manifest_text, valid_owner_filename)
            except CollectionError:
                manifest = None
            if not manifest:
                if explicit:
                    reply("Ghi mỗi tên tệp hợp lệ trên một dòng và giữ nguyên tên.", mapped_project)
                return explicit
        projects = self.registry.snapshot()
        if mapped_project not in projects:
            reply("Dự án của thông báo này không còn hiệu lực.")
            return True
        record = projects[mapped_project]
        names = self._project_names(projects)
        if not self._collection_anchor_matches(mapping, record):
            reply("Reply vào thông báo do BOSS hiện tại của dự án gửi để quản lý phiên chờ tệp.", mapped_project)
            return True
        if handler == "files_cancel":
            changed = self.collections.cancel(owner, record)
            if changed and changed["status"] == "CANCELLED":
                text = "Đã hủy phiên chờ. Các tệp đã lưu vẫn thuộc dự án."
            elif changed and changed["status"] == "READY":
                text = "Đã nhận đủ tệp. Bộ tệp đang chờ chuyển đến BOSS."
            else:
                text = "Dự án không có phiên đang chờ để hủy."
            reply(text, mapped_project)
            return True
        if type(message_id) is not int or message_id <= 0:
            reply("Không xác minh được tin khai báo của Telegram.", mapped_project)
            return True
        try:
            declaration = safe_text(raw, 4096, preserve=True)
            item = self.collections.declare(owner, record, manifest, declaration_text=declaration,
                                            declaration_update_id=update_id, declaration_message_id=message_id)
        except (EventError, CollectionError):
            reply("Không mở được phiên chờ. Kiểm tra tên, trạng thái dự án hoặc dùng /files để xem tiến độ.",
                  mapped_project)
            return True
        self._send_collection_progress(owner, f"reply-{update_id}",
                                       self._collection_progress(item, names[mapped_project])
                                       + "\n\nGửi trực tiếp các tệp theo tên đã khai báo.", mapped_project)
        return True

    def _queue_incoming_file(self, owner, update_id, message):
        projects = self.registry.snapshot()
        key = f"file-intake-{update_id}"
        if "reply_to_message" in message:
            self.send_later(owner, key,
                            "Hãy Reply thông báo dự án bằng đúng một danh sách tên tệp, "
                            "rồi gửi từng tệp là Document trong tin mới.")
            return
        document = message.get("document")
        if not isinstance(document, dict):
            self.send_later(owner, key,
                            "Gateway chỉ nhận tệp theo manifest khi gửi dưới dạng Document có tên gốc.")
            return
        filename = document.get("file_name")
        file_id, size = document.get("file_id"), document.get("file_size")
        caption = message.get("caption", "")
        try:
            caption = safe_text(caption, 4096, preserve=True) if caption else ""
            if (not valid_owner_filename(filename)
                    or not isinstance(file_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,512}", file_id)
                    or type(size) is not int or not 0 < size <= owner_document_limit()):
                raise EventError("Unsupported incoming file")
        except EventError:
            self.send_later(owner, key,
                            "Tệp bị giữ lại do tên, định dạng, kích thước hoặc nội dung chú thích.")
            return
        message_id = message.get("message_id")
        if type(message_id) is not int or message_id <= 0:
            self.send_later(owner, key, "Không xác minh được mã tin nhắn chứa tệp của Telegram.")
            return
        unique_id = document.get("file_unique_id")
        if not isinstance(unique_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,512}", unique_id):
            unique_id = None
        match = self.collections.route_and_reserve(owner, projects, filename, update_id, message_id,
                                                   file_unique_id=unique_id)
        status = match["status"]
        if status == "CHOOSE_PROJECT":
            names = self._project_names(projects)
            candidates = "\n".join(f"• <code>/select {escape(names[item], quote=False)}</code>"
                                   for item in match["projects"])
            self.send_later(owner, key,
                            "Tên tệp trùng với một lần nhận trước hoặc có nhiều phiên chờ. "
                            "Chọn đúng dự án rồi gửi lại tệp.\n" + candidates)
            return
        if status != "RESERVED":
            if status in {"BUSY", "REPLAY", "ALREADY_RECEIVED"}:
                text = "Tệp đã được giữ chỗ hoặc đã xác nhận. Dùng /files để xem tiến độ."
            elif status == "STALE":
                text = "BOSS của dự án đã đổi. Reply thông báo mới để khai báo lại danh sách tệp."
            elif status == "NONE":
                text = ("Chưa có manifest đang chờ. Hãy Reply thông báo dự án bằng đúng một danh sách "
                        "tên tệp, rồi gửi tệp trong tin mới.")
            else:
                text = "Tên tệp chưa khớp với manifest đang chờ. Dùng /files để xem tên còn thiếu."
            self.send_later(owner, key, text, project=match.get("project_id"))
            return
        target, collection_id = match["project_id"], match["collection_id"]
        route = {field: projects[target][field] for field in ("thread_id", "boss_id", "session_id", "generation")}
        payload = dict(route=route, caption=caption, filename=filename, size=size,
                       file_id=file_id, message_id=message_id, collection_id=collection_id)
        self.db.execute("""INSERT OR IGNORE INTO incoming_files(update_id,epoch,project,payload)
                           VALUES(?,?,?,?)""", (update_id, owner["epoch"], target, json.dumps(payload)))

    def receive_file(self, api, stop=None):
        from devroom_telegram_report import store_owner_document

        owner = self.get("owner")
        if not owner:
            return
        row = self.db.execute("""SELECT * FROM incoming_files AS candidate
            WHERE epoch=? AND status='PENDING' AND due<=?
              AND NOT EXISTS (SELECT 1 FROM incoming_files AS earlier
                WHERE earlier.epoch=candidate.epoch AND earlier.project=candidate.project
                AND earlier.status='PENDING' AND earlier.update_id<candidate.update_id)
            ORDER BY update_id LIMIT 1""", (owner["epoch"], time.time())).fetchone()
        if not row:
            return
        try:
            request = json.loads(row["payload"])
        except (TypeError, json.JSONDecodeError):
            request = None
        target = row["project"]
        collector = request.get("collection_id") if isinstance(request, dict) else None
        route = request.get("route") if isinstance(request, dict) else None
        route_fields = {"thread_id", "boss_id", "session_id", "generation"}
        if (not isinstance(collector, str) or not collector
                or not isinstance(route, dict) or set(route) != route_fields):
            with self.db:
                self.db.execute("""UPDATE incoming_files SET status='RETIRED',payload='{}'
                                   WHERE update_id=? AND status='PENDING'""", (row["update_id"],))
            return
        record = self.registry.snapshot().get(target)
        valid = bool(record and all(record[k] == value for k, value in route.items()))
        if valid:
            valid = self.collections.is_reserved(owner, record, collector, row["update_id"])
        data = None
        if valid:
            try:
                candidate = api.download_file(request["file_id"], min(owner_document_limit(), request["size"]),
                                              stop=stop)
                if len(candidate) == request["size"]:
                    data = candidate
            except TelegramError as exc:
                if row["attempts"] < 2 and (exc.ambiguous or exc.status_code == 429
                                           or (exc.status_code is not None and exc.status_code >= 500)):
                    with self.db:
                        self.db.execute("""UPDATE incoming_files SET attempts=attempts+1,due=? WHERE update_id=?
                                           AND status='PENDING'""",
                                        (time.time() + max(exc.retry_after or 0, 2 ** (row["attempts"] + 1)),
                                         row["update_id"]))
                    return
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            paired = self.get("owner")
            if not paired or paired["epoch"] != row["epoch"]:
                return
            attachment = None
            if data is not None:
                current = self.registry.snapshot().get(target)
                valid = current and all(current[k] == value for k, value in route.items())
                if collector and valid:
                    valid = self.collections.is_reserved(owner, current, collector, row["update_id"])
                if valid:
                    try:
                        attachment = store_owner_document(self.root, target, row["update_id"], request["filename"], data)
                    except ReportError:
                        pass
            accepted = self._finish_collected_file(owner, row, record, collector, attachment,
                                                   request.get("caption"))
            self.db.execute("UPDATE incoming_files SET status=?,payload='{}' WHERE update_id=?",
                            ("STORED" if accepted else "FAILED", row["update_id"]))

    def _finish_collected_file(self, owner, row, record, collector, attachment, caption):
        project = row["project"]
        key = f'file-result-{row["update_id"]}'
        if attachment and record:
            state = self.collections.finish(owner, record, collector, row["update_id"], attachment, caption=caption)
            if state:
                if state["missing"]:
                    name = self._project_names(self.registry.snapshot()).get(project, "Dự án")
                    self._send_collection_progress(owner, key, self._collection_progress(state, name), project)
                return True
        if record:
            self.collections.release(owner, record, collector, row["update_id"])
        self.send_later(owner, key, "Tệp chưa được nhận vào phiên. Kiểm tra định dạng, phạm vi và /files.",
                        project=project)
        return False

    def sync_ready_collections(self):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            owner = self.get("owner")
            if not owner:
                return
            projects = self.registry.snapshot()
            for item in self.collections.ready(owner, projects):
                project = item["project_id"]
                record = item["route"]
                if not self.registry.files_ready_supported(record):
                    continue
                try:
                    event = self.registry.enqueue_files_ready(
                        record, collection_id=item["collection_id"], owner_epoch=owner["epoch"],
                        declaration_text=item["declaration_text"], declaration_update_id=item["declaration_update_id"],
                        declaration_message_id=item["declaration_message_id"], files=item["attachments"],
                    )
                except EventError:
                    self.send_later(owner, f'files-ready-held-{item["collection_id"]}',
                                    "Đã giữ bộ tệp. Gateway chưa xác minh được quyền nhận hoặc tệp đã lưu.",
                                    project=project)
                    continue
                self.db.execute("""INSERT OR IGNORE INTO inbound(update_id,epoch,project,event_id,question)
                                   VALUES(?,?,?,?,NULL)""",
                                (item["declaration_update_id"], owner["epoch"], project, event["event_id"]))
                self.send_notice(owner, f'files-ready-{item["collection_id"]}', {
                    "type": "QUEUED", "summary": f'Đã nhận đủ {item["total"]} tệp, lưu một sự kiện FILES_READY cho BOSS.'
                }, project)
                self.collections.mark_enqueued(owner, record, item["collection_id"], event["event_id"])

    def _message_mapping(self, owner, message):
        if not isinstance(message, dict) or type(message.get("message_id")) is not int:
            return None
        sender = message.get("from")
        if sender is not None and (not isinstance(sender, dict) or sender.get("id") != self.get("bot_id")):
            return None
        return self.db.execute("""
            SELECT id, project, question, keyboard, payload, report FROM outbound
            WHERE epoch=? AND chat=? AND telegram_message=? AND status='SENT'
        """, (owner["epoch"], owner["chat"], message["message_id"])).fetchone()

    def _exact_notice_for_delivery(self, row):
        """Resolve a delivered notice only from exact stored routing metadata."""
        project = row["project"]
        try:
            payload = json.loads(row["payload"] or "{}")
        except (TypeError, json.JSONDecodeError):
            return {"state": "AMBIGUOUS"}
        if not isinstance(payload, dict):
            return {"state": "AMBIGUOUS"}
        source_project = payload.get("source_project")
        if source_project is not None and source_project != project:
            return {"state": "AMBIGUOUS"}

        exact_report = payload.get("exact_report")
        if exact_report is not None:
            if (not isinstance(exact_report, dict)
                    or exact_report.get("project_id") != project
                    or exact_report.get("event_id") is None):
                return {"state": "AMBIGUOUS", "project": project}
            notice = self._read_notice(project, exact_report.get("event_id"))
            return ({"state": "EXACT", "notice": notice} if notice is not None
                    else {"state": "AMBIGUOUS", "project": project,
                          "notice": exact_report.get("event_id")})

        source_notice = payload.get("recovery_notice") or payload.get("source_notice")
        if source_notice is not None:
            notice = self._read_notice(project, source_notice)
            if notice is None:
                return {"state": "AMBIGUOUS", "project": project, "notice": source_notice}
            if row["report"] and notice.get("report") not in {None, row["report"]}:
                return {"state": "AMBIGUOUS", "project": project, "notice": source_notice}
            return {"state": "EXACT", "notice": notice}

        key = row["id"].split(":", 1)[1] if ":" in row["id"] else ""
        if key.startswith("delivery-warning-"):
            source_key = key[len("delivery-warning-"):]
            if source_key.startswith("delivery-warning-"):
                return {"state": "AMBIGUOUS", "project": project, "notice": source_key}
            original = self.db.execute("""
                SELECT id,epoch,chat,project,payload,report FROM outbound
                WHERE id=? AND project=? AND epoch=(SELECT epoch FROM outbound WHERE id=?)
                ORDER BY rowid LIMIT 1
            """, (f'{row["id"].split(":", 1)[0]}:{source_key}', project, row["id"])).fetchone()
            if not original:
                return {"state": "AMBIGUOUS", "project": project, "notice": source_key}
            return self._exact_notice_for_delivery(original)

        candidate = key.split(":part:", 1)[0].split(":file:", 1)[0]
        if EVENT_ID.fullmatch(candidate):
            notice = self._read_notice(project, candidate)
            if notice is not None:
                if row["report"] and notice.get("report") not in {None, row["report"]}:
                    return {"state": "AMBIGUOUS", "project": project, "notice": candidate}
                return {"state": "EXACT", "notice": notice}

        if row["report"]:
            reports = [notice for notice in self._notices(project)
                       if notice.get("report") == row["report"]]
            if len(reports) == 1:
                return {"state": "EXACT", "notice": reports[0]}
            if len(reports) > 1:
                return {"state": "AMBIGUOUS", "project": project}
        return {"state": "NONE"}

    def _exact_notice_for_mapping(self, mapping):
        return self._exact_notice_for_delivery(mapping)

    def _process_callback(self, update_id, callback):
        owner = self.get("owner")
        sender = callback.get("from")
        message = callback.get("message")
        chat = message.get("chat") if isinstance(message, dict) else None
        callback_id = callback.get("id")
        data = callback.get("data")
        if (not owner or not isinstance(sender, dict) or sender.get("is_bot") is not False
                or type(sender.get("id")) is not int or sender["id"] != owner["user"]
                or not isinstance(chat, dict) or chat.get("type") != "private"
                or type(chat.get("id")) is not int or chat["id"] != owner["chat"]
                or not isinstance(callback_id, str) or not 0 < len(callback_id) <= 128
                or not isinstance(data, str) or len(data) > 64):
            return
        match = CALLBACK.fullmatch(data)
        if not match:
            return
        mapping = self._message_mapping(owner, message)
        feedback = "Câu hỏi đã hết hiệu lực hoặc đã nhận câu trả lời."
        if mapping and mapping["keyboard"] == 1 and mapping["question"] == match[1]:
            target = mapping["project"]
            notice = self._open_question(target, match[1])
            if notice:
                options = notice["question"].get("options", [])
                if match[2] == "other":
                    feedback = "Hãy Reply tin nhắn câu hỏi rồi nhập câu trả lời của bạn."
                elif 1 <= int(match[2]) <= len(options):
                    selected = options[int(match[2]) - 1]
                    if self._enqueue_answer(owner, update_id, target, selected, question=match[1],
                                            message_id=message.get("message_id")):
                        feedback = "Đã lưu câu trả lời. Đang chờ BOSS."
        self._queue_action(owner, f"reply-{update_id}-callback", "answerCallbackQuery",
                           {"callback_query_id": callback_id, "text": feedback})

    def _enqueue_answer(self, owner, update_id, target, text, *, question=None,
                        intent="instruction", original=None, original_text=None,
                        message_id=None, record=None):
        record = record or self.registry.snapshot().get(target)
        if not record:
            return False
        update_key = f'{self.get("bot_id")}:{update_id}'
        options = {"owner_epoch": owner["epoch"]} if question else {}
        if original is not None:
            options["original_answer"] = original
        if original_text is not None:
            options["original_text"] = original_text
        if type(message_id) is int and message_id > 0:
            options["telegram_message_id"] = message_id
        try:
            event = self.registry.enqueue_owner(record, update_key=update_key, text=text,
                                                question_id=question, intent=intent, **options)
        except EventError:
            self.send_later(owner, f"reply-{update_id}", "Tin nhắn không hợp lệ hoặc câu hỏi đã đóng.",
                            project=target)
            return False
        if question and event.get("telegram_update_key") != update_key:
            self.send_later(owner, f"reply-{update_id}", "Câu hỏi đã nhận câu trả lời.", project=target)
            return False
        self.db.execute("""
            INSERT OR IGNORE INTO inbound(update_id,epoch,project,event_id,question)
            VALUES(?,?,?,?,?)
        """, (update_id, owner["epoch"], target, event["event_id"], question))
        summary = ("Câu trả lời đã lưu vào inbox. Đang chờ BOSS xác nhận." if question
                   else "Đang chờ BOSS xác nhận.")
        self.send_notice(owner, f"reply-{update_id}", {"type": "QUEUED", "summary": summary}, target)
        return True

    def _recover_questions(self, owner, update_id):
        rows = self.db.execute("""
            SELECT DISTINCT project, question FROM outbound
            WHERE epoch=? AND question IS NOT NULL AND status IN ('UNKNOWN','FAILED')
        """, (owner["epoch"],)).fetchall()
        for row in rows:
            project, question = row["project"], row["question"]
            notice = self._open_question(project, question)
            if notice:
                self.send_notice(owner, f"reply-{update_id}-question-{question}", notice, project, question=question)

    def _warn_delivery(self, owner, row):
        if not row["project"]:
            return
        try:
            payload = json.loads(row["payload"] or "{}")
        except (TypeError, json.JSONDecodeError):
            payload = {}
        if not isinstance(payload, dict):
            payload = {}
        artifact = payload.get("artifact")
        notice_payload = payload.get("notice")
        has_body = isinstance(notice_payload, dict) and bool(notice_payload.get("body"))
        if not (row["question"] or row["report"] or payload.get("part")
                or has_body or artifact
                or payload.get("exact_report")):
            return
        key = row["id"].split(":", 1)[1]
        if not artifact:
            key = key.split(":part:", 1)[0]
        source = None
        if artifact and artifact["status"] == "READY":
            notice = self._read_notice(row["project"], artifact.get("notice_id"))
            if notice and any(
                item.get("order") == artifact.get("order")
                and item.get("filename") == artifact.get("filename")
                and item.get("sha256") == artifact.get("sha256")
                for item in notice.get("attachments", [])
            ):
                source = notice
                guidance = "Reply bằng /report để lấy lại đúng tệp đính kèm của lần gửi này."
            else:
                guidance = ("Không thể xác định chính xác tệp đính kèm cũ. "
                            "Hãy Reply đúng cảnh báo của dự án hoặc dùng /report với tên dự án.")
        elif row["question"]:
            guidance = "Dùng /pending để xem lại câu hỏi đang chờ."
        else:
            exact = self._exact_notice_for_delivery(row)
            if exact["state"] == "EXACT":
                source = exact["notice"]
                guidance = "Reply thông báo này bằng /report để lấy bản Markdown đầy đủ của lần gửi này."
            else:
                guidance = ("Không thể xác định chính xác báo cáo cũ từ cảnh báo này. "
                            "Hãy Reply đúng thông báo gốc hoặc dùng /report với tên dự án.")
        self.send_later(owner, f"delivery-warning-{key}", project=row["project"], payload={
            "notice": {"type": "INCIDENT", "summary": "Telegram chưa xác nhận đầy đủ lần gửi.",
                       "remaining": guidance},
            "source_project": row["project"],
            **({"source_notice": source["event_id"], "recovery_notice": source["event_id"]}
               if source else {}),
            **({"recovery_artifact": artifact, "anchor": payload["anchor"]}
               if artifact and artifact["status"] == "READY" and source else {}),
        })

    def _read_notice(self, project, notice_id):
        if not isinstance(notice_id, str) or not EVENT_ID.fullmatch(notice_id):
            return None
        try:
            notice = json.loads((self.registry.notices(project) / f"{notice_id}.json").read_bytes())
        except FileNotFoundError:
            return None
        if notice.get("project_id") == project and notice.get("event_id") == notice_id:
            return notice
        return None

    def _queue_report_recovery(self, owner, notice):
        key = f'report-recovery-{notice["event_id"]}'
        project = notice["project_id"]
        if notice.get("question") is not None:
            raise EventError("Use the question recovery route")
        self.send_later(owner, key, project=project, payload={"exact_report": notice})
        return self.db.execute("SELECT status FROM outbound WHERE id=? AND project=?",
                               (f'{owner["epoch"]}:{key}', project)).fetchone()["status"]

    def _recovery_document(self, row, notice):
        names = self._project_names(self.registry.snapshot())
        name = names.get(row["project"], "Dự án")
        caption = heading("📄", name, "Bản đầy đủ của báo cáo đang đối chiếu")
        if notice.get("report"):
            try:
                document = report_document(self.root, row["project"], notice["report"])
            except ReportError:
                pass
            else:
                return caption, document
        content = dict(notice)
        for field in ("project_id", "event_id", "boss_id", "thread_id", "session_id", "timestamp"):
            route_value = content.get(field)
            if route_value:
                for key in ("summary", "body", "reason", "remaining"):
                    if content.get(key):
                        content[key] = content[key].replace(
                            route_value, name if field == "project_id" else "")
        lines = [f"📄 {name}", NOTICE_HEADINGS["REPORT_READY"][1]]
        if content.get("task_id"):
            lines.append(f"Task · {content['task_id']}")
        for key, label in (("summary", ""), ("body", ""), ("reason", "Lý do"),
                           ("remaining", "Việc cần làm tiếp")):
            if content.get(key):
                lines.append((f"{label}\n" if label else "") + content[key])
        contents = lines[0] + "\n" + lines[1] + "".join("\n\n" + line for line in lines[2:])
        safe_text(contents, 1024 * 1024)
        return caption, ("bao-cao-khoi-phuc.md", contents.encode("utf-8"))

    def _queue_action(self, owner, key, method, data):
        self.send_later(owner, key, payload={"method": method, "data": data})

    def _notices(self, project):
        for path in sorted(self.registry.notices(project).glob("*.json")):
            data = json.loads(path.read_bytes())
            if data.get("project_id") == project and data.get("event_id") == path.stem:
                yield data

    def _unseen_notices(self, project, seen):
        # The filename is the immutable notice ID. The SQLite cursor remains
        # authoritative after a restart, including for out-of-order arrivals.
        for path in self.registry.notices(project).glob("*.json"):
            if path.stem in seen or not EVENT_ID.fullmatch(path.stem):
                continue
            try:
                event = self._read_notice(project, path.stem)
                if not event or not isinstance(event.get("timestamp"), str):
                    raise ValueError("Invalid notice identity")
                datetime.fromisoformat(event["timestamp"])
                if "progress_sample" in event:
                    card_sample(event["progress_sample"])
            except (ValueError, KeyError, TypeError, EventError, OSError):
                self._hold_notice(path.stem, project, "INVALID_NOTICE", time.time())
                continue
            yield event

    def _open_question(self, project, question, boss=None):
        if not project or not EVENT_ID.fullmatch(question):
            return None
        row = self.db.execute("SELECT 1 FROM inbound WHERE project=? AND question=? AND status!='FAILED'",
                              (project, question)).fetchone()
        if row or self.registry.question_closed(project, question):
            return None
        boss = boss or self.registry.snapshot().get(project)
        if not boss:
            return None
        path = self.registry.notices(project) / f"{question}.json"
        try:
            notice = json.loads(path.read_bytes())
        except FileNotFoundError:
            return None
        if (notice.get("event_id") != question or notice.get("project_id") != project
                or notice.get("question") is None
                or any(notice.get(key, boss[key]) != boss[key]
                       for key in ("thread_id", "boss_id", "session_id", "generation"))
                or time.time() - datetime.fromisoformat(notice["timestamp"]).timestamp() > QUESTION_AGE):
            return None
        return notice

    def _report(self, project, name, owner, key):
        report_types = {"REPORT_READY", "TASK_COMPLETED", "MILESTONE_COMPLETED", "PROJECT_COMPLETED", "HANDOVER", "BOSS_FINAL", "BOSS_INTERRUPTED"}
        reports = [event for event in self._notices(project)
                   if event.get("report") or event.get("attachments")
                   or (event["type"] in report_types and event.get("body"))]
        if reports:
            latest = max(reports, key=lambda event: (event["timestamp"], event["event_id"]))
            self.send_notice(owner, key, dict(latest, type="REPORT_READY"), project, report=latest.get("report"))
        else:
            self.send_later(owner, key, heading("📄", name) + "\n\nChưa có báo cáo được phép gửi qua Telegram.",
                            project=project)

    def _resource_dashboard(self):
        try:
            from devroom_resource_snapshot import resource_dashboard

            value = resource_dashboard(self.root)
        except Exception:
            return None
        return value if isinstance(value, dict) else None

    def _resources(self, projects, names):
        snapshot = self._resource_dashboard()
        if snapshot is None:
            return (heading("🛠", "Tài nguyên phòng") +
                    "\n\nChưa đọc được ảnh chụp tài nguyên. BOSS cần kiểm tra facade cục bộ.")

        dashboard_projects = snapshot.get("projects")
        dashboard_projects = dashboard_projects if isinstance(dashboard_projects, dict) else {}
        dashboard_projects = self._visible_projects(dashboard_projects)
        project_labels = {
            project_id: sanitize_label(names.get(project_id) or "Dự án", self.root)
            for project_id in dashboard_projects
            if isinstance(project_id, str)
        }

        def plain(value, limit=160):
            value = sanitize_label(value, self.root)
            for project_id, label in project_labels.items():
                value = value.replace(project_id, label)
            return preview(value, limit)

        def number(value, unit):
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                return "chưa đo"
            numeric = max(0.0, float(value))
            if unit == "cores":
                rendered = f"{numeric:.1f}".rstrip("0").rstrip(".")
                return rendered + " lõi"
            if unit == "MiB":
                if numeric >= 1024 ** 2:
                    rendered = f"{numeric / 1024 ** 2:.2f}".rstrip("0").rstrip(".")
                    return rendered + " TiB"
                if numeric >= 1024:
                    rendered = f"{numeric / 1024:.1f}".rstrip("0").rstrip(".")
                    return rendered + " GiB"
                return f"{numeric:.0f} MiB"
            return f"{numeric:.1f} {unit}".strip()

        summary = snapshot.get("summary")
        summary = summary if isinstance(summary, dict) else {}
        usage = summary.get("usage")
        usage = usage if isinstance(usage, dict) else {}
        cpu = usage.get("cpu")
        cpu = cpu if isinstance(cpu, dict) else {}
        memory = usage.get("memory")
        memory = memory if isinstance(memory, dict) else {}
        disk = usage.get("disk")
        disk = disk if isinstance(disk, dict) else {}

        waiting_keys = set()
        for project_id, data in dashboard_projects.items():
            if not isinstance(project_id, str) or not isinstance(data, dict):
                continue
            entries = data.get("waiting")
            if not isinstance(entries, list):
                continue
            for item in entries:
                if isinstance(item, dict) and isinstance(item.get("task_id"), str):
                    waiting_keys.add((project_id, item["task_id"]))
        running_count = sum(
            sum(isinstance(item, dict) and item.get("running", True) for item in data["active"])
            for data in dashboard_projects.values()
            if isinstance(data, dict) and isinstance(data.get("active"), list)
        )
        waiting_count = len(waiting_keys)
        lock_entries = summary.get("lock_entries")
        if isinstance(lock_entries, list):
            lock_count = sum(
                1
                for item in lock_entries
                if isinstance(item, dict)
                and (
                    not item.get("project_id")
                    or item.get("project_id") in project_labels
                )
            )
        else:
            locks = snapshot.get("locks")
            lock_count = len(locks) if isinstance(locks, list) else 0

        measured = summary.get("measured_at_utc7")
        measured_line = (
            plain(measured, 40)
            if isinstance(measured, str) and measured.strip()
            else "chưa xác định"
        )
        cpu_used = number(cpu.get("used"), "cores")
        cpu_total = number(cpu.get("total"), "cores")
        cpu_grant = number(cpu.get("grant_headroom"), "cores")
        memory_used = number(memory.get("used"), "MiB")
        memory_total = number(memory.get("total"), "MiB")
        memory_grant = number(memory.get("grant_headroom"), "MiB")
        disk_used = number(disk.get("used"), "MiB")
        disk_total = number(disk.get("total"), "MiB")
        disk_free = number(disk.get("free"), "MiB")
        disk_grant = number(disk.get("grant_headroom"), "MiB")

        pressure = memory.get("pressure")
        if isinstance(pressure, str) and pressure.strip():
            labels = {"normal": "bình thường", "warning": "cảnh báo", "critical": "cao", "unknown": "chưa đo"}
            pressure_text = labels.get(pressure) or plain(pressure, 24)
        elif isinstance(pressure, (int, float)) and not isinstance(pressure, bool):
            pressure_text = f"{max(0.0, float(pressure)) * 100:.0f}%"
        else:
            pressure_text = "chưa đo"
        ram_availability = (
            f"RAM khả dụng {number(memory.get('available'), 'MiB')} · áp lực {pressure_text}"
        )

        essential = [
            heading("🛠", "Tài nguyên phòng"),
            f"Đo {measured_line}",
            f"CPU dùng {cpu_used}/{cpu_total} · cấp mới {cpu_grant}",
            f"RAM dùng thực {memory_used}/{memory_total} · cấp mới {memory_grant}",
            ram_availability,
            f"SSD dùng {disk_used}/{disk_total} · trống {disk_free} · cấp mới {disk_grant}",
            f"{len(project_labels)} dự án · {running_count} chạy · "
            f"{waiting_count} chờ · {lock_count} khóa",
        ]

        demand = summary.get("demand")
        if isinstance(demand, dict):
            essential.append(
                f"Nhu cầu CPU {number(demand.get('cpu'), 'cores')} · "
                f"RAM {number(demand.get('memory_mb'), 'MiB')}"
            )
        for tile in (summary.get("bosses") or []):
            if not isinstance(tile, dict) or tile.get("project_id") not in project_labels:
                continue
            held = tile.get("held")
            if not isinstance(held, dict) or not any(held.values()):
                continue
            label = preview(project_labels[tile["project_id"]], 28)
            essential.append(
                f"{label} giữ {number(held.get('cpu'), 'cores')} · "
                f"{number(held.get('memory_mb'), 'MiB')} RAM"
            )
            break

        blockers = summary.get("blockers")
        selected = []
        if isinstance(blockers, list):
            for item in blockers:
                if not isinstance(item, dict):
                    continue
                project_id = item.get("project_id")
                task_id = item.get("task_id")
                if (
                    not isinstance(project_id, str)
                    or project_id not in project_labels
                    or not isinstance(task_id, str)
                ):
                    continue
                label = project_labels[project_id] or "Dự án"
                selected.append(
                    (
                        project_id,
                        task_id,
                        f"Ưu tiên {len(selected) + 1}: "
                        f"<b>{preview(label, 28)} · {preview(task_id, 42)}</b> — "
                        f"{plain(item.get('reason') or 'cần xử lý', 58)}",
                    )
                )
                if len(selected) == 2:
                    break

        blocker_lines = [line for _, _, line in selected]
        represented_waiting = sum(
            1 for project_id, task_id, _ in selected
            if (project_id, task_id) in waiting_keys
        )
        remaining = max(0, waiting_count - represented_waiting)
        summary_lines = list(essential)
        summary_lines.extend(blocker_lines)
        if remaining:
            summary_lines.append(
                f"Còn {remaining} hàng chờ khác · xem /workers và /status"
            )
        else:
            summary_lines.append("Chi tiết · /workers và /status")

        # The compact view intentionally aggregates rows. Drop the second
        # priority first if hostile labels push it over the fixed display budget.
        if visible_units("\n".join(summary_lines)) > 1300 and len(blocker_lines) > 1:
            summary_lines = list(essential) + blocker_lines[:1]
            represented_waiting = sum(
                1 for project_id, task_id, _ in selected[:1]
                if (project_id, task_id) in waiting_keys
            )
            remaining = max(0, waiting_count - represented_waiting)
            if remaining:
                summary_lines.append(
                    f"Còn {remaining} hàng chờ khác · xem /workers và /status"
                )
            else:
                summary_lines.append("Chi tiết · /workers và /status")
        return "\n".join(summary_lines)

    def _metadata(self, command, projects, names):
        if command == "/api":
            from devroom_api_accounting import api_accounting_snapshot, render_api_accounting

            return render_api_accounting(api_accounting_snapshot(self.root))
        if command == "/resources":
            return self._resources(projects, names)
        if not projects:
            return "Chưa có dự án được BOSS đăng ký."
        if command == "/pending":
            entries = []
            for project in projects:
                for notice in self._notices(project):
                    if notice.get("question") is not None and self._open_question(project, notice["event_id"]):
                        entries.append(heading("❓", names[project]) + "\n" + escape(notice["summary"], quote=False))
            if entries:
                return "\n\n".join(["❓ <b>Câu hỏi đang chờ</b>\nReply trực tiếp thông báo câu hỏi ban đầu.", *entries])
            return "✅ Không có câu hỏi đang chờ."
        store = AdmissionStore(self.root)
        worker_events = {}
        if command in {"/status", "/workers"}:
            from devroom_events import EventInbox
            for event in EventInbox(self.root).pending():
                if event["type"] in {"NEEDS_INPUT", "BLOCKED", "FAILED", "READY_FOR_REVIEW"}:
                    worker_events[(event["task_id"], event["attempt"])] = event["type"]
        queue = store.read_queue(resources=store.resource_provider())["tasks"] if command in {"/status", "/workers"} else []
        entries = []
        for project, boss in sorted(projects.items()):
            rows = [row for row in queue if row["project_id"] == project]
            state = "Đã tạm dừng" if boss["status"] == "PAUSED" else "Đang hoạt động"
            entry = heading("📁", names[project], state)
            if command == "/projects":
                entry += f"\n<code>/select {preview(names[project], 150)}</code>"
            if command == "/status":
                entry += "\n" + self._counts(rows)
                waiting = {self._task_status(row, boss, worker_events) for row in rows
                           if row["status"] != "accepted"} - {"Đang chạy", "Đã xếp hàng"}
                if waiting:
                    entry += "\n" + " · ".join(sorted(waiting))
                if any(self._open_question(project, notice["event_id"], boss)
                       for notice in self._notices(project) if notice.get("question") is not None):
                    entry += "\nĐang chờ Owner trả lời"
            entries.append(entry)
            if command == "/workers":
                active = [row for row in rows if row["status"] != "accepted"]
                for row in active:
                    status = self._task_status(row, boss, worker_events)
                    entries.append(f"• <b>{preview(row['task_id'], 64)}</b> · {status}")
                if not active:
                    entries.append("Chưa có task đang chờ hoặc đang chạy.")
        title = {
            "/projects": "📁 <b>Dự án</b>",
            "/bosses": "👤 <b>Dự án có BOSS phụ trách</b>",
            "/status": "📊 <b>Trạng thái dự án</b>",
            "/workers": "🛠 <b>Task của Worker</b>",
        }[command]
        return message_list(title, entries)

    def _task_status(self, row, boss, events):
        state, _ = task_state(self.root, row, boss, events.get((row["task_id"], row["attempt"])))
        return {
            "WAITING_DEPENDENCY": "Chờ công việc phụ thuộc",
            "WAITING_RESOURCE": "Chờ tài nguyên",
            "BLOCKED": "Đang vướng kỹ thuật",
            "NEEDS_INPUT": "Cần quyết định",
            "RUNNING": "Đang chạy",
            "PAUSED": "Đã tạm dừng",
            "READY_FOR_REVIEW": "Sẵn sàng review",
            "FAILED": "Thất bại",
            "STOPPED": "Đã dừng",
            "COMPLETED": "Đã nghiệm thu",
        }.get(state, "Đã xếp hàng")

    @staticmethod
    def _counts(rows):
        accepted = sum(row["status"] == "accepted" for row in rows)
        active = sum(row["status"] == "active" for row in rows)
        return f"Đã nghiệm thu <b>{accepted}/{len(rows)}</b> task · Worker đang chạy <b>{active}</b>"

    def _hold_notice(self, notice_id, project, reason, now):
        self.db.execute("INSERT OR IGNORE INTO notification_hold VALUES (?,?,?,?)",
                        (notice_id, project, reason, now))

    def _stage_card(self, owner, project, event, now):
        sample = card_sample(event["progress_sample"])
        task = identifier(event["task_id"])
        ident = hashlib.sha256(json.dumps([
            owner["epoch"], project, event["generation"], event["thread_id"], task,
            sample["run"], sample["started"],
        ]).encode()).hexdigest()
        row = self.db.execute("SELECT * FROM task_cards WHERE id=?", (ident,)).fetchone()
        due = now
        if row:
            old = json.loads(row["latest"])["sample"]
            if sample["at"] < old["at"] or old["kind"] in {"done", "failed"}:
                return
            fields = ("kind", "phase", "target", "total", "completed", "compilers", "blocker", "action", "route")
            if all(sample.get(key) == old.get(key) for key in fields):
                if sample["at"] - old["at"] < self.notification_policy["quiet_seconds"]:
                    return
            urgent = ("kind", "phase", "target", "blocker", "action")
            if all(sample.get(key) == old.get(key) for key in urgent):
                due = row["due"]
        item = json.dumps({"task": task, "sample": sample, "thread": event["thread_id"],
                           "observe": event["progress_sample"].get("observe"),
                           "generation": event["generation"], "source": event["event_id"]})
        self.db.execute("""INSERT INTO task_cards(id,project,latest,due) VALUES(?,?,?,?)
            ON CONFLICT(id) DO UPDATE SET latest=excluded.latest,due=excluded.due""",
            (ident, project, item, due))

    def _queue_cards(self, owner, projects, now):
        names = self._project_names(projects)
        for row in self.db.execute("""SELECT * FROM task_cards WHERE pending IS NULL
                AND due<=?""", (now,)).fetchall():
            item = json.loads(row["latest"])
            project = row["project"]
            boss = projects.get(project)
            if not boss or item["generation"] != boss["generation"] or item["thread"] != boss["thread_id"]:
                continue
            card = hashlib.sha256(json.dumps([
                owner["epoch"], project, item["generation"], item["thread"], item["task"],
                item["sample"]["run"], item["sample"]["started"],
            ]).encode()).hexdigest()
            if card != row["id"]:
                continue
            if item["sample"]["kind"] not in {"failed", "done"} and item.get("observe"):
                try:
                    fresh = read_sample(self.root, boss, item["observe"], item["sample"])
                except (ValueError, OSError, EventError, RuntimeError):
                    fresh = None
                if fresh and fresh["at"] > item["sample"]["at"]:
                    if any(fresh.get(k) != item["sample"].get(k) for k in ("completed", "total", "kind", "compilers")):
                        item.pop("quiet", None)
                        item.update(sample=fresh, source=hashlib.sha256(
                            json.dumps([card, fresh], sort_keys=True).encode()).hexdigest())
                        self.db.execute("UPDATE task_cards SET latest=? WHERE id=?", (json.dumps(item),card))
                self.db.execute("UPDATE task_cards SET due=? WHERE id=?",
                                (now + self.notification_policy["card_seconds"],card))
            if row["published"] and item == json.loads(row["published"]):
                if (not item.get("observe") or item["sample"]["kind"] in {"done", "failed"}
                        or now - item["sample"]["at"] < self.notification_policy["quiet_seconds"]
                        or item.get("quiet")):
                    continue
                item["quiet"] = True
                item["source"] = hashlib.sha256(("quiet-" + item["source"]).encode()).hexdigest()
                self.db.execute("UPDATE task_cards SET latest=? WHERE id=?", (json.dumps(item), card))
            old = json.loads(row["published"])["sample"] if row["published"] else None
            text = render_card(names[project], item["task"], item["sample"], old, now,
                               lambda value: safe_owner_text(value, self.root))
            if item.get("quiet"):
                text += "\nChưa có số đo tiến độ mới. Trạng thái thực thi chưa xác định."
            key = "card-" + item["source"]
            self.send_later(owner, key, project=project, payload={
                "card": card, "item": item, "markup": text, "edit": row["message_id"],
            })
            self.db.execute("UPDATE task_cards SET pending=? WHERE id=?",
                            (owner["epoch"] + ":" + key, card))

    def sync_notifications(self, *, now=None):
        now = time.time() if now is None else now
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            owner = self.get("owner")
            if not owner:
                return
            projects = self.registry.snapshot()
            seen = {row[0] for row in self.db.execute("SELECT id FROM seen_notice")}
            for project, boss in projects.items():
                self._check_interruption(project, boss)
                entries = sorted(self._unseen_notices(project, seen), key=lambda x: (x["timestamp"], x["event_id"]))
                for event in entries:
                    key = event["event_id"]
                    origin = event.get("worker_origin")
                    stale = (event.get("generation") != boss["generation"] or
                             event.get("thread_id") != boss["thread_id"])
                    if stale and (event.get("question") or event.get("progress_sample")
                                  or self._legacy_worker(event) or event.get("worker_origin")
                                  or event.get("type") in {"BOSS_MESSAGE", "PROGRESS", "ACTIVE"}):
                        self._hold_notice(key, project, "OLD_BINDING", now)
                    elif (origin or self._legacy_worker(event)) and self._historical_worker(event, now):
                        self._hold_notice(key, project, "HISTORICAL_ATTEMPT", now)
                    elif "progress_sample" in event:
                        self._stage_card(owner, project, event, now)
                    elif event["type"] in PROGRESS and not any(
                        event.get(field) for field in ("body", "report", "task_id", "reason", "question", "attachments")
                    ):
                        self.db.execute("""INSERT INTO progress VALUES (?,?,?,?)
                            ON CONFLICT(project) DO UPDATE SET
                            summary=excluded.summary, remaining=excluded.remaining""",
                            (project, now, event["summary"], event["remaining"]))
                    else:
                        self.send_notice(owner, key, event, project,
                                         question=key if event.get("question") is not None else None,
                                         report=event.get("report"))
                    self.db.execute("INSERT INTO seen_notice VALUES (?)", (key,))
            self._queue_cards(owner, projects, now)
            for row in self.db.execute("SELECT * FROM progress").fetchall():
                project = row["project"]
                if project in projects and now - row["since"] >= self.get("interval", 900):
                    event = {"type": "PROGRESS", "summary": row["summary"], "remaining": row["remaining"]}
                    self.send_notice(owner, f'progress-{project}-{row["since"]}', event, project)
                    self.db.execute("DELETE FROM progress WHERE project=?", (project,))
            self._sync_receipts(owner)
            self._retire_keyboards(owner, projects)

    def _retire_keyboards(self, owner, projects):
        rows = self.db.execute("""SELECT * FROM outbound
            WHERE epoch=? AND keyboard=1 AND status='SENT'""", (owner["epoch"],)).fetchall()
        for row in rows:
            boss = projects.get(row["project"])
            if not boss or not self._open_question(row["project"], row["question"], boss):
                self._queue_action(owner, "clear-keyboard-" + str(row["telegram_message"]),
                                   "editMessageReplyMarkup",
                                   {"chat_id": row["chat"], "message_id": row["telegram_message"],
                                    "reply_markup": {"inline_keyboard": []}})
                self.db.execute("UPDATE outbound SET keyboard=2 WHERE id=?", (row["id"],))

    @staticmethod
    def _legacy_worker(event):
        return (event.get("task_id") and event.get("type") in {
            "READY_FOR_REVIEW", "NEEDS_INPUT", "FAILED", "BLOCKED", "INCIDENT", "TASK_STARTED"
        } and not any(event.get(k) for k in ("question", "attachments", "report", "body")))

    def _historical_worker(self, event, now):
        origin = event.get("worker_origin") or {}
        runtime_path = self.root / "tasks" / identifier(event["task_id"]) / "runtime.json"
        try:
            runtime = json.loads(runtime_path.read_bytes())
        except FileNotFoundError:
            runtime = {}
        if runtime:
            return (("attempt" in origin and runtime.get("attempt") != origin["attempt"])
                    or bool(runtime.get("completion_status"))
                    or runtime.get("status") in {"STOPPED", "ACCEPTED"})
        try:
            occurred = datetime.fromisoformat(origin.get("timestamp") or event["timestamp"]).timestamp()
        except (KeyError, ValueError, TypeError):
            return True
        return now - occurred > self.notification_policy["history_seconds"]

    def _check_interruption(self, project: str, boss: dict):
        from devroom_events import ListenerLease

        inbox = self.registry.inbox(project)
        path = inbox.room_dir / "active_wait.json"
        if not path.is_file():
            return
        try:
            with ListenerLease(inbox):
                if path.is_file():
                    previous = json.loads(path.read_bytes())
                    self.registry.notice(boss, "INTERRUPTED", "Yêu cầu đã lưu vẫn chờ BOSS xử lý.",
                                         key=previous["id"])
                    path.unlink()
        except (EventError, FileNotFoundError):
            pass

    def _sync_receipts(self, owner: dict):
        rows = self.db.execute("""SELECT * FROM inbound WHERE epoch=? AND
            status IN ('QUEUED','DELIVERED')""", (owner["epoch"],)).fetchall()
        for row in rows:
            inbox = self.registry.inbox(row["project"])
            event = inbox.get(row["event_id"])
            delivery = event["delivery"]
            status = {"pending": "QUEUED", "delivered": "DELIVERED",
                      "acknowledged": "ACKNOWLEDGED", "retired": "FAILED"}[delivery["state"]]
            if status == row["status"]:
                continue
            self.db.execute("UPDATE inbound SET status=? WHERE update_id=?", (status, row["update_id"]))
            if status in {"DELIVERED", "ACKNOWLEDGED", "FAILED"}:
                project = row["project"]
                notice = dict(type=status)
                if status == "DELIVERED":
                    notice["summary"] = "Đang chờ BOSS xác nhận xử lý."
                if status == "FAILED":
                    notice["summary"] = "Yêu cầu đã đóng trước khi được BOSS xác nhận."
                self.send_notice(owner, f'{status}-{row["event_id"]}', notice, project)

    def _render(self, row):
        key = row["id"].split(":", 1)[1]
        project = row["project"]
        if row["payload"]:
            payload = json.loads(row["payload"])
            all_projects = self.registry.snapshot()
            if "view" in payload:
                projects = (all_projects if payload["view"] == "/pending"
                            else self._visible_projects(all_projects))
                return self._metadata(payload["view"], projects, self._project_names(projects))
            names = self._project_names(all_projects)
            event = payload["notice"]
            counts = ""
            if key.startswith("progress-"):
                queue = AdmissionStore(self.root).read_queue()["tasks"]
                counts = self._counts([item for item in queue if item["project_id"] == project])
            return notification_text(event, names.get(project, "Dự án"), status=counts, root=self.root)
        if row["parse_mode"] == "HTML":
            return row["text"]

        # Resolve queued messages from the old outbox to their original notice
        # when possible. Already delivered and ambiguous rows never come here.
        projects = self.registry.snapshot()
        names = self._project_names(projects)
        name = names.get(project, "Dự án")
        if project and (row["question"] or row["report"] or re.fullmatch(r"[a-f0-9]{32}", key)):
            notices = list(self._notices(project))
            event = next((item for item in notices if item["event_id"] == (row["question"] or key)), None)
            if event is None and row["report"]:
                reports = [item for item in notices if item.get("report") == row["report"]]
                event = reports[0] if len(reports) == 1 else None
                if event:
                    event = dict(event, type="REPORT_READY")
            if event:
                return notification_text(event, name, root=self.root)
        if key.startswith("ACKNOWLEDGED-"):
            return notification_text({"type": "ACKNOWLEDGED"}, name)
        if key.startswith("FAILED-"):
            return notification_text({"type": "FAILED", "summary": "Yêu cầu đã đóng."}, name)
        # Older command replies and coalesced summaries may only exist as text.
        # Strip their old routing fields and retain the readable content.
        text = re.sub(r"(?m)^MacBook · PROJECTS/[^\n]*$", "", row["text"])
        text = re.sub(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?", "", text)
        text = re.sub(r"\b(?:boss-[a-f0-9]{16}|[a-f0-9]{32})\b", "", text)
        for project_id, label in names.items():
            text = text.replace(project_id, label)
        lines = [part for line in text.splitlines() if (part := line.strip(" ·"))]
        body = "\n".join(lines)
        title = heading("📌", name if project else "Cập nhật dự án")
        if row["question"]:
            body += "\n\nHãy reply trực tiếp tin nhắn này"
        return title + "\n\n" + escape(body, quote=False) if body else title

    def _plan_parts(self, row, markup):
        limit = CAPTION_LIMIT if row["report"] else MESSAGE_LIMIT
        if visible_units(markup) <= limit:
            return False
        # A report attachment may have a short caption. Its complete journal
        # body is sent separately even when the attachment itself is available.
        names = self._project_names(self.registry.snapshot())
        title = heading("📄", names.get(row["project"], "Cập nhật dự án"))
        chunks = split_html(markup)
        if len(chunks) > 1:
            chunks = [f"{title}\n\n{chunk}\n\n<b>Phần {i}/{len(chunks)}</b>"
                      for i, chunk in enumerate(chunks, 1)]
        parts = [(chunk, None) for chunk in chunks]
        if row["report"]:
            extract = unescape(HTML_TAG.sub("", markup)).split("\n\n", 1)
            caption = title + "\n<b>Tệp báo cáo</b>\n\n" + preview(extract[-1], 410)
            parts.append((caption, row["report"]))
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if not self.db.execute("SELECT 1 FROM outbound WHERE id=? AND status='QUEUED'",
                                   (row["id"],)).fetchone():
                return True
            previous = None
            original = json.loads(row["payload"] or "{}").get("notice", {})
            source_notice = original.get("event_id")
            for index, (text, report) in enumerate(parts):
                payload = json.dumps({"part": True, "last": index == len(parts) - 1,
                                      "source_notice": source_notice})
                if index == 0:
                    ident = row["id"]
                    self.db.execute("""UPDATE outbound SET text=?,report=?,parse_mode='HTML',payload=?
                                      WHERE id=? AND status='QUEUED'""", (text, report, payload, ident))
                else:
                    ident = f'{row["id"]}:part:{index + 1}'
                    self.db.execute("""
                        INSERT INTO outbound(id,epoch,chat,text,project,question,report,parse_mode,payload,previous_part)
                        VALUES(?,?,?,?,?,?,?,'HTML',?,?)
                    """, (ident, row["epoch"], row["chat"], text, row["project"], row["question"],
                          report, payload, previous))
                previous = ident
            self.db.execute("""UPDATE outbound SET previous_part=?
                               WHERE id=? AND previous_part=? AND status='QUEUED'""",
                            (previous, row["id"] + ":part:file:1", row["id"]))
        return True

    def _keyboard(self, row):
        if not row["question"]:
            return None
        notice = self._open_question(row["project"], row["question"])
        if not notice:
            return None
        options = notice["question"].get("options", [])
        if not options:
            return None
        labels, _ = option_labels(options)
        buttons = [{"text": label, "callback_data": f'q:{row["question"]}:{index}'}
                   for index, label in enumerate(labels, 1)]
        rows = [buttons[at:at + 3] for at in range(0, len(buttons), 3)]
        rows.append([{"text": "Nhập câu trả lời khác", "callback_data": f'q:{row["question"]}:other'}])
        return {"inline_keyboard": rows}

    def _prepare_artifact(self, row, payload):
        from devroom_telegram_report import attachment_document

        artifact = payload["artifact"]
        names = self._project_names(self.registry.snapshot())
        name = names.get(row["project"], "Dự án")
        filename = artifact["filename"]
        label = heading("📎", name, f'Tệp đính kèm {artifact["order"]}')
        text = f"{label}\n\n<b>{escape(filename, quote=False)}</b>"
        if artifact.get("description"):
            text += "\n" + escape(artifact["description"], quote=False)
        data = {"chat_id": row["chat"], "parse_mode": "HTML"}
        if artifact["status"] != "READY":
            text += "\n\nTệp bị giữ lại. " + escape(artifact["reason"], quote=False)
            if "bytes" in artifact:
                text += f'\nDung lượng {artifact["bytes"]} byte.'
            data["text"] = text
            return "sendMessage", text, data, None
        anchor = self.db.execute("SELECT telegram_message FROM outbound WHERE id=? AND project=? AND epoch=?",
                                 (payload["anchor"], row["project"], row["epoch"])).fetchone()
        if anchor and anchor["telegram_message"]:
            data["reply_parameters"] = {"message_id": anchor["telegram_message"], "allow_sending_without_reply": True}
        previously = self.db.execute("""SELECT telegram_file FROM outbound
            WHERE project=? AND artifact_key=? AND status='SENT' AND telegram_file IS NOT NULL
            ORDER BY rowid DESC LIMIT 1""", (row["project"], row["artifact_key"])).fetchone()
        if previously:
            data.update(document=previously["telegram_file"], caption=text)
            return "sendDocument", text, data, None
        try:
            document = attachment_document(self.root, row["project"], artifact)
        except ReportError:
            text += "\n\nTệp bị giữ lại vì bản đã duyệt không còn khả dụng."
            data["text"] = text
            return "sendMessage", text, data, None
        data["caption"] = text
        return "sendDocument", text, data, document

    def _next_delivery(self, owner):
        return self.db.execute("""
            SELECT entry.* FROM outbound AS entry
            LEFT JOIN outbound AS previous ON entry.previous_part=previous.id
            LEFT JOIN outbound AS initial ON entry.previous_part IS NOT NULL
                AND initial.id=substr(entry.id,1,instr(entry.id,':part:')-1)
            WHERE entry.epoch=? AND entry.status='QUEUED' AND entry.due<=?
                AND (entry.previous_part IS NULL OR previous.status IN ('SENT','FAILED','UNKNOWN'))
               ORDER BY CASE WHEN entry.id LIKE '%:reply-%-callback' THEN 0
                          WHEN instr(entry.id, ':reply-')>0 THEN 1 ELSE 2 END,
                     coalesce(initial.priority,entry.priority) DESC,
                     coalesce(initial.rowid,entry.rowid), entry.rowid LIMIT 1
        """, (owner["epoch"], time.time())).fetchone()

    def flush(self, api: TelegramAPI, stop=None):
        # Only the consumer holding this process-scoped lock can reconcile
        # interrupted SENDING rows. A live sender may be inside an API call.
        with self.registry.lock("telegram-outbox"):
            self._flush_owned(api, stop)

    def _flush_owned(self, api: TelegramAPI, stop=None):
        # A persisted SENDING without an API receipt is ambiguous after restart.
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            owner = self.get("owner")
            interrupted = self.db.execute("SELECT * FROM outbound WHERE status='SENDING'").fetchall()
            self.db.execute("UPDATE outbound SET status='UNKNOWN' WHERE status='SENDING'")
            for row in interrupted:
                if owner and row["epoch"] == owner["epoch"]:
                    self._warn_delivery(owner, row)
        for _ in range(12):
            if stop is not None and stop.is_set():
                return
            owner = self.get("owner")
            if not owner:
                return
            row = self._next_delivery(owner)
            if not row:
                return
            if row["project"] and row["payload"]:
                try:
                    entry = json.loads(row["payload"])
                except ValueError:
                    entry = {}
                notice = entry.get("notice") if isinstance(entry, dict) else None
                if isinstance(notice, dict) and notice.get("generation") is not None:
                    current = self.registry.snapshot().get(row["project"], {})
                    old = not exact_event_owner(current, notice)
                    if ((old and (self._legacy_worker(notice) or notice.get("worker_origin")
                                  or row["question"] or notice.get("type") in {"BOSS_MESSAGE", "PROGRESS", "ACTIVE"}))
                            or ((notice.get("worker_origin") or self._legacy_worker(notice))
                                and self._historical_worker(notice, time.time()))):
                        with self.db:
                            self._hold_notice(row["id"], row["project"], "STALE_BEFORE_SEND", time.time())
                            self.db.execute("UPDATE outbound SET status='HELD' WHERE id=? AND status='QUEUED'",
                                            (row["id"],))
                        continue
            action = document = keyboard = artifact = downloaded_file_id = None
            text = row["text"]
            try:
                payload = json.loads(row["payload"]) if row["payload"] else {}
                action = payload.get("method")
                artifact = payload.get("artifact")
                if "card" in payload:
                    item = payload["item"]
                    binding = self.registry.snapshot().get(row["project"], {})
                    if (item["thread"] != binding.get("thread_id")
                            or item["generation"] != binding.get("generation")):
                        with self.db:
                            self.db.execute("UPDATE outbound SET status='HELD' WHERE id=?", (row["id"],))
                            self._hold_notice(row["id"], row["project"], "OLD_CARD", time.time())
                        continue
                    text = payload["markup"]
                    method = "editMessageText" if payload["edit"] else "sendMessage"
                    data = {"chat_id": row["chat"], "parse_mode": "HTML", "text": text}
                    if payload["edit"]:
                        data["message_id"] = payload["edit"]
                    else:
                        data["protect_content"] = True
                elif action:
                    method, data = action, payload["data"]
                elif artifact:
                    method, text, data, document = self._prepare_artifact(row, payload)
                    safe_text(text, 25000)
                else:
                    if "exact_report" in payload:
                        text, document = self._recovery_document(row, payload["exact_report"])
                    elif not payload.get("part"):
                        text = self._render(row)
                        safe_text(unescape(HTML_TAG.sub("", text)), 1024 * 1024)
                        if self._plan_parts(row, text):
                            continue
                    safe_text(text, 25000)
                    data = {"chat_id": row["chat"], "protect_content": True, "parse_mode": "HTML"}
                    if payload.get("last", True):
                        keyboard = self._keyboard(row)
                        if keyboard:
                            data["reply_markup"] = keyboard
                    if row["report"]:
                        try:
                            document = report_document(self.root, row["project"], row["report"])
                        except ReportError:
                            text += "\n\nKiểm tra tệp báo cáo trên MacBook."
                    method = "sendDocument" if document else "sendMessage"
                    data["caption" if document else "text"] = text
            except LOCAL_ERRORS as exc:
                with self.db:
                    exhausted = row["attempts"] + 1 >= self.notification_policy["max_attempts"]
                    self.db.execute("""UPDATE outbound SET due=?, attempts=attempts+1, status=?
                                      WHERE id=? AND status='QUEUED'""",
                                    (time.time() + 60, "FAILED" if exhausted else "QUEUED", row["id"]))
                    self.set("last_delivery_error", {"stage": "render", "type": type(exc).__name__, "at": time.time()})
                continue
            with self.db:
                stamp = time.time()
                claimed = self.db.execute("""UPDATE outbound SET status='SENDING',
                    first_attempt=coalesce(first_attempt,?),last_attempt=?,attempts=attempts+1
                    WHERE id=? AND status='QUEUED' AND due<=?""",
                    (stamp, stamp, row["id"], stamp)).rowcount
            if not claimed:
                continue
            try:
                sent = api.call(method, data, document=document) if document else api.call(method, data)
                if action:
                    confirmed = sent is True or (isinstance(sent, dict) and type(sent.get("message_id")) is int)
                else:
                    confirmed = isinstance(sent, dict) and type(sent.get("message_id")) is int
                if artifact and method == "sendDocument" and confirmed:
                    media = sent.get("document", {})
                    downloaded_file_id = media.get("file_id") if isinstance(media, dict) else None
                    confirmed = (isinstance(downloaded_file_id, str)
                                 and re.fullmatch(r"[A-Za-z0-9_-]{1,512}", downloaded_file_id)
                                 and media.get("file_size") == artifact["bytes"])
                if method == "editMessageText" and confirmed:
                    confirmed = sent["message_id"] == data["message_id"]
                if not confirmed:
                    raise TelegramError(ambiguous=True)
            except TelegramError as exc:
                with self.db:
                    self.set("last_delivery_error", {"stage": "send", "code": exc.status_code or "NETWORK", "at": time.time()})
                    if exc.ambiguous:
                        self.db.execute("UPDATE outbound SET status='UNKNOWN' WHERE id=?", (row["id"],))
                        self._warn_delivery(owner, row)
                    elif ((exc.retry_after is not None or exc.status_code == 429)
                          and row["attempts"] + 1 < self.notification_policy["max_attempts"]):
                        due = time.time() + max(2 ** min(row["attempts"], 8), exc.retry_after or 15)
                        self.db.execute("UPDATE outbound SET status='QUEUED',due=? WHERE id=?", (due, row["id"]))
                    else:
                        self.db.execute("UPDATE outbound SET status='FAILED' WHERE id=?", (row["id"],))
                        self._warn_delivery(owner, row)
                if exc.retry_after is not None or exc.status_code == 429:
                    raise
            else:
                with self.db:
                    message_id = None if action else sent["message_id"]
                    receipt = None
                    if not action:
                        sent_text = sent.get("caption" if method == "sendDocument" else "text")
                        entities = sent.get("caption_entities" if method == "sendDocument" else "entities", [])
                        expected = unescape(HTML_TAG.sub("", text))
                        receipt = {"message_id": message_id, "at": time.time(), "method": method,
                                   "bold": any(item.get("type") == "bold" for item in entities),
                                   "utf16_units": visible_units(text),
                                   "text_matches": sent_text == expected if sent_text is not None else None,
                                   "content_matches": (sent_text.strip() == expected.strip()
                                                       if sent_text is not None else None),
                                   "buttons": sum(len(line) for line in keyboard["inline_keyboard"]) if keyboard else 0}
                        if document:
                            metadata = sent.get("document") or {}
                            receipt["document_bytes"] = len(document[1])
                            receipt["document_sha256"] = hashlib.sha256(document[1]).hexdigest()
                            receipt["document_size_matches"] = (metadata["file_size"] == len(document[1])
                                                                if "file_size" in metadata else None)
                        if artifact:
                            receipt.update(artifact_status="DELIVERED" if downloaded_file_id else "HELD",
                                           filename=artifact["filename"], order=artifact["order"])
                            if downloaded_file_id:
                                receipt.update(document_bytes=artifact["bytes"], document_sha256=artifact["sha256"],
                                               document_size_matches=True)
                        self.set("last_send", receipt)
                    if "card" in payload:
                        self.db.execute("""UPDATE task_cards SET message_id=?,published=?,pending=NULL,due=?
                            WHERE id=? AND pending=?""", (message_id, json.dumps(payload["item"]),
                            time.time() + self.notification_policy["card_seconds"], payload["card"], row["id"]))
                        if method == "editMessageText":
                            message_id = None  # The first send owns the unique inbound mapping.
                    self.db.execute("""UPDATE outbound SET status='SENT',telegram_message=?,text=?,
                                        parse_mode='HTML',keyboard=?,receipt=?,telegram_file=?
                                        WHERE id=? AND status='SENDING'""",
                                    (message_id, text, int(bool(keyboard)), json.dumps(receipt),
                                     downloaded_file_id, row["id"]))
                if downloaded_file_id and document:
                    from devroom_telegram_report import release_attachment

                    try:
                        release_attachment(self.root, row["project"], artifact)
                    except (OSError, ReportError) as exc:
                        with self.db:
                            self.set("last_file_error", type(exc).__name__)

    def status(self):
        ids = self.db.execute("SELECT status,COUNT(*) AS count FROM outbound GROUP BY status").fetchall()
        legacy = self.db.execute("SELECT COUNT(*) FROM outbound WHERE status='QUEUED' AND parse_mode IS NULL").fetchone()[0]
        return {"verified_bot_id": self.get("bot_id"), "paired": bool(self.get("owner")),
                "last_connection_error": self.get("last_connection_error"),
                "last_sync_error": self.get("last_sync_error"),
                "last_processing_error": self.get("last_processing_error"),
                "last_file_error": self.get("last_file_error"),
                "last_menu_error": self.get("last_menu_error"),
                "last_native_error": self.get("last_native_error"),
                "native_observer_routes": self.get("native_observer_routes", {}),
                "notification_hold_count": self.db.execute("SELECT count(*) FROM notification_hold").fetchone()[0],
                "menu_registered": bool(self.get("menu_sync")),
                "last_readonly_command": self.get("last_readonly_command"),
                "last_delivery_error": self.get("last_delivery_error"),
                "last_poll": self.get("last_poll"), "offset": self.get("offset", 0),
                "last_send": self.get("last_send"), "legacy_queued": legacy,
                "resource_receipt": self._resource_receipt(),
                "outbound": {row["status"]: row["count"] for row in ids},
                "uncertain_delivery": self._uncertain_delivery_counts()}

    def _uncertain_delivery_counts(self):
        """Classify missing receipts for the paired Owner without replaying them."""
        counts = {"report_or_attachment": 0, "question": 0, "other": 0}
        owner = self.get("owner")
        if not isinstance(owner, dict) or not isinstance(owner.get("epoch"), str):
            return counts
        for row in self.db.execute(
            "SELECT project, question, report, payload FROM outbound WHERE epoch=? AND status='UNKNOWN'",
            (owner["epoch"],),
        ):
            try:
                payload = json.loads(row["payload"] or "{}")
            except (TypeError, json.JSONDecodeError):
                payload = {}
            if not isinstance(payload, dict):
                payload = {}
            notice = payload.get("notice")
            if row["project"] and row["question"]:
                counts["question"] += 1
            elif row["project"] and (
                row["report"] or payload.get("artifact") or payload.get("exact_report")
                or payload.get("part") or (isinstance(notice, dict) and notice.get("body"))
            ):
                counts["report_or_attachment"] += 1
            else:
                counts["other"] += 1
        return counts

    def _resource_receipt(self):
        """Return a compact, read-only receipt for the latest compact /resources reply."""
        owner = self.get("owner")
        if not isinstance(owner, dict):
            return {"status": "UNPAIRED"}
        epoch, chat = owner.get("epoch"), owner.get("chat")
        if (not isinstance(epoch, str) or not re.fullmatch(r"[a-f0-9]{24}", epoch)
                or type(chat) is not int or chat <= 0
                or type(owner.get("user")) is not int or owner["user"] <= 0):
            return {"status": "NONE"}

        prefix = f"{epoch}:reply-"
        rows = self.db.execute("""
            SELECT id,status,text,telegram_message,payload,receipt
            FROM outbound
            WHERE epoch=? AND chat=? AND previous_part IS NULL AND artifact_key IS NULL
                AND substr(id,1,?)=?
            ORDER BY rowid DESC
        """, (epoch, chat, len(prefix), prefix)).fetchall()
        for row in rows:
            if not re.fullmatch(re.escape(prefix) + r"[1-9][0-9]*", row["id"]):
                continue
            try:
                payload = json.loads(row["payload"] or "{}")
            except (TypeError, json.JSONDecodeError):
                continue
            if not isinstance(payload, dict) or payload.get("view") != "/resources":
                continue

            try:
                stored = json.loads(row["receipt"]) if row["receipt"] else {}
            except (TypeError, json.JSONDecodeError):
                stored = {}
            stored = stored if isinstance(stored, dict) else {}

            message_id = row["telegram_message"]
            if type(message_id) is not int or message_id <= 0:
                message_id = stored.get("message_id")
            if type(message_id) is not int or message_id <= 0:
                message_id = None

            at = stored.get("at")
            if (not isinstance(at, (int, float)) or isinstance(at, bool)
                    or not 0 < at <= 10 ** 12):
                at = None
            else:
                at = float(at)

            units = stored.get("utf16_units")
            if type(units) is not int or units < 0:
                units = None

            def match(name):
                value = stored.get(name)
                return value if type(value) is bool else None

            status = row["status"]
            if not isinstance(status, str) or not re.fullmatch(r"[A-Z_]{1,16}", status):
                status = "UNKNOWN"
            text = row["text"] if isinstance(row["text"], str) else ""
            return {
                "status": status,
                "at": at,
                "message_id": message_id,
                "text_matches": match("text_matches"),
                "content_matches": match("content_matches"),
                "line_count": len(text.splitlines()),
                "utf16_units": units,
            }
        return {"status": "NONE"}

    def _bound_notice(self, notice_id):
        boss = self.registry.binding(thread_identity(self.root))
        if not boss or not isinstance(notice_id, str):
            raise EventError("A receipt requires this BOSS's notice ID")
        notice = self._read_notice(boss["project_id"], notice_id)
        if not notice or notice.get("thread_id") != boss["thread_id"]:
            raise EventError("A receipt requires this BOSS's notice ID")
        return notice

    def recover_report(self, notice_id):
        notice = self._bound_notice(notice_id)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            owner = self.get("owner")
            if not owner:
                return {"status": "UNPAIRED"}
            key = f'{owner["epoch"]}:{notice_id}'
            missing_delivery = self.db.execute("""
                SELECT 1 FROM outbound
                WHERE epoch=? AND project=? AND (id=? OR id LIKE ?)
                  AND status IN ('UNKNOWN','FAILED')
            """, (owner["epoch"], notice["project_id"], key, key + ":part:%")).fetchone()
            statuses = []
            if missing_delivery:
                statuses.append(self._queue_report_recovery(owner, notice))
            for artifact in notice.get("attachments", []):
                if artifact.get("status") != "READY":
                    continue
                artifact_key = f'{notice_id}:{artifact["order"]}'
                failed = self.db.execute("""
                    SELECT payload FROM outbound
                    WHERE epoch=? AND project=? AND artifact_key=? AND status IN ('UNKNOWN','FAILED')
                    ORDER BY rowid LIMIT 1
                """, (owner["epoch"], notice["project_id"], artifact_key)).fetchone()
                if not failed:
                    continue
                payload = json.loads(failed["payload"] or "{}")
                if payload.get("anchor"):
                    stable = f'artifact-recovery-{notice_id}-{artifact["order"]}'
                    ident = self._queue_artifact(
                        owner, notice["project_id"], stable, artifact, payload["anchor"])
                    statuses.append(self.db.execute(
                        "SELECT status FROM outbound WHERE id=? AND project=?",
                        (ident, notice["project_id"])).fetchone()["status"])
            if not statuses:
                raise EventError("No unconfirmed report delivery for this BOSS")
            return {"status": statuses[0] if len(statuses) == 1 else "QUEUED"}

    def receipt(self, notice_id):
        notice = self._bound_notice(notice_id)
        project = notice["project_id"]
        owner = self.get("owner")
        if not owner:
            return {"status": "UNPAIRED"}
        key = f'{owner["epoch"]}:{notice_id}'
        deliveries = self.db.execute("""
            SELECT main.status, main.receipt, main.keyboard, edit.status AS keyboard_edit,
                   main.queued_at,main.first_attempt,main.last_attempt,main.attempts
            FROM outbound AS main
            LEFT JOIN outbound AS edit ON edit.id=main.epoch || ':clear-keyboard-' || main.telegram_message
            WHERE main.epoch=? AND main.project=? AND (main.id=? OR main.id LIKE ?)
            ORDER BY (main.artifact_key IS NOT NULL), main.rowid
        """, (owner["epoch"], project, key, key + ":part:%")).fetchall()
        result = {"deliveries": [dict(status=row["status"], keyboard_active=row["keyboard"] == 1,
                                      queued_at=row["queued_at"], first_attempt=row["first_attempt"],
                                      last_attempt=row["last_attempt"], attempts=row["attempts"] if row["queued_at"] else None,
                                      keyboard_edit=row["keyboard_edit"],
                                      receipt=json.loads(row["receipt"] or "null")) for row in deliveries]}
        recovery = self.db.execute("SELECT status, receipt FROM outbound WHERE id=? AND project=?",
                                   (f'{owner["epoch"]}:report-recovery-{notice_id}', project)).fetchone()
        if recovery:
            result["recovery"] = {"status": recovery["status"], "receipt": json.loads(recovery["receipt"] or "null")}
        if notice.get("question") is not None:
            answers = self.db.execute("""SELECT status FROM inbound WHERE epoch=? AND project=? AND question=?
                                       ORDER BY rowid""", (owner["epoch"], project, notice_id)).fetchall()
            result["answers"] = [row["status"] for row in answers]
        return result

    def verify_attachments(self, api, notice_id):
        notice = self._bound_notice(notice_id)
        answers = []
        for artifact in notice.get("attachments", []):
            key = f'{notice_id}:{artifact["order"]}'
            row = self.db.execute("""SELECT telegram_file, receipt FROM outbound
                                     WHERE project=? AND artifact_key=? AND telegram_file IS NOT NULL
                                     ORDER BY rowid LIMIT 1""", (notice["project_id"], key)).fetchone()
            record = {"name": artifact["filename"], "order": artifact["order"], "status": artifact["status"]}
            if row:
                if artifact["bytes"] > OWNER_FILE_LIMIT:
                    record["status"] = "UPLOAD_RECEIPT_ONLY"
                else:
                    received = api.download_file(row["telegram_file"], artifact["bytes"])
                    digest = hashlib.sha256(received).hexdigest()
                    matches = len(received) == artifact["bytes"] and hmac.compare_digest(digest, artifact["sha256"])
                    record.update(status="VERIFIED" if matches else "MISMATCH",
                                  bytes=len(received), sha256=digest,
                                  message_id=json.loads(row["receipt"])["message_id"])
            elif artifact["status"] == "READY":
                record["status"] = "UNCONFIRMED"
            answers.append(record)
        return {"attachments": answers}

    def poll(self, api):
        updates = api.call("getUpdates", {"offset": self.get("offset", 0), "timeout": 12,
                                         "allowed_updates": ["message", "callback_query"]})
        if not isinstance(updates, list):
            raise TelegramError()
        for update in sorted((item for item in updates if isinstance(item, dict)
                              and type(item.get("update_id")) is int), key=lambda item: item["update_id"]):
            self.process(update)
        with self.db:
            self.set("last_poll", time.time())


def check_bot(gateway: Gateway) -> tuple[TelegramAPI, dict]:
    api = TelegramAPI(read_token(gateway.root))
    response = api.call("getMe")
    if not isinstance(response, dict):
        raise EventError("Telegram identity check failed")
    gateway.bot(response)
    return api, {"bot_id": response["id"], "username": response.get("username", "")}


def run(gateway: Gateway):
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    with gateway.registry.lock("telegram-receiver", nonblocking=True):
        _atomic_write_json(gateway.directory / "receiver.json", {
            "pid": os.getpid(), "birth": process_birth(os.getpid()), "source": str(SOURCE),
            "source_sha256": SOURCE_SHA256, "python": sys.executable,
        })
        api = sender = native = None
        wake = threading.Event()
        backoff = 1.0
        try:
            while not stop.is_set():
                try:
                    if api is None:
                        api, _ = check_bot(gateway)
                    if sender is None or not sender.is_alive():
                        sender = threading.Thread(target=send_loop, args=(gateway.root, api, stop, wake),
                                                  name="telegram-outbox")
                        sender.start()
                    if native is None or not native.is_alive():
                        native = threading.Thread(target=native_loop, args=(gateway.root, stop),
                                                  name="telegram-native-wake", daemon=True)
                        native.start()
                    gateway.poll(api)
                    wake.set()
                    record_error(gateway, "last_connection_error", None)
                    record_error(gateway, "last_processing_error", None)
                    backoff = 1.0
                except TelegramError as exc:
                    record_error(gateway, "last_connection_error", exc.status_code or "NETWORK")
                    if exc.status_code in {401, 404, 409}:
                        raise
                    stop.wait(max(backoff, exc.retry_after or 0))
                    backoff = min(backoff * 2, 120)
                except LOCAL_ERRORS as exc:
                    record_error(gateway, "last_processing_error", type(exc).__name__)
                    stop.wait(backoff)
                    backoff = min(backoff * 2, 120)
        finally:
            stop.set()
            wake.set()
            if sender:
                sender.join()
            if native:
                native.join(NATIVE_JOIN_TIMEOUT)


def send_loop(root, api, stop, wake):
    gateway = Gateway(root)
    menu_owner = None
    menu_due = 0.0
    try:
        while not stop.is_set():
            wake.clear()
            try:
                gateway.sync_notifications()
            except LOCAL_ERRORS as exc:
                record_error(gateway, "last_sync_error", type(exc).__name__)
            else:
                record_error(gateway, "last_sync_error", None)
            try:
                gateway.flush(api, stop)
            except TelegramError as exc:
                stop.wait(max(1, exc.retry_after or 0))
            except LOCAL_ERRORS as exc:
                record_error(gateway, "last_delivery_error", {"stage": "outbox", "type": type(exc).__name__})
                stop.wait(1)
            if not stop.is_set():
                try:
                    gateway.receive_file(api, stop)
                    gateway.sync_ready_collections()
                    record_error(gateway, "last_file_error", None)
                except LOCAL_ERRORS as exc:
                    record_error(gateway, "last_file_error", type(exc).__name__)
            if not stop.is_set() and time.monotonic() >= menu_due:
                owner = gateway.get("owner") or {}
                desired = (owner.get("epoch"), owner.get("language"))
                if desired != menu_owner:
                    try:
                        register_menu(api, gateway, stop=stop)
                    except TelegramError as exc:
                        record_error(gateway, "last_menu_error", exc.status_code or "NETWORK")
                        menu_due = time.monotonic() + max(30, exc.retry_after or 0)
                    else:
                        menu_owner = desired
                        record_error(gateway, "last_menu_error", None)
            wake.wait(2)
    finally:
        gateway.db.close()


def native_loop(root, stop):
    """Run the V4 wake/observer contract without sharing Telegram receiver threads."""
    gateway = Gateway(root)
    try:
        while not stop.is_set():
            error = None
            delay = NATIVE_WAKE_INTERVAL
            try:
                from devroom_native_wake import wake_tick

                try:
                    parameters = inspect.signature(wake_tick).parameters
                    accepts_stop = ("stop" in parameters
                                    or any(item.kind is inspect.Parameter.VAR_KEYWORD
                                           for item in parameters.values()))
                except (TypeError, ValueError):
                    accepts_stop = False
                if accepts_stop:
                    result = wake_tick(root, stop=stop)
                else:
                    result = wake_tick(root)
                if isinstance(result, dict):
                    # Record route health only. No message text, native inputs or
                    # model output is copied into diagnostics.
                    health = {o["project_id"]: o.get("status") for o in result.get("outcomes", [])
                              if isinstance(o, dict) and o.get("project_id")}
                    if gateway.get("native_observer_routes") != health:
                        with gateway.db:
                            gateway.set("native_observer_routes", health)
            except ImportError:
                error = "MODULE_UNAVAILABLE"
                delay = NATIVE_WAKE_IMPORT_DELAY
            except Exception as exc:
                error = type(exc).__name__
                delay = NATIVE_WAKE_FAILURE_DELAY
            try:
                record_error(gateway, "last_native_error", error)
            except LOCAL_ERRORS:
                pass
            stop.wait(delay)
    finally:
        gateway.db.close()


def record_error(gateway: Gateway, name: str, value):
    if gateway.get(name) != value:
        with gateway.db:
            gateway.set(name, value)


def receiver_running(gateway: Gateway):
    try:
        with gateway.registry.lock("telegram-receiver", nonblocking=True):
            return False
    except EventError:
        return True


def process_birth(pid: int) -> str:
    try:
        value = subprocess.run(["/bin/ps", "-p", str(pid), "-o", "lstart="], text=True, env=ps_environment(),
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return ""
    return value.stdout.strip() if value.returncode == 0 else ""


def receiver_receipt(gateway: Gateway) -> dict:
    try:
        receipt = json.loads((gateway.directory / "receiver.json").read_text())
    except FileNotFoundError:
        return {}
    return receipt if isinstance(receipt, dict) else {}


def receiver_matches(receipt: dict) -> bool:
    pid, birth = receipt.get("pid"), receipt.get("birth")
    if type(pid) is not int or pid <= 0 or not birth_matches(birth, process_birth(pid)):
        return False
    result = subprocess.run(["ps", "-ww", "-p", str(pid), "-o", "command="], text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5)
    return result.returncode == 0 and result.stdout.strip().endswith(f"{SOURCE} run")


def supervisor_for(gateway):
    return ReceiverSupervisor(gateway, SOURCE, SOURCE_SHA256, receiver_running,
                              receiver_receipt, receiver_matches, process_birth)


def control(gateway: Gateway, command: str):
    with gateway.registry.lock("telegram-control"):
        supervisor = supervisor_for(gateway)
        if command in {"start", "ensure"}:
            if command == "ensure" and supervisor.status()["desired"] == "OFF":
                return
            if not (gateway.root / "telegram_token.txt").is_file():
                raise EventError("Telegram token file is missing")
            supervisor.start(automatic=command == "ensure")
            return
        if command == "status":
            running = receiver_running(gateway)
            receipt = receiver_receipt(gateway)
            exact = running and receiver_matches(receipt)
            print(json.dumps(dict(gateway.status(), running=running, receiver=receipt,
                                  receiver_verified=exact, expected_source_sha256=SOURCE_SHA256,
                                  source_loaded=exact and receipt.get("source_sha256") == SOURCE_SHA256,
                                  supervisor=supervisor.status()), ensure_ascii=False))
            return
        supervisor.stop()
        if receiver_running(gateway):
            receipt = receiver_receipt(gateway)
            if not receiver_matches(receipt):
                raise EventError("No exact receiver process receipt")
            try:
                os.kill(receipt["pid"], signal.SIGTERM)
            except ProcessLookupError:
                pass
            deadline = time.monotonic() + 55
            while time.monotonic() < deadline:
                if not receiver_running(gateway) and not birth_matches(receipt["birth"], process_birth(receipt["pid"])):
                    return
                time.sleep(0.1)
            raise EventError("Telegram receiver did not stop within the graceful timeout")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("run", "start", "stop", "status", "verify", "pair", "revoke", "receipt",
                                           "recover-report", "menu-status", "ensure", "supervise", "verify-attachments"))
    parser.add_argument("notice_id", nargs="?")
    options = parser.parse_args()
    if (options.command in {"receipt", "recover-report", "verify-attachments"}) != bool(options.notice_id):
        parser.error("receipt, recover-report and verify-attachments require a notice ID")
    os.umask(0o077)
    try:
        gateway = Gateway(ROOT)
        if options.command == "run":
            run(gateway)
        elif options.command == "supervise":
            supervisor_for(gateway).run()
        elif options.command in {"start", "stop", "status", "ensure"}:
            control(gateway, options.command)
        elif options.command == "receipt":
            print(json.dumps(gateway.receipt(options.notice_id), ensure_ascii=False))
        elif options.command == "recover-report":
            print(json.dumps(gateway.recover_report(options.notice_id), ensure_ascii=False))
        elif options.command in {"verify", "menu-status", "verify-attachments"}:
            api, metadata = check_bot(gateway)
            if options.command == "menu-status":
                metadata = register_menu(api, gateway, verify=True)
            elif options.command == "verify-attachments":
                metadata = gateway.verify_attachments(api, options.notice_id)
            print(json.dumps(metadata, ensure_ascii=False))
        else:
            if not sys.stdin.isatty() or not sys.stdout.isatty() or os.environ.get("CODEX_THREAD_ID"):
                raise EventError("Pairing and revocation require the Owner's local Terminal")
            if options.command == "pair":
                print("/start " + gateway.pair())
            else:
                gateway.revoke()
        return 0
    except (EventError, TelegramError, OSError, sqlite3.Error, ValueError, KeyError):
        print("Telegram gateway command failed. Check local setup, token permissions and connection.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
