"""Durable manifest-based Owner file intake for the Telegram gateway.

Mutations participate in the Gateway's existing write transaction. This module
never commits, downloads, publishes an inbox event, or removes a staged file.
"""

from __future__ import annotations

import json
from pathlib import PurePosixPath
import re
import unicodedata
from uuid import uuid4

ROUTE_FIELDS = ("project_id", "boss_id", "thread_id", "session_id", "generation")
BULLET = re.compile(r"^(?:[-*•]|\d+[.)])\s+")
PROJECT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
SHA256 = re.compile(r"[a-f0-9]{64}")
FILE_UNIQUE_ID = re.compile(r"[A-Za-z0-9_-]{1,512}")


class CollectionError(ValueError):
    """A safe failure to apply a collection operation."""


def _name_key(name):
    return unicodedata.normalize("NFC", unicodedata.normalize("NFC", name).casefold())


def _valid_filename(name, filename_allowed):
    if (not isinstance(name, str) or not name or name != name.strip()
            or name.startswith(".") or any(char in name for char in "/\\:")
            or any(unicodedata.category(char) in {"Cc", "Cf", "Cs"} for char in name)):
        return False
    return len(name.encode("utf-8")) <= 180 and bool(filename_allowed(name))


def parse_manifest(text, filename_allowed):
    """Recognize a pure list of plain filenames, retaining each authored name."""
    if not isinstance(text, str) or not text.strip() or len(text) > 4096:
        return None
    names = [BULLET.sub("", line.strip(), count=1) for line in text.splitlines() if line.strip()]
    if not names or not all(_valid_filename(name, filename_allowed) for name in names):
        return None
    if len({_name_key(name) for name in names}) != len(names):
        return None
    return names


def _owner(owner):
    keys = tuple(owner.get(key) for key in ("epoch", "user", "chat"))
    if (not isinstance(keys[0], str) or not keys[0]
            or type(keys[1]) is not int or keys[1] <= 0
            or type(keys[2]) is not int or keys[2] != keys[1]):
        raise CollectionError("Invalid paired Owner identity")
    return keys


def _route(record):
    route = {field: record.get(field) for field in ROUTE_FIELDS}
    if (any(not isinstance(route[key], str) or not route[key] for key in ROUTE_FIELDS[:-1])
            or not PROJECT_ID.fullmatch(route["project_id"])
            or type(route["generation"]) is not int or route["generation"] < 1):
        raise CollectionError("Invalid collection project ownership")
    return route


def _telegram_ids(update_id, message_id):
    if (type(update_id) is not int or not 0 <= update_id < 2 ** 63
            or type(message_id) is not int or not 0 < message_id < 2 ** 63):
        raise CollectionError("Invalid Telegram delivery identity")


def _pack(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


class FileCollections:
    """Use in a SQLite write transaction for each logical Gateway operation."""

    def __init__(self, db, filename_allowed):
        self.db = db
        self.filename_allowed = filename_allowed
        # Do not use executescript here. It commits the caller's transaction.
        for statement in (
            """CREATE TABLE IF NOT EXISTS file_collections (
                id TEXT PRIMARY KEY, epoch TEXT NOT NULL, owner_user INTEGER NOT NULL,
                owner_chat INTEGER NOT NULL, project TEXT NOT NULL, route TEXT NOT NULL,
                state TEXT NOT NULL, slots TEXT NOT NULL, declaration_text TEXT NOT NULL,
                declaration_update INTEGER NOT NULL, declaration_message INTEGER, event_id TEXT)""",
            """CREATE UNIQUE INDEX IF NOT EXISTS one_active_file_collection
                ON file_collections(epoch,owner_user,owner_chat,project)
                WHERE state IN ('OPEN','READY')""",
            """CREATE TABLE IF NOT EXISTS file_collection_declarations (
                epoch TEXT NOT NULL, owner_user INTEGER NOT NULL, owner_chat INTEGER NOT NULL,
                update_id INTEGER NOT NULL, collection_id TEXT NOT NULL,
                PRIMARY KEY(epoch,owner_user,owner_chat,update_id))""",
            """CREATE TABLE IF NOT EXISTS file_collection_uploads (
                epoch TEXT NOT NULL, owner_user INTEGER NOT NULL, owner_chat INTEGER NOT NULL,
                update_id INTEGER NOT NULL, collection_id TEXT, name_key TEXT NOT NULL,
                message_id INTEGER, file_unique_id TEXT, state TEXT NOT NULL, attachment TEXT,
                PRIMARY KEY(epoch,owner_user,owner_chat,update_id))""",
            """CREATE INDEX IF NOT EXISTS completed_file_collection_uploads
                ON file_collection_uploads(epoch,owner_user,owner_chat,name_key,file_unique_id)
                WHERE state='VERIFIED'""",
            """CREATE TABLE IF NOT EXISTS file_collection_challenges (
                epoch TEXT NOT NULL, owner_user INTEGER NOT NULL, owner_chat INTEGER NOT NULL,
                name_key TEXT NOT NULL, candidates TEXT NOT NULL, selected TEXT,
                PRIMARY KEY(epoch,owner_user,owner_chat,name_key))""",
        ):
            self.db.execute(statement)

    def _get(self, owner, collection_id):
        return self.db.execute("""
            SELECT * FROM file_collections WHERE epoch=? AND owner_user=? AND owner_chat=? AND id=?
        """, (*owner, collection_id)).fetchone()

    def _active(self, owner, project=None):
        return self.db.execute("""
            SELECT * FROM file_collections
            WHERE epoch=? AND owner_user=? AND owner_chat=? AND state IN ('OPEN','READY')
              AND (? IS NULL OR project=?) ORDER BY rowid
        """, (*owner, project, project)).fetchall()

    def _progress(self, row):
        slots = json.loads(row["slots"])
        missing = [slot["filename"] for slot in slots if "attachment" not in slot]
        return {
            "collection_id": row["id"], "project_id": row["project"], "status": row["state"],
            "received": len(slots) - len(missing), "total": len(slots), "missing": missing,
            "filenames": [slot["filename"] for slot in slots],
            "route": json.loads(row["route"]),
            "declaration_text": row["declaration_text"],
            "declaration_update_id": row["declaration_update"],
            "declaration_message_id": row["declaration_message"],
        }

    def _close(self, row, state):
        self.db.execute("UPDATE file_collections SET state=? WHERE id=?", (state, row["id"]))
        self.db.execute("""
            UPDATE file_collection_uploads SET state='RELEASED'
            WHERE collection_id=? AND state='RESERVED'
        """, (row["id"],))
        if state == "STALE":
            scope = (row["epoch"], row["owner_user"], row["owner_chat"])
            for slot in json.loads(row["slots"]):
                if "attachment" not in slot:
                    self._warn_name(scope, slot["key"], [])

    def _current(self, owner, projects):
        current = []
        for row in self._active(owner):
            record = projects.get(row["project"])
            if record and json.loads(row["route"]) == _route(record):
                current.append(row)
            else:
                self._close(row, "STALE")
        return current

    def declare(self, owner, record, names, *, declaration_text, declaration_update_id,
                declaration_message_id):
        scope, route = _owner(owner), _route(record)
        _telegram_ids(declaration_update_id, declaration_message_id)
        if (not isinstance(declaration_text, str) or not declaration_text.strip()
                or len(declaration_text) > 4096):
            raise CollectionError("Invalid manifest text")
        if not isinstance(names, (list, tuple)) or not names:
            raise CollectionError("The manifest must contain plain filenames")
        if not all(_valid_filename(name, self.filename_allowed) for name in names):
            raise CollectionError("The manifest must contain plain filenames")
        keys = [_name_key(name) for name in names]
        if len(set(keys)) != len(keys):
            raise CollectionError("The manifest contains equivalent filenames")

        replay = self.db.execute("""
            SELECT collection_id FROM file_collection_declarations
            WHERE epoch=? AND owner_user=? AND owner_chat=? AND update_id=?
        """, (*scope, declaration_update_id)).fetchone()
        if replay:
            result = self._progress(self._get(scope, replay["collection_id"]))
            return dict(result, status="REPLAY")

        existing = next(iter(self._active(scope, route["project_id"])), None)
        if existing and json.loads(existing["route"]) != route:
            self._close(existing, "STALE")
            existing = None
        if existing and existing["state"] == "READY":
            # The controller may already have written this immutable event even
            # if the Gateway's mark_enqueued transaction has yet to commit.
            self.db.execute("INSERT INTO file_collection_declarations VALUES(?,?,?,?,?)",
                            (*scope, declaration_update_id, existing["id"]))
            return self._progress(existing)

        collection_id = existing["id"] if existing else uuid4().hex
        old_slots = {slot["key"]: slot for slot in json.loads(existing["slots"])} if existing else {}
        for key in old_slots.keys() - set(keys):
            update = old_slots[key].get("update_id")
            if update is not None:
                self.db.execute("""
                    UPDATE file_collection_uploads SET state='RELEASED'
                    WHERE epoch=? AND owner_user=? AND owner_chat=? AND update_id=? AND state='RESERVED'
                """, (*scope, update))
        slots = [dict(old_slots.get(key, {}), key=key, filename=name) for name, key in zip(names, keys)]
        state = "READY" if all("attachment" in slot for slot in slots) else "OPEN"
        declaration = (declaration_text, declaration_update_id, declaration_message_id)
        if existing:
            self.db.execute("""
                UPDATE file_collections SET state=?,slots=?,declaration_text=?,
                    declaration_update=?,declaration_message=? WHERE id=?
            """, (state, _pack(slots), *declaration, collection_id))
        else:
            self.db.execute("""
                INSERT INTO file_collections
                    (id,epoch,owner_user,owner_chat,project,route,state,slots,
                     declaration_text,declaration_update,declaration_message)
                VALUES(?,?,?,?,?,?,?,?,?,?,?)
            """, (collection_id, *scope, route["project_id"], _pack(route), state, _pack(slots), *declaration))
        self.db.execute("INSERT INTO file_collection_declarations VALUES(?,?,?,?,?)",
                        (*scope, declaration_update_id, collection_id))
        for key in keys:
            self.db.execute("""
                DELETE FROM file_collection_challenges
                WHERE epoch=? AND owner_user=? AND owner_chat=? AND name_key=? AND candidates='[]'
            """, (*scope, key))
        return self._progress(self._get(scope, collection_id))

    def choose(self, owner, record):
        """Grant the latest explicit selection only for already-warned names."""
        scope, route = _owner(owner), _route(record)
        self.db.execute("""
            UPDATE file_collection_challenges SET selected=NULL
            WHERE epoch=? AND owner_user=? AND owner_chat=?
        """, scope)
        active = next(iter(self._active(scope, route["project_id"])), None)
        if not active or json.loads(active["route"]) != route:
            return 0
        challenges = self.db.execute("""
            SELECT name_key,candidates FROM file_collection_challenges
            WHERE epoch=? AND owner_user=? AND owner_chat=?
        """, scope).fetchall()
        count = 0
        for challenge in challenges:
            if [route["project_id"], active["id"]] in json.loads(challenge["candidates"]):
                self.db.execute("""
                    UPDATE file_collection_challenges SET selected=?
                    WHERE epoch=? AND owner_user=? AND owner_chat=? AND name_key=?
                """, (active["id"], *scope, challenge["name_key"]))
                count += 1
        return count

    def _remember(self, scope, update_id, message_id, key, unique_id, state, collection_id=None):
        self.db.execute("""
            INSERT INTO file_collection_uploads
                (epoch,owner_user,owner_chat,update_id,collection_id,name_key,message_id,file_unique_id,state)
            VALUES(?,?,?,?,?,?,?,?,?)
        """, (*scope, update_id, collection_id, key, message_id, unique_id, state))

    def _selection(self, scope, key, candidates, *, force_choice=False):
        """Return row ID, or require a new explicit selection when scope changes."""
        saved = self.db.execute("""
            SELECT candidates,selected FROM file_collection_challenges
            WHERE epoch=? AND owner_user=? AND owner_chat=? AND name_key=?
        """, (*scope, key)).fetchone()
        if not candidates:
            if saved and saved["candidates"] != "[]":
                self._clear_selection(scope, key)
            return None
        if len(candidates) == 1 and not saved and not force_choice:
            return candidates[0][1]
        encoded = _pack(candidates)
        if saved and saved["candidates"] == encoded and saved["selected"]:
            self._clear_selection(scope, key)
            return saved["selected"]
        self._warn_name(scope, key, candidates)
        return None

    def _warn_name(self, scope, key, candidates):
        self.db.execute("""
            INSERT INTO file_collection_challenges VALUES(?,?,?,?,?,NULL)
            ON CONFLICT(epoch,owner_user,owner_chat,name_key)
            DO UPDATE SET candidates=excluded.candidates,selected=NULL
        """, (*scope, key, _pack(candidates)))

    def _clear_selection(self, scope, key):
        self.db.execute("""
            DELETE FROM file_collection_challenges
            WHERE epoch=? AND owner_user=? AND owner_chat=? AND name_key=?
        """, (*scope, key))

    def route_and_reserve(self, owner, projects, filename, update_id, message_id, *, file_unique_id=None):
        scope = _owner(owner)
        _telegram_ids(update_id, message_id)
        previous = self.db.execute("""
            SELECT 1 FROM file_collection_uploads
            WHERE epoch=? AND owner_user=? AND owner_chat=? AND update_id=?
        """, (*scope, update_id)).fetchone()
        if previous:
            return {"status": "REPLAY"}
        rows = self._current(scope, projects)
        valid = _valid_filename(filename, self.filename_allowed)
        key = _name_key(filename) if valid else ""
        if not isinstance(file_unique_id, str) or not FILE_UNIQUE_ID.fullmatch(file_unique_id):
            file_unique_id = None
        matches = {}
        for row in rows:
            slots = json.loads(row["slots"])
            for slot in slots:
                if slot["key"] == key:
                    matches[row["id"]] = (row, slots, slot)
                    break
        candidates = sorted([row["project"], row["id"]] for row, _, _ in matches.values())
        completed = file_unique_id and key and self.db.execute("""
            SELECT 1 FROM file_collection_uploads AS upload
            JOIN file_collections AS collection ON collection.id=upload.collection_id
            WHERE upload.epoch=? AND upload.owner_user=? AND upload.owner_chat=?
              AND upload.name_key=? AND upload.file_unique_id=? AND upload.state='VERIFIED'
              AND collection.state='ENQUEUED'
        """, (*scope, key, file_unique_id)).fetchone()
        stale_name = not candidates and key and self.db.execute("""
            SELECT 1 FROM file_collection_challenges
            WHERE epoch=? AND owner_user=? AND owner_chat=? AND name_key=? AND candidates='[]'
        """, (*scope, key)).fetchone()
        chosen = self._selection(scope, key, candidates, force_choice=bool(completed)) if key else None
        if candidates and chosen is None:
            self._remember(scope, update_id, message_id, key, file_unique_id, "CHOOSE_PROJECT")
            return {"status": "CHOOSE_PROJECT", "projects": [project for project, _ in candidates]}
        if not candidates:
            if completed:
                status = "REPLAY"
            elif stale_name:
                status = "STALE"
            elif rows:
                status = "UNEXPECTED"
            else:
                return {"status": "NONE"}
            self._remember(scope, update_id, message_id, key, file_unique_id, status)
            return {"status": status}

        row, slots, slot = matches[chosen]
        if "attachment" in slot:
            status = "ALREADY_RECEIVED"
        elif "update_id" in slot:
            status = "BUSY"
        else:
            status = "RESERVED"
            slot["update_id"] = update_id
            self.db.execute("UPDATE file_collections SET slots=? WHERE id=?", (_pack(slots), chosen))
        self._remember(scope, update_id, message_id, key, file_unique_id, status, chosen)
        return {"status": status, "collection_id": chosen, "project_id": row["project"],
                "filename": slot["filename"]}

    def _reservation(self, scope, record, collection_id, update_id):
        row = self._get(scope, collection_id)
        if not row or row["state"] != "OPEN" or json.loads(row["route"]) != _route(record):
            return None
        upload = self.db.execute("""
            SELECT * FROM file_collection_uploads
            WHERE epoch=? AND owner_user=? AND owner_chat=? AND update_id=?
              AND collection_id=? AND state='RESERVED'
        """, (*scope, update_id, collection_id)).fetchone()
        if not upload:
            return None
        slots = json.loads(row["slots"])
        slot = next((slot for slot in slots if slot.get("update_id") == update_id
                     and slot["key"] == upload["name_key"]), None)
        return (row, upload, slots, slot) if slot is not None else None

    def is_reserved(self, owner, record, collection_id, update_id):
        return self._reservation(_owner(owner), record, collection_id, update_id) is not None

    def finish(self, owner, record, collection_id, update_id, attachment, *, caption=None):
        scope = _owner(owner)
        reservation = self._reservation(scope, record, collection_id, update_id)
        if not reservation:
            return None
        row, upload, slots, slot = reservation
        if not isinstance(attachment, dict):
            raise CollectionError("Invalid verified attachment")
        filename = attachment.get("filename")
        if (not _valid_filename(filename, self.filename_allowed)
                or _name_key(filename) != slot["key"]):
            raise CollectionError("Verified file does not match the reserved filename")
        path = PurePosixPath("PROJECTS", row["project"], "events", "telegram-incoming", f"tg-{update_id}", filename)
        if (attachment.get("relative_path") != path.as_posix()
                or type(attachment.get("bytes")) is not int or attachment["bytes"] <= 0
                or not isinstance(attachment.get("sha256"), str) or not SHA256.fullmatch(attachment["sha256"])
                or not isinstance(attachment.get("content_type"), str) or not attachment["content_type"]):
            raise CollectionError("Invalid verified attachment")
        if caption is not None and (not isinstance(caption, str) or len(caption) > 4096):
            raise CollectionError("Invalid file caption")
        fields = ("filename", "bytes", "sha256", "content_type", "relative_path")
        accepted = {key: attachment[key] for key in fields}
        accepted.update(update_id=update_id, telegram_message_id=upload["message_id"])
        if caption:
            accepted["caption"] = caption
        slot.pop("update_id")
        slot["attachment"] = accepted
        state = "READY" if all("attachment" in item for item in slots) else "OPEN"
        self.db.execute("UPDATE file_collections SET slots=?,state=? WHERE id=?",
                        (_pack(slots), state, collection_id))
        self.db.execute("""
            UPDATE file_collection_uploads SET state='VERIFIED',attachment=?
            WHERE epoch=? AND owner_user=? AND owner_chat=? AND update_id=?
        """, (_pack(accepted), *scope, update_id))
        return self._progress(self._get(scope, collection_id))

    def release(self, owner, record, collection_id, update_id):
        scope = _owner(owner)
        reservation = self._reservation(scope, record, collection_id, update_id)
        if not reservation:
            return False
        _, _, slots, slot = reservation
        slot.pop("update_id")
        self.db.execute("UPDATE file_collections SET slots=? WHERE id=?", (_pack(slots), collection_id))
        self.db.execute("""
            UPDATE file_collection_uploads SET state='RELEASED'
            WHERE epoch=? AND owner_user=? AND owner_chat=? AND update_id=?
        """, (*scope, update_id))
        return True

    def ready(self, owner, projects):
        completed = []
        for row in self._current(_owner(owner), projects):
            if row["state"] == "READY":
                progress = self._progress(row)
                progress["attachments"] = [slot["attachment"] for slot in json.loads(row["slots"])]
                completed.append(progress)
        return completed

    def mark_enqueued(self, owner, record, collection_id, event_id):
        row = self._get(_owner(owner), collection_id)
        if not row or json.loads(row["route"]) != _route(record) or not isinstance(event_id, str) or not event_id:
            return False
        if row["state"] == "ENQUEUED":
            return row["event_id"] == event_id
        if row["state"] != "READY":
            return False
        return self.db.execute("UPDATE file_collections SET state='ENQUEUED',event_id=? WHERE id=? AND state='READY'",
                               (event_id, collection_id)).rowcount == 1

    def cancel(self, owner, record):
        scope, route = _owner(owner), _route(record)
        row = next(iter(self._active(scope, route["project_id"])), None)
        if not row:
            return None
        closure = "STALE" if json.loads(row["route"]) != route else "CANCELLED" if row["state"] == "OPEN" else None
        if closure:
            self._close(row, closure)
        return self._progress(self._get(scope, row["id"]))

    def status(self, owner, projects):
        return [self._progress(row) for row in self._current(_owner(owner), projects)]

    def revoke(self, owner):
        scope = _owner(owner)
        for row in self._active(scope):
            self._close(row, "REVOKED")
        self.db.execute("""
            DELETE FROM file_collection_challenges WHERE epoch=? AND owner_user=? AND owner_chat=?
        """, scope)
