"""Durable V4 arbitration between the Owner inbox and native BOSS turns.

The module deliberately has no service lifecycle.  ``wake_tick`` is a bounded
operation intended to be called by the Gateway from a dedicated thread.  The
manual ``arm_native`` and ``receive_native`` entry points remain usable when
the wake policy is absent.

Re-entry contract
=================

An Owner event is injected at most once.  Before calling ``CodexNative.queue``
a deterministic UUID5 client message ID, payload hash, causal baseline, and an
``ATTEMPTING`` candidate are written atomically.  A receipt advances the
candidate to ``ISSUED``.  A failed or interrupted submission advances it to
``UNKNOWN`` and is never retried automatically.  The candidate remains the
project's only outstanding candidate until the original Owner event is
acknowledged.  ``native-receive`` reconciles only a new turn whose
``userMessage.clientId`` and content SHA both match that candidate.  It
delivers the event record but never acknowledges it; ``boss ack`` remains the
BOSS action gate.

Automatic publication is disabled without ``runtime/boss/native-wake-policy
.json``.  Trial scope is the policy's explicit project allowlist.  Enabled
scope is the current owner registry, but automatic publication additionally
requires a written Owner authorization object.  Native execution additionally
requires an exact, live attestation obtained from ``CodexNative.arm`` in the
bound native thread, or exact presence auto-discovery from the official loaded
thread route.  The receipt is installed through ``CodexNative.live`` before any
``thread`` read.  Queueing rechecks that exact route immediately before
submission and requires the latest turn to be completed.  Slow app-server and
presence probes run outside the exclusive project lock; the lock is held only
for authority rechecks and durable candidate reservation, then released during
the queue call while the ACTIVE_WAIT lease and persisted candidate fence remain.

The optional ``owner_events_after`` policy value is numeric finite Unix epoch
seconds.  It affects only automatic native queue eligibility; ordinary inbox
and ACTIVE_WAIT fallback continue to expose old pending Owner events.

Idle visibility is approximate.  A live process ancestry receipt, a terminal
turn status, and turn age are useful evidence, but neither history nor process
ancestry can prove that a native agent is semantically idle.  The safe
fallback is the durable single candidate: never race a tool delivery against
an injected native turn and never retry an ambiguous queue call.  Read-only
relay observation does not take the ACTIVE_WAIT lease; only the native queue
reservation does.
"""

from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import stat
import time
from typing import Any, Iterable, Iterator
import uuid

from devroom_boss import (
    BossRegistry,
    NOTICE_TEXT_LIMIT,
    OWNER_EVENTS,
    event_id,
    identifier,
    safe_text,
    thread_identity,
)
from devroom_events import EventError, ListenerLease, _atomic_write_json, _read_json


SCHEMA_VERSION = 1
POLICY_PATH = Path("runtime/boss/native-wake-policy.json")
STATE_PATH = Path("runtime/boss/native-wake.json")
NATIVE_MODULE = "devroom_native_codex"
PRESENCE_MODULE = "devroom_native_presence"
OWNER_FIELDS = ("project_id", "boss_id", "thread_id", "session_id", "generation")
OWNER_SCOPE_FIELDS = ("boss_id", "thread_id", "session_id", "generation")
VISIBLE_PHASES = {
    "commentary": "BOSS_MESSAGE",
    "final": "BOSS_FINAL",
    "final_answer": "BOSS_FINAL",
}
FILES_READY_DELIMITER = "\n\n--- DEVROOM FILES_READY {event_id} ---\n"
IDLE_VISIBILITY = {
    "kind": "approximate",
    "limitation": (
        "Process liveness, terminal turn status, and turn age do not prove that "
        "the native agent is semantically idle."
    ),
    "safe_fallback": (
        "Use one durable candidate per project and leave ambiguous submission "
        "outcomes fenced for explicit native-receive reconciliation."
    ),
}
HISTORY_TURN_LIMIT = 256
HISTORY_ITEM_LIMIT = 1024
HISTORY_PAGE_LIMIT = 8
# Throttle costly discovery of unloaded workspaces. A new binding or pending
# Owner message always bypasses this in-memory performance hint.
_unloaded_until: dict[tuple[str, str, str, int], float] = {}
NATIVE_DEDUP_WINDOW_SECONDS = 5
NATIVE_CLIENT_NAMESPACE = uuid.UUID("52c49820-18e5-5ec8-a84d-6ed4cd3d8d87")


class NativeWakeError(RuntimeError):
    """Expected native wake failure with a safe public message."""


class NativeWakePolicyError(NativeWakeError):
    """The wake policy is malformed or unsafe to use."""


class NativeWakeStopped(NativeWakeError):
    """The Gateway stopped the bounded wake pass."""


def _root(root: str | Path) -> Path:
    value = Path(root).resolve(strict=False)
    return value


def _now() -> float:
    return time.time()


def _stop_requested(
    stop: Any | None = None, deadline: float | None = None
) -> bool:
    if deadline is not None and time.monotonic() >= deadline:
        return True
    if stop is None:
        return False
    if callable(stop):
        try:
            return bool(stop())
        except Exception:
            return True
    is_set = getattr(stop, "is_set", None)
    if callable(is_set):
        try:
            return bool(is_set())
        except Exception:
            return True
    return bool(stop)


def _raise_if_stopped(
    stop: Any | None = None, deadline: float | None = None
) -> None:
    if _stop_requested(stop, deadline):
        raise NativeWakeStopped("Native wake pass stopped")


def _timestamp(value: float | None = None) -> str:
    return time.strftime(
        "%Y-%m-%dT%H:%M:%SZ", time.gmtime(_now() if value is None else value)
    )


def _turn_age_seconds(turn: dict[str, Any]) -> int | float | None:
    for field in ("updatedAt", "completedAt", "createdAt", "timestamp"):
        value = turn.get(field)
        observed: float | None = None
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            observed = float(value)
            if observed > 10_000_000_000:
                observed /= 1000
        elif isinstance(value, str):
            try:
                observed = datetime.fromisoformat(
                    value.replace("Z", "+00:00")
                ).timestamp()
            except ValueError:
                observed = None
        if observed is not None:
            return max(0, round(_now() - observed, 3))
    return None


def _idle_visibility(
    turns: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    latest = turns[0] if turns else {}
    value = dict(IDLE_VISIBILITY)
    value["latest_turn_status"] = latest.get("status") if latest else None
    value["latest_turn_age_seconds"] = (
        _turn_age_seconds(latest) if latest else None
    )
    return value


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _bounded_tail(values: Iterable[str], limit: int) -> list[str]:
    return list(dict.fromkeys(str(value) for value in values if value))[-limit:]


def owner_equal(left: dict[str, Any], right: dict[str, Any]) -> bool:
    """Return whether two records pin the exact same project BOSS owner."""

    return all(
        left.get(field) is not None and left.get(field) == right.get(field)
        for field in OWNER_FIELDS
    )


def owner_compatible(left: dict[str, Any], right: dict[str, Any]) -> bool:
    """Permit the legacy Owner-message shape while rejecting mismatches."""

    if left.get("project_id") != right.get("project_id"):
        return False
    for field in ("boss_id", "thread_id", "session_id", "generation"):
        expected = left.get(field)
        observed = right.get(field)
        if expected is not None and observed is not None and expected != observed:
            return False
    return True


def native_client_message_id(route: str, pending_event_id: str) -> str:
    return str(
        uuid.uuid5(
            NATIVE_CLIENT_NAMESPACE,
            f"{route}\0{pending_event_id}",
        )
    )


def _latest_turn(turns: list[dict[str, Any]]) -> dict[str, Any] | None:
    return turns[0] if turns else None


def _latest_turn_completed(turns: list[dict[str, Any]]) -> bool:
    latest = _latest_turn(turns)
    return isinstance(latest, dict) and latest.get("status") == "completed"


def _binding_for_thread(
    registry: BossRegistry, thread_id: str | None
) -> dict[str, Any] | None:
    observed = thread_id or thread_identity(registry.root)
    if not observed:
        raise NativeWakeError("An exact native BOSS thread is required")
    return registry.binding(observed)


def _legacy_non_action(event: dict[str, Any]) -> bool:
    delivery = event.get("delivery") or {}
    if delivery.get("state") in {"acknowledged", "retired"}:
        return True
    if delivery.get("non_action") is True:
        return True
    if any(
        event.get(field) == 387
        for field in ("legacy_v3_event", "legacy_v3_event_id", "v3_event_id")
    ):
        return True
    return event.get("event_id") == "387"


def _load_state(root: Path) -> dict[str, Any]:
    value = _read_json(
        root / STATE_PATH, {"schema_version": SCHEMA_VERSION, "projects": {}}
    )
    if value.get("schema_version") != SCHEMA_VERSION:
        raise NativeWakeError("Unsupported native wake state schema")
    if not isinstance(value.get("projects"), dict):
        raise NativeWakeError("Native wake state projects must be an object")
    return value


def _project_state(root: Path, project: str) -> dict[str, Any]:
    state = _load_state(root)
    value = state["projects"].get(project)
    if value is None:
        return {
            "schema_version": SCHEMA_VERSION,
            "project_id": project,
            "attestation": None,
            "history": {
                "initialized_at": None,
                "cutoff_turn_id": None,
                "seen_turn_ids": [],
                "seen_item_keys": [],
            },
            "candidate": None,
        }
    if not isinstance(value, dict):
        raise NativeWakeError("Native project state must be an object")
    candidate = value.get("candidate")
    if isinstance(candidate, dict):
        candidate.pop("payload", None)
    return value


def _save_project_state(root: Path, project: str, value: dict[str, Any]) -> None:
    registry = BossRegistry(root)
    with registry.lock("native-wake-state"):
        state = _load_state(root)
        projects = state["projects"]
        projects[project] = value
        _atomic_write_json(root / STATE_PATH, state)


def _persist_candidate_if_owner(
    root: Path,
    registry: BossRegistry,
    record: dict[str, Any],
    candidate: dict[str, Any],
) -> bool:
    project = record["project_id"]
    try:
        with _project_lock(registry, project):
            current = registry.snapshot().get(project)
            if current is None or not owner_equal(current, record):
                return False
            state = _project_state(root, project)
            state["candidate"] = candidate
            _save_project_state(root, project, state)
            return True
    except (NativeWakeError, EventError):
        return False


@contextlib.contextmanager
def _project_lock(
    registry: BossRegistry, project: str
) -> Iterator[None]:
    try:
        with registry.lock(
            f"project-{project}", exclusive=True, nonblocking=True
        ):
            yield
    except EventError as exc:
        raise NativeWakeError("Project has an active BOSS operation") from exc


def read_policy(root: str | Path) -> dict[str, Any] | None:
    """Read and validate the opt-in wake policy without changing state."""

    room = _root(root)
    path = room / POLICY_PATH
    try:
        details = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise NativeWakePolicyError("Unable to inspect native wake policy") from exc
    if not stat.S_ISREG(details.st_mode) or path.is_symlink():
        raise NativeWakePolicyError("Native wake policy must be a regular file")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise NativeWakePolicyError("Native wake policy is not valid JSON") from exc
    if not isinstance(value, dict) or value.get("schema_version") != 1:
        raise NativeWakePolicyError("Native wake policy schema_version must be 1")
    mode = value.get("mode")
    if mode not in {"trial", "enabled"}:
        raise NativeWakePolicyError("Native wake mode must be trial or enabled")

    project_ids: list[str] | None = None
    automatic_publication = True
    authorization: dict[str, Any] | None = None
    owner_events_after = value.get("owner_events_after")
    if owner_events_after is not None:
        if isinstance(owner_events_after, bool) or not isinstance(
            owner_events_after, (int, float)
        ):
            raise NativeWakePolicyError(
                "owner_events_after must be finite Unix epoch seconds"
            )
        try:
            owner_events_after = float(owner_events_after)
        except (OverflowError, ValueError):
            raise NativeWakePolicyError(
                "owner_events_after must be finite Unix epoch seconds"
            ) from None
        if not math.isfinite(owner_events_after) or owner_events_after < 0:
            raise NativeWakePolicyError(
                "owner_events_after must be finite Unix epoch seconds"
            )
        # Numeric finite Unix epoch seconds are the sole supported cutoff form.
    if mode == "trial":
        raw_projects = value.get("project_ids")
        if not isinstance(raw_projects, list) or not raw_projects:
            raise NativeWakePolicyError(
                "Trial mode requires an explicit project_ids list"
            )
        try:
            project_ids = list(dict.fromkeys(identifier(item) for item in raw_projects))
        except (EventError, TypeError) as exc:
            raise NativeWakePolicyError("Trial project_ids are invalid") from exc
    else:
        raw_authorization = value.get("owner_authorization")
        if isinstance(raw_authorization, dict):
            authorized_by = raw_authorization.get("authorized_by")
            scope = raw_authorization.get("scope")
            scoped = (
                scope is None
                or scope == "automatic_publication"
                or (
                    isinstance(scope, list)
                    and "automatic_publication" in scope
                )
            )
            automatic_publication = bool(
                raw_authorization.get("written") is True
                and isinstance(authorized_by, str)
                and authorized_by.strip()
                and scoped
            )
            authorization = dict(raw_authorization)
        elif isinstance(raw_authorization, str) and raw_authorization.strip():
            automatic_publication = True
            authorization = {
                "written": True,
                "authorization": raw_authorization,
                "scope": "automatic_publication",
            }
        elif value.get("automatic_publication_authorized_by_owner") is True:
            automatic_publication = True
            authorization = {
                "written": True,
                "authorized_by": "owner",
                "scope": "automatic_publication",
            }
        else:
            automatic_publication = False

    return {
        "schema_version": 1,
        "mode": mode,
        "project_ids": project_ids,
        "automatic_publication": automatic_publication,
        "owner_authorization": authorization,
        "owner_events_after": owner_events_after,
    }


@contextlib.contextmanager
def native_session(
    root: Path, native: Any | None = None
) -> Iterator[Any]:
    if native is not None:
        yield native
        return
    try:
        module = __import__(NATIVE_MODULE, fromlist=["CodexNative"])
        factory = getattr(module, "CodexNative")
    except (ImportError, AttributeError) as exc:
        raise NativeWakeError(
            f"External native transport {NATIVE_MODULE} is unavailable"
        ) from exc
    try:
        with factory(root) as client:
            yield client
    except NativeWakeError:
        raise
    except Exception as exc:
        raise NativeWakeError("Native transport operation failed") from exc


def _presence(presence: Any | None = None) -> Any:
    if presence is not None:
        return presence
    try:
        return __import__(PRESENCE_MODULE, fromlist=["loaded_thread", "discover_loaded"])
    except ImportError as exc:
        raise NativeWakeError("Native presence verifier is unavailable") from exc


def _loaded_thread(
    root: Path,
    presence: Any,
    receipt: dict[str, Any],
    meta: dict[str, Any],
) -> bool:
    try:
        return presence.loaded_thread(root, receipt, meta) is True
    except Exception:
        return False


def _discover_loaded(
    root: Path, presence: Any, thread_id: str
) -> dict[str, Any] | None:
    try:
        receipt = presence.discover_loaded(root, thread_id)
    except Exception:
        return None
    if not isinstance(receipt, dict) or receipt.get("thread_id") != thread_id:
        return None
    return receipt


def _validate_meta(meta: Any, thread_id: str) -> dict[str, Any]:
    if not isinstance(meta, dict):
        raise NativeWakeError("Native thread metadata must be an object")
    observed = meta.get("thread_id") or meta.get("threadId") or meta.get("id")
    if observed is not None and observed != thread_id:
        raise NativeWakeError("Native history belongs to a different thread")
    return meta


def _history(
    native: Any, thread_id: str, *, cursor: str | None = None
) -> tuple[dict[str, Any], list[dict[str, Any]], str | None]:
    try:
        result = native.thread(thread_id, limit=8, cursor=cursor)
    except Exception as exc:
        if "response bound" not in str(exc):
            raise NativeWakeError("Native history read failed") from exc
        try:
            result = native.thread(thread_id, limit=1, cursor=cursor)
        except Exception as retry_error:
            raise NativeWakeError("Native turn exceeds the bounded observer or is unavailable") from retry_error
    if not isinstance(result, tuple) or len(result) != 3:
        raise NativeWakeError("Native thread history has an invalid response")
    meta, turns, next_cursor = result
    meta = _validate_meta(meta, thread_id)
    if not isinstance(turns, list):
        raise NativeWakeError("Native thread history turns must be a list")
    clean = [turn for turn in turns if isinstance(turn, dict)]
    if len(clean) != len(turns):
        raise NativeWakeError("Native thread history contains invalid turns")
    if next_cursor is not None and not isinstance(next_cursor, str):
        raise NativeWakeError("Native history cursor must be text or null")
    return meta, clean, next_cursor


def _read_history_window(
    native: Any,
    thread_id: str,
    *,
    anchor_turn_id: str | None,
    stop: Any | None = None,
    deadline: float | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]], str | None]:
    """Read newest-first pages until the persisted anchor is included."""

    pages: list[list[dict[str, Any]]] = []
    cursors: set[str] = set()
    cursor: str | None = None
    meta: dict[str, Any] = {}
    next_cursor: str | None = None
    anchor_seen = anchor_turn_id is None
    for _ in range(HISTORY_PAGE_LIMIT):
        _raise_if_stopped(stop, deadline)
        meta, turns, next_cursor = _history(native, thread_id, cursor=cursor)
        pages.append(turns)
        if anchor_turn_id is not None and any(
            _turn_id(turn, index) == anchor_turn_id
            for index, turn in enumerate(turns)
        ):
            anchor_seen = True
            break
        if not turns or next_cursor is None:
            break
        if next_cursor in cursors:
            raise NativeWakeError("Native history cursor repeated")
        cursors.add(next_cursor)
        cursor = next_cursor
    if not anchor_seen:
        raise NativeWakeError(
            "Native history anchor is beyond the bounded read; refusing to advance"
        )
    combined: list[dict[str, Any]] = []
    seen: set[str] = set()
    for page in pages:
        for index, turn in enumerate(page):
            ident = _turn_id(turn, index)
            if ident in seen:
                continue
            seen.add(ident)
            combined.append(turn)
    return meta, combined, next_cursor


def _items(turn: dict[str, Any]) -> list[dict[str, Any]]:
    items = turn.get("items") or []
    if not isinstance(items, list):
        return []
    return [item for item in items if isinstance(item, dict)]


def _text_content(item: dict[str, Any]) -> str:
    content = item.get("content")
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        text = item.get("text")
        return text if isinstance(text, str) else ""
    values: list[str] = []
    for part in content:
        if (
            isinstance(part, dict)
            and part.get("type") in {"text", "input_text", "output_text"}
            and isinstance(part.get("text"), str)
        ):
            values.append(part["text"])
    joined = "".join(values)
    if joined:
        return joined
    text = item.get("text")
    return text if isinstance(text, str) else ""


def _turn_id(turn: dict[str, Any], index: int) -> str:
    value = turn.get("id") or turn.get("turn_id")
    if isinstance(value, str) and value:
        return value
    return "turn-" + hashlib.sha256(
        _canonical_json({"index": index, "status": turn.get("status")})
    ).hexdigest()[:24]


def _item_key(
    turn: dict[str, Any], item: dict[str, Any], turn_index: int, item_index: int
) -> str:
    ident = _turn_id(turn, turn_index)
    observed = item.get("id") or item.get("item_id")
    if isinstance(observed, str) and observed:
        suffix = observed
    else:
        suffix = hashlib.sha256(
            _canonical_json(
                {
                    "type": item.get("type"),
                    "phase": item.get("phase"),
                    "content": _text_content(item) if item.get("type") in {"agentMessage", "userMessage"} else "",
                    "index": item_index,
                }
            )
        ).hexdigest()[:24]
    return f"{ident[:80]}:{suffix[:160]}"


def _history_keys(
    turns: list[dict[str, Any]],
) -> tuple[list[str], list[str], dict[str, list[tuple[str, dict[str, Any]]]]]:
    turn_ids: list[str] = []
    item_keys: list[str] = []
    indexed: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for turn_index, turn in enumerate(turns):
        current_turn = _turn_id(turn, turn_index)
        turn_ids.append(current_turn)
        values: list[tuple[str, dict[str, Any]]] = []
        for item_index, item in enumerate(_items(turn)):
            key = _item_key(turn, item, turn_index, item_index)
            item_keys.append(key)
            values.append((key, item))
        indexed[current_turn] = values
    return turn_ids, item_keys, indexed


def _mark_initial_history(
    project_state: dict[str, Any], turns: list[dict[str, Any]]
) -> bool:
    history = project_state.setdefault(
        "history",
        {
            "initialized_at": None,
            "cutoff_turn_id": None,
            "seen_turn_ids": [],
            "seen_item_keys": [],
        },
    )
    if history.get("initialized_at") is not None:
        return False
    turn_ids, item_keys, _ = _history_keys(turns)
    # Do not consume a streaming public item at the startup cutoff.
    unfinished = {
        _item_key(turn, item, ti, ii)
        for ti, turn in enumerate(turns)
        for ii, item in enumerate(_items(turn))
        if item.get("type") == "agentMessage" and item.get("status", "completed") != "completed"
    }
    item_keys = [key for key in item_keys if key not in unfinished]
    history.update(
        {
            "initialized_at": _timestamp(),
            "cutoff_turn_id": turn_ids[0] if turn_ids else None,
            "cutoff_item_key": item_keys[0] if item_keys else None,
            "anchor_turn_id": turn_ids[0] if turn_ids else None,
            "anchor_item_key": item_keys[0] if item_keys else None,
            "seen_turn_ids": _bounded_tail(turn_ids, HISTORY_TURN_LIMIT),
            "seen_item_keys": _bounded_tail(item_keys, HISTORY_ITEM_LIMIT),
        }
    )
    return True


def _prepare_history_route(
    project_state: dict[str, Any], record: dict[str, Any]
) -> None:
    history = project_state.setdefault("history", {})
    thread_id = record["thread_id"]
    previous = history.get("thread_id")
    if previous is not None and previous != thread_id:
        project_state["history"] = {
            "thread_id": thread_id,
            "initialized_at": None,
            "cutoff_turn_id": None,
            "anchor_turn_id": None,
            "seen_turn_ids": [],
            "seen_item_keys": [],
        }
        return
    history["thread_id"] = thread_id


def _remember_history(
    project_state: dict[str, Any],
    turns: list[dict[str, Any]],
    *,
    seen_item_keys: list[str] | None = None,
) -> None:
    history = project_state.setdefault("history", {})
    turn_ids, item_keys, _ = _history_keys(turns)
    first_item_by_turn: dict[str, str] = {}
    for turn_index, turn in enumerate(turns):
        ident = _turn_id(turn, turn_index)
        for item_index, item in enumerate(_items(turn)):
            first_item_by_turn[ident] = _item_key(
                turn, item, turn_index, item_index
            )
            break
    history["seen_turn_ids"] = _bounded_tail(
        [*(history.get("seen_turn_ids") or []), *turn_ids], HISTORY_TURN_LIMIT
    )
    if seen_item_keys is None:
        history["seen_item_keys"] = _bounded_tail(
            [*(history.get("seen_item_keys") or []), *item_keys],
            HISTORY_ITEM_LIMIT,
        )
    else:
        history["seen_item_keys"] = _bounded_tail(
            seen_item_keys, HISTORY_ITEM_LIMIT
        )
    if turn_ids:
        history["anchor_turn_id"] = turn_ids[0]
        history["anchor_item_key"] = first_item_by_turn.get(turn_ids[0])
    history["last_read_at"] = _timestamp()


def _candidate_baseline(turns: list[dict[str, Any]]) -> dict[str, Any]:
    turn_ids, item_keys, _ = _history_keys(turns)
    return {
        "baseline_turn_id": turn_ids[0] if turn_ids else None,
        "baseline_item_key": item_keys[0] if item_keys else None,
        "baseline_turn_ids": _bounded_tail(turn_ids, HISTORY_TURN_LIMIT),
        "baseline_item_keys": _bounded_tail(item_keys, HISTORY_ITEM_LIMIT),
    }


def _parse_timestamp(value: Any) -> float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        observed = float(value)
        return observed / 1000 if observed > 10_000_000_000 else observed
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _turn_timestamp(turn: dict[str, Any]) -> float | None:
    for field in ("completedAt", "updatedAt", "createdAt", "timestamp"):
        value = _parse_timestamp(turn.get(field))
        if value is not None:
            return value
    return None


def _same_binding(left: dict[str, Any], right: dict[str, Any]) -> bool:
    return all(
        left.get(field) is not None and left.get(field) == right.get(field)
        for field in OWNER_SCOPE_FIELDS
    )


def _existing_visible_notices(
    registry: BossRegistry,
    record: dict[str, Any],
    *,
    turn_id: str,
    item_key: str,
    turn_timestamp: float | None,
) -> dict[str, set[str]]:
    values = {"BOSS_MESSAGE": set(), "BOSS_FINAL": set()}
    for path in registry.notices(record["project_id"]).glob("*.json"):
        notice = _read_json(path, {})
        category = notice.get("type")
        if (
            category not in values
            or notice.get("question")
            or notice.get("attachments")
            or not _same_binding(record, notice)
        ):
            continue
        origin = notice.get("native_origin")
        if isinstance(origin, dict):
            if origin.get("turn_id") != turn_id or origin.get("item_key") != item_key:
                continue
        else:
            observed = _parse_timestamp(notice.get("timestamp"))
            if (
                turn_timestamp is None
                or observed is None
                or abs(observed - turn_timestamp) > NATIVE_DEDUP_WINDOW_SECONDS
            ):
                continue
        for field in ("body", "summary"):
            text = notice.get(field)
            if isinstance(text, str) and text:
                values[category].add(text)
    return values


def _split_notice_text(text: str) -> list[str]:
    if not isinstance(text, str) or not text.strip():
        return []
    limit = NOTICE_TEXT_LIMIT - 1024
    return [text[index:index + limit] for index in range(0, len(text), limit)]


def publish_visible_message(
    registry: BossRegistry,
    record: dict[str, Any],
    *,
    phase: str,
    turn_id: str,
    item_key: str,
    text: str,
    turn_timestamp: float | None = None,
) -> list[str]:
    """Publish one completed visible agent message with canonical deduplication."""

    category = VISIBLE_PHASES.get(phase)
    if category is None:
        return []
    from devroom_telegram import safe_owner_text

    text = safe_owner_text(text)
    try:
        safe_text(text, max(len(text), NOTICE_TEXT_LIMIT), preserve=True)
    except EventError:
        return []
    chunks = _split_notice_text(text)
    if not chunks:
        return []
    project = record["project_id"]
    existing = _existing_visible_notices(
        registry,
        record,
        turn_id=turn_id,
        item_key=item_key,
        turn_timestamp=turn_timestamp,
    )
    event_ids: list[str] = []
    for index, chunk in enumerate(chunks):
        key = event_id(
            project,
            "native-visible",
            str(record["generation"]),
            turn_id,
            item_key,
            str(index),
        )
        if index == 0 and text in existing[category]:
            return []
        expected_id = event_id(project, str(record["generation"]), category, key)
        if (registry.notices(project) / f"{expected_id}.json").is_file():
            continue
        notice = registry.notice(
            record,
            category,
            "",
            key=key,
            body=chunk,
            task_id=record.get("handoff_task"),
            native_origin={"route": "visible", "turn_id": turn_id,
                           "item_key": item_key, "chunk": index},
        )
        existing[category].add(chunk)
        event_ids.append(notice["event_id"])
    return event_ids


def _relay_completed_items(
    registry: BossRegistry,
    record: dict[str, Any],
    project_state: dict[str, Any],
    turns: list[dict[str, Any]],
    *,
    backfill: bool,
) -> list[str]:
    history = project_state.setdefault("history", {})
    seen_order = list(history.get("seen_item_keys") or [])
    seen = set(seen_order)
    published: list[str] = []
    indexed_turns = list(enumerate(turns))
    for turn_index, turn in reversed(indexed_turns):
        turn_id = _turn_id(turn, turn_index)
        turn_timestamp = _turn_timestamp(turn)
        for item_index, item in enumerate(_items(turn)):
            phase = item.get("phase")
            status = item.get("status", "completed")
            visible = (
                item.get("type") == "agentMessage"
                and phase in VISIBLE_PHASES
            )
            if not visible:
                continue
            key = _item_key(turn, item, turn_index, item_index)
            if key in seen:
                continue
            if visible and status != "completed":
                continue
            if not backfill and visible:
                published.extend(
                    publish_visible_message(
                        registry,
                        record,
                        phase=phase,
                        turn_id=turn_id,
                        item_key=key,
                        text=_text_content(item),
                        turn_timestamp=turn_timestamp,
                    )
                )
            if key not in seen:
                seen.add(key)
                seen_order.append(key)
    _remember_history(
        project_state, turns, seen_item_keys=seen_order
    )
    return published


def _verified_files_manifest(
    root: Path, record: dict[str, Any], event: dict[str, Any]
) -> list[dict[str, Any]]:
    raw_files = event.get("files")
    if not isinstance(raw_files, list) or not raw_files:
        raise NativeWakeError("FILES_READY event has no files")
    from devroom_telegram_report import ReportError, validate_owner_document

    manifest: list[dict[str, Any]] = []
    for raw in raw_files:
        if not isinstance(raw, dict):
            raise NativeWakeError("FILES_READY file metadata is invalid")
        update_id = raw.get("update_id")
        try:
            verified = validate_owner_document(
                root,
                record["project_id"],
                update_id,
                raw,
            )
        except (ReportError, TypeError, ValueError) as exc:
            raise NativeWakeError(
                "FILES_READY staged file failed verification"
            ) from exc
        item = {
            **verified,
            "update_id": update_id,
        }
        for field in ("telegram_message_id", "caption"):
            if raw.get(field) is not None:
                item[field] = raw[field]
        manifest.append(
            {
                **item,
            }
        )
    return manifest


def route_owner_event(
    record: dict[str, Any], event: dict[str, Any], *, root: str | Path | None = None
) -> dict[str, Any]:
    """Build an exact native payload for one current Owner event."""

    if not owner_equal(record, event):
        raise NativeWakeError("Owner event belongs to a different BOSS session")
    event_type = event.get("type")
    summary = event.get("summary")
    if not isinstance(summary, str) or not summary:
        raise NativeWakeError("Owner event has no exact text")
    if event_type == "FILES_READY":
        declaration = event.get("declaration_text", summary)
        if not isinstance(declaration, str) or declaration != summary:
            raise NativeWakeError("FILES_READY declaration is not exact")
        if root is None:
            checkpoint = Path(record.get("checkpoint") or "").resolve(strict=False)
            if (
                checkpoint.name != "checkpoint.json"
                or checkpoint.parent.parent.name != "PROJECTS"
            ):
                raise NativeWakeError("Unable to locate the room for staged files")
            actual_root = checkpoint.parent.parent.parent
        else:
            actual_root = _root(root)
        manifest = _verified_files_manifest(actual_root, record, event)
        manifest_json = json.dumps(
            manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        )
        delimiter = FILES_READY_DELIMITER.format(event_id=event["event_id"])
        payload = (
            declaration
            + delimiter
            + f"manifest_sha256: {hashlib.sha256(manifest_json.encode('utf-8')).hexdigest()}\n"
            + f"file_count: {len(manifest)}\n"
            + manifest_json
        )
        return {
            "route": "files_ready",
            "payload": payload,
            "payload_sha256": hashlib.sha256(payload.encode("utf-8")).hexdigest(),
            "manifest_sha256": hashlib.sha256(
                manifest_json.encode("utf-8")
            ).hexdigest(),
            "scope": {"project_id": record["project_id"]},
        }
    if event_type == "OWNER_ANSWER":
        original = event.get("original_answer") or event.get("original_text")
        payload = original if isinstance(original, str) and original else summary
        return {
            "route": "question",
            "payload": payload,
            "payload_sha256": hashlib.sha256(payload.encode("utf-8")).hexdigest(),
            "scope": {"project_id": record["project_id"]},
        }

    intent = str(event.get("intent") or "").casefold()
    original = event.get("original_text")
    original_text = original if isinstance(original, str) and original else ""
    directive = (original_text or summary).strip().casefold()
    if intent in {"pause", "checkpoint_then_pause"} or directive in {
        "/pause",
        "pause",
    }:
        route = "pause"
    elif intent in {"resume", "resume_project"} or directive in {
        "/resume",
        "resume",
    }:
        route = "resume"
    else:
        route = "instruction"
    payload = original_text or summary
    return {
        "route": route,
        "payload": payload,
        "payload_sha256": hashlib.sha256(payload.encode("utf-8")).hexdigest(),
        "scope": {"project_id": record["project_id"]},
    }


def _event_after_cutoff(
    event: dict[str, Any], owner_events_after: float | None
) -> bool:
    if owner_events_after is None:
        return True
    observed = _parse_timestamp(event.get("timestamp"))
    return observed is not None and observed >= owner_events_after


def _pending_owner_event(
    registry: BossRegistry,
    record: dict[str, Any],
    *,
    owner_events_after: float | None = None,
) -> dict[str, Any] | None:
    def eligible(event: dict[str, Any]) -> bool:
        if (
            not owner_equal(record, event)
            or event.get("type") not in OWNER_EVENTS
            or _legacy_non_action(event)
        ):
            return False
        delivery = event.get("delivery") or {}
        if delivery.get("state") != "pending" or delivery.get("thread_id") is not None:
            return False
        return _event_after_cutoff(event, owner_events_after)

    if registry.admission_paused(record):
        candidates = [
            event
            for event in registry.inbox(record["project_id"]).pending()
            if eligible(event)
        ]
        for event in candidates:
            intent = str(event.get("intent") or "").casefold()
            text = str(event.get("original_text") or event.get("summary") or "")
            if intent in {"resume", "resume_project"} or text.strip().casefold() in {
                "/resume",
                "resume",
            }:
                return event
        return None
    for event in registry.inbox(record["project_id"]).pending():
        if eligible(event):
            return event
    return None


def filter_owner_events(
    root: str | Path, record: dict[str, Any], events: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Exclude only the event owned by an outstanding native candidate."""

    room = _root(root)
    try:
        project_state = _project_state(room, record["project_id"])
    except (EventError, NativeWakeError, TypeError):
        return []
    candidate = project_state.get("candidate")
    fenced_event_id = (
        candidate.get("event_id") if isinstance(candidate, dict) else None
    )
    if isinstance(fenced_event_id, str):
        registry = BossRegistry(room)
        if _clear_acked_candidate(registry, record, project_state):
            _save_project_state(room, record["project_id"], project_state)
            fenced_event_id = None
    return [
        event
        for event in events
        if event.get("event_id") != fenced_event_id
        and _fallback_owner_event_visible(record, event)
    ]


def _fallback_owner_event_visible(
    record: dict[str, Any], event: dict[str, Any]
) -> bool:
    if (
        event.get("project_id") != record.get("project_id")
        or _legacy_non_action(event)
    ):
        return False
    delivery = event.get("delivery") or {}
    delivered_to = delivery.get("thread_id")
    if delivered_to not in {None, record.get("thread_id")}:
        return False
    event_type = event.get("type")
    if event_type == "OWNER_MESSAGE":
        # Pre-V4 multi-BOSS handoff can carry old boss/session/thread fields.
        return delivery.get("state") in {"pending", "delivered"}
    if event_type in {"OWNER_ANSWER", "FILES_READY"}:
        return owner_equal(record, event)
    return False


def _candidate_metadata(candidate: dict[str, Any]) -> dict[str, Any]:
    fields = (
        "event_id",
        "event_type",
        "route",
        "state",
        "client_message_id",
        "payload_sha256",
        "native_receipt",
        "created_at",
        "updated_at",
        "unknown_reason",
    )
    return {
        field: candidate.get(field)
        for field in fields
        if candidate.get(field) is not None
    }


def inbox_owner_entries(
    root: str | Path,
    record: dict[str, Any],
    events: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Annotate inbox rows with pending native receipt metadata."""

    room = _root(root)
    try:
        project_state = _project_state(room, record["project_id"])
    except (EventError, NativeWakeError, TypeError):
        return []
    candidate = project_state.get("candidate")
    candidate = candidate if isinstance(candidate, dict) else {}
    entries: list[dict[str, Any]] = []
    for event in events:
        if not _fallback_owner_event_visible(record, event):
            continue
        entry = dict(event)
        if event.get("event_id") == candidate.get("event_id"):
            entry["native"] = _candidate_metadata(candidate)
        entries.append(entry)
    return entries


def pending_native_receipts(
    root: str | Path, record: dict[str, Any]
) -> list[dict[str, Any]]:
    room = _root(root)
    project_state = _project_state(room, record["project_id"])
    candidate = project_state.get("candidate")
    if not isinstance(candidate, dict):
        return []
    if not isinstance(candidate.get("event_id"), str):
        return []
    try:
        event = BossRegistry(room).inbox(record["project_id"]).get(
            str(candidate.get("event_id"))
        )
    except EventError:
        event = None
    delivery_state = (event or {}).get("delivery", {}).get("state")
    if delivery_state == "acknowledged":
        return []
    return [_candidate_metadata(candidate)]


def assert_native_handoff_safe(
    root: str | Path, record: dict[str, Any]
) -> None:
    try:
        pending = pending_native_receipts(root, record)
    except EventError as exc:
        raise NativeWakeError("Unable to inspect pending native receipts") from exc
    if pending:
        raise NativeWakeError(
            "Resolve the pending native receipt before handoff or recovery"
        )


def _attestation(
    project_state: dict[str, Any], record: dict[str, Any]
) -> dict[str, Any] | None:
    value = project_state.get("attestation")
    if not isinstance(value, dict) or value.get("state") not in {
        "ATTESTED",
        "DISCOVERED",
        "REARMED",
    }:
        return None
    receipt = value.get("receipt")
    if not isinstance(receipt, dict) or not owner_equal(value, record):
        return None
    if receipt.get("thread_id") != record["thread_id"]:
        return None
    return value


def _live(native: Any, attestation: dict[str, Any]) -> bool:
    try:
        return native.live(attestation["receipt"]) is True
    except Exception:
        return False


def _receipt_attestation(
    record: dict[str, Any], receipt: dict[str, Any], *, state: str
) -> dict[str, Any]:
    encoded = _canonical_json(receipt)
    return {
        "state": state,
        "armed_at": _timestamp(),
        **{field: record[field] for field in OWNER_FIELDS},
        "receipt": receipt,
        "receipt_sha256": hashlib.sha256(encoded).hexdigest(),
    }


def _prepare_attestation(
    room: Path,
    project_state: dict[str, Any],
    record: dict[str, Any],
    native: Any,
    presence: Any,
    *,
    allow_rearm: bool,
) -> tuple[dict[str, Any] | None, str]:
    saved = _attestation(project_state, record)
    if saved is not None and _live(native, saved):
        return saved, "LIVE"
    if allow_rearm:
        try:
            receipt = native.arm()
        except Exception:
            return None, "REARM_FAILED"
        if not isinstance(receipt, dict) or receipt.get("thread_id") != record["thread_id"]:
            return None, "REARM_FAILED"
        attestation = _receipt_attestation(record, receipt, state="REARMED")
        if not _live(native, attestation):
            return None, "NOT_ATTESTED"
        project_state["attestation"] = attestation
        return attestation, "REARMED"
    receipt = _discover_loaded(room, presence, record["thread_id"])
    if receipt is None:
        return None, "NOT_ATTESTED"
    attestation = _receipt_attestation(record, receipt, state="DISCOVERED")
    if not _live(native, attestation):
        return None, "NOT_ATTESTED"
    project_state["attestation"] = attestation
    return attestation, "DISCOVERED"


def _verify_attestation_route(
    room: Path,
    project_state: dict[str, Any],
    record: dict[str, Any],
    native: Any,
    presence: Any,
    attestation: dict[str, Any],
    meta: dict[str, Any],
    *,
    allow_discovery: bool,
) -> tuple[dict[str, Any] | None, str]:
    if _loaded_thread(room, presence, attestation["receipt"], meta):
        return attestation, "LOADED"
    if allow_discovery:
        receipt = _discover_loaded(room, presence, record["thread_id"])
        if receipt is not None:
            replacement = _receipt_attestation(
                record, receipt, state="DISCOVERED"
            )
            if (
                _live(native, replacement)
                and _loaded_thread(room, presence, receipt, meta)
            ):
                project_state["attestation"] = replacement
                return replacement, "DISCOVERED_LOADED"
    return None, "UNLOADED"


def _probe_project_route(
    room: Path,
    record: dict[str, Any],
    native: Any,
    presence: Any,
    *,
    allow_rearm: bool,
    allow_discovery: bool,
    stop: Any | None = None,
    deadline: float | None = None,
) -> dict[str, Any]:
    project_state = _project_state(room, record["project_id"])
    _prepare_history_route(project_state, record)
    verifier = _presence(presence)
    attestation, attestation_status = _prepare_attestation(
        room,
        project_state,
        record,
        native,
        verifier,
        allow_rearm=allow_rearm,
    )
    if attestation is None:
        return {
            "state": project_state,
            "verifier": verifier,
            "attestation": None,
            "status": attestation_status,
        }
    history = project_state.get("history") or {}
    meta, turns, next_cursor = _read_history_window(
        native,
        record["thread_id"],
        anchor_turn_id=history.get("anchor_turn_id"),
        stop=stop,
        deadline=deadline,
    )
    attestation, route_status = _verify_attestation_route(
        room,
        project_state,
        record,
        native,
        verifier,
        attestation,
        meta,
        allow_discovery=allow_discovery,
    )
    if attestation is None and allow_rearm:
        try:
            receipt = native.arm()
        except Exception:
            receipt = None
        if (
            isinstance(receipt, dict)
            and receipt.get("thread_id") == record["thread_id"]
        ):
            rearmed = _receipt_attestation(record, receipt, state="REARMED")
            if (
                _live(native, rearmed)
                and _loaded_thread(room, verifier, receipt, meta)
            ):
                project_state["attestation"] = rearmed
                attestation = rearmed
                route_status = "REARMED_LOADED"
    return {
        "state": project_state,
        "verifier": verifier,
        "attestation": attestation,
        "status": route_status if attestation is None else "LOADED",
        "meta": meta,
        "turns": turns,
        "next_cursor": next_cursor,
    }


def _probe_loaded_route(
    room: Path,
    record: dict[str, Any],
    native: Any,
    presence: Any,
    attestation: dict[str, Any],
    *,
    stop: Any | None = None,
    deadline: float | None = None,
) -> tuple[dict[str, Any] | None, str, dict[str, Any], list[dict[str, Any]], str | None]:
    project_state = _project_state(room, record["project_id"])
    _prepare_history_route(project_state, record)
    history = project_state.get("history") or {}
    meta, turns, next_cursor = _read_history_window(
        native,
        record["thread_id"],
        anchor_turn_id=history.get("anchor_turn_id"),
        stop=stop,
        deadline=deadline,
    )
    if not _loaded_thread(room, presence, attestation["receipt"], meta):
        return None, "UNLOADED", meta, turns, next_cursor
    return attestation, "LOADED", meta, turns, next_cursor


def arm_native(
    root: str | Path,
    *,
    thread_id: str | None = None,
    native: Any | None = None,
) -> dict[str, Any]:
    """Attest the exact current native process and leave history unread."""

    room = _root(root)
    registry = BossRegistry(room)
    record = _binding_for_thread(registry, thread_id)
    if record is None:
        raise NativeWakeError("Arm requires the bound native BOSS thread")
    project = record["project_id"]
    with native_session(room, native) as client:
        try:
            receipt = client.arm()
        except Exception as exc:
            raise NativeWakeError("Native arm failed") from exc
    with _project_lock(registry, project):
        current = registry.snapshot().get(project)
        if current is None or not owner_equal(current, record):
            raise NativeWakeError("Project ownership changed")
        if not isinstance(receipt, dict) or receipt.get("thread_id") != current["thread_id"]:
            raise NativeWakeError("Native arm did not attest this exact BOSS thread")
        encoded = _canonical_json(receipt)
        if len(encoded) > 32 * 1024:
            raise NativeWakeError("Native process receipt is too large")
        attestation = {
            "state": "ATTESTED",
            "armed_at": _timestamp(),
            **{field: current[field] for field in OWNER_FIELDS},
            "receipt": receipt,
            "receipt_sha256": hashlib.sha256(encoded).hexdigest(),
        }
        project_state = _project_state(room, project)
        project_state["attestation"] = attestation
        _save_project_state(room, project, project_state)
    return {
        "schema_version": 1,
        "project_id": project,
        "thread_id": current["thread_id"],
        "state": "ATTESTED",
        "history_cutoff": project_state["history"].get("initialized_at"),
        "idle_visibility": _idle_visibility(),
    }


def _clear_acked_candidate(
    registry: BossRegistry,
    record: dict[str, Any],
    project_state: dict[str, Any],
) -> bool:
    candidate = project_state.get("candidate")
    if not isinstance(candidate, dict):
        return False
    ident = candidate.get("event_id")
    if not isinstance(ident, str):
        project_state["candidate"] = None
        return True
    try:
        event = registry.inbox(record["project_id"]).get(ident)
    except EventError:
        return False
    state = (event.get("delivery") or {}).get("state")
    if state == "acknowledged":
        project_state["candidate"] = None
        return True
    return False


def _candidate_event(
    registry: BossRegistry, candidate: dict[str, Any]
) -> dict[str, Any] | None:
    ident = candidate.get("event_id")
    if not isinstance(ident, str):
        return None
    try:
        return registry.inbox(candidate["project_id"]).get(ident)
    except (KeyError, EventError):
        return None


def _candidate_matches(
    turns: list[dict[str, Any]], candidate: dict[str, Any]
) -> list[dict[str, Any]]:
    client_id = candidate.get("client_message_id")
    payload_sha256 = candidate.get("payload_sha256")
    if not isinstance(client_id, str) or not isinstance(payload_sha256, str):
        return []
    baseline_turns = set(candidate.get("baseline_turn_ids") or [])
    matches: list[dict[str, Any]] = []
    for turn_index, turn in enumerate(turns):
        turn_id = _turn_id(turn, turn_index)
        if turn_id in baseline_turns:
            continue
        for item_index, item in enumerate(_items(turn)):
            observed_client = item.get("clientId") or item.get("client_id")
            if (
                item.get("type") != "userMessage"
                or observed_client != client_id
                or hashlib.sha256(
                    _text_content(item).encode("utf-8")
                ).hexdigest()
                != payload_sha256
            ):
                continue
            key = _item_key(turn, item, turn_index, item_index)
            matches.append(
                {
                    "turn_id": turn_id,
                    "item_key": key,
                    "turn_status": turn.get("status"),
                }
            )
    return matches


def receive_native(
    root: str | Path,
    *,
    thread_id: str | None = None,
    native: Any | None = None,
    presence: Any | None = None,
    event_id: str | None = None,
    stop: Any | None = None,
    deadline: float | None = None,
) -> dict[str, Any]:
    """Reconcile the current native user item without acknowledging the event."""

    room = _root(root)
    registry = BossRegistry(room)
    record = _binding_for_thread(registry, thread_id)
    if record is None:
        raise NativeWakeError("Receive requires the bound native BOSS thread")
    project = record["project_id"]
    _raise_if_stopped(stop, deadline)
    current = registry.snapshot().get(project)
    if current is None or not owner_equal(current, record):
        raise NativeWakeError("Project ownership changed")
    requested_event: dict[str, Any] | None = None
    if event_id is not None:
        try:
            requested_event = registry.inbox(project).get(event_id)
        except EventError as exc:
            raise NativeWakeError("Requested Owner event does not exist") from exc
        if (
            not owner_equal(current, requested_event)
            or (requested_event.get("delivery") or {}).get("state")
            in {"acknowledged", "retired"}
        ):
            raise NativeWakeError("Requested Owner event is not pending")

    with native_session(room, native) as client:
        probe = _probe_project_route(
            room,
            current,
            client,
            presence,
            allow_rearm=True,
            allow_discovery=False,
            stop=stop,
            deadline=deadline,
        )
        if probe["attestation"] is None:
            _save_project_state(room, project, probe["state"])
            return {
                "schema_version": 1,
                "project_id": project,
                "event": None,
                "status": probe["status"],
                "idle_visibility": _idle_visibility(),
            }
        meta = probe["meta"]
        turns = probe["turns"]
        next_cursor = probe["next_cursor"]
        attestation = probe["attestation"]

        with _project_lock(registry, project):
            current = registry.snapshot().get(project)
            if current is None or not owner_equal(current, record):
                raise NativeWakeError("Project ownership changed")
            project_state = _project_state(room, project)
            _prepare_history_route(project_state, current)
            if not owner_equal(current, attestation):
                raise NativeWakeError("Native attestation belongs to another route")
            project_state["attestation"] = attestation
            if _mark_initial_history(project_state, turns):
                _save_project_state(room, project, project_state)
                return {
                    "schema_version": 1,
                    "project_id": project,
                    "event": None,
                    "status": "CUTOFF_ESTABLISHED",
                    "meta": meta,
                    "next_cursor": next_cursor,
                    "idle_visibility": _idle_visibility(turns),
                }
            try:
                policy = read_policy(room)
            except NativeWakePolicyError:
                policy = None
            publication_authorized = bool(
                policy
                and policy["automatic_publication"]
                and (
                    policy["mode"] != "trial"
                    or project in set(policy.get("project_ids") or [])
                )
            )
            published = (
                _relay_completed_items(
                    registry, current, project_state, turns, backfill=False
                )
                if publication_authorized
                else []
            )
            candidate = project_state.get("candidate")
            if not isinstance(candidate, dict):
                if requested_event is not None:
                    raise NativeWakeError(
                        "Requested Owner event has no native candidate"
                    )
                _save_project_state(room, project, project_state)
                return {
                    "schema_version": 1,
                    "project_id": project,
                    "event": None,
                    "status": "NO_CANDIDATE",
                    "published_event_ids": published,
                    "idle_visibility": _idle_visibility(turns),
                }
            if event_id is not None and candidate.get("event_id") != event_id:
                raise NativeWakeError(
                    "Requested event is not the pending native candidate"
                )
            candidate["project_id"] = project
            event = _candidate_event(registry, candidate)
            if event is None:
                _save_project_state(room, project, project_state)
                return {
                    "schema_version": 1,
                    "project_id": project,
                    "event": None,
                    "status": "UNRESOLVED_RECEIPT",
                    "candidate_state": candidate.get("state"),
                    "idle_visibility": _idle_visibility(turns),
                }
            delivery_state = (event.get("delivery") or {}).get("state")
            if delivery_state == "acknowledged":
                project_state["candidate"] = None
                _save_project_state(room, project, project_state)
                return {
                    "schema_version": 1,
                    "project_id": project,
                    "event": None,
                    "status": "ALREADY_ACKED",
                    "idle_visibility": _idle_visibility(turns),
                }
            if delivery_state == "retired":
                _save_project_state(room, project, project_state)
                return {
                    "schema_version": 1,
                    "project_id": project,
                    "event": None,
                    "status": "RETIRED_FENCED",
                    "candidate_state": candidate.get("state"),
                    "idle_visibility": _idle_visibility(turns),
                }
            if not owner_equal(current, event):
                raise NativeWakeError("Candidate belongs to a different BOSS session")
            matches = _candidate_matches(turns, candidate)
            if len(matches) > 1:
                candidate.update(
                    {
                        "state": "AMBIGUOUS",
                        "updated_at": _timestamp(),
                        "match_count": len(matches),
                    }
                )
                _save_project_state(room, project, project_state)
                return {
                    "schema_version": 1,
                    "project_id": project,
                    "event": None,
                    "status": "AMBIGUOUS",
                    "match_count": len(matches),
                    "idle_visibility": _idle_visibility(turns),
                }
            if not matches:
                _save_project_state(room, project, project_state)
                return {
                    "schema_version": 1,
                    "project_id": project,
                    "event": None,
                    "status": "NO_EXACT_ITEM",
                    "candidate_state": candidate.get("state"),
                    "idle_visibility": _idle_visibility(turns),
                }
            delivered = registry.deliver(current, event)
            candidate.update(
                {
                    "state": "DELIVERED",
                    "updated_at": _timestamp(),
                    "delivered_turn_id": matches[0]["turn_id"],
                    "delivered_item_key": matches[0]["item_key"],
                }
            )
            candidate.pop("payload", None)
            _save_project_state(room, project, project_state)
            return {
                "schema_version": 1,
                "project_id": project,
                "event_id": event["event_id"],
                "type": event["type"],
                "event": delivered,
                "delivery": delivered["delivery"],
                "published_event_ids": published,
                "status": "DELIVERED",
                "ack_required": True,
                "idle_visibility": _idle_visibility(turns),
            }


def _policy_projects(
    room: Path, policy: dict[str, Any], registry: BossRegistry
) -> list[tuple[str, dict[str, Any]]]:
    bindings = registry.snapshot()
    if policy["mode"] == "trial":
        selected = set(policy.get("project_ids") or [])
        return [
            (project, binding)
            for project, binding in bindings.items()
            if project in selected
        ]
    return list(bindings.items())


def _visible_after_gap(room, registry, record, client, verifier, attestation):
    """Observe new public items only. Never move the inbound recovery anchor."""
    project = record["project_id"]
    try:
        meta, turns, _ = client.thread(record["thread_id"], limit=1)
        if not _loaded_thread(room, verifier, attestation["receipt"], meta):
            return []
    except Exception:
        return []
    with _project_lock(registry, project):
        current = registry.snapshot().get(project)
        if not current or not owner_equal(current, record):
            return []
        state = _project_state(room, project)
        visible = state.setdefault("public_observer", {})
        if not owner_equal(visible, current):
            visible = {key: current[key] for key in OWNER_FIELDS}
            state["public_observer"] = visible
        initial = _mark_initial_history(visible, turns)
        published = _relay_completed_items(registry, current, visible, turns, backfill=initial)
        visible["last_observed_at"] = _timestamp()
        if visible.get("check_anchor_after", 0) <= _now():
            visible["check_anchor_after"] = _now() + 60
        state["attestation"] = attestation
        _save_project_state(room, project, state)
        return published


def _tick_project(
    room: Path,
    registry: BossRegistry,
    project: str,
    client: Any,
    presence: Any,
    *,
    owner_events_after: float | None = None,
    stop: Any | None = None,
    deadline: float | None = None,
) -> dict[str, Any]:
    record = registry.snapshot().get(project)
    if record is None:
        return {"project_id": project, "status": "UNBOUND"}
    owner_inbox = registry.inbox(project)
    # App-server, lsof, and presence probes stay outside the project lock.
    with contextlib.nullcontext():
        _raise_if_stopped(stop, deadline)
        current = registry.snapshot().get(project)
        if current is None or not owner_equal(current, record):
            return {"project_id": project, "status": "OWNER_CHANGED"}
        project_state = _project_state(room, project)
        _prepare_history_route(project_state, current)
        probe_key = (str(room), project, current["thread_id"], current["generation"])
        if (presence is None and _unloaded_until.get(probe_key, 0) > time.monotonic()
                and not project_state.get("candidate") and not owner_inbox.pending()):
            return {"project_id": project, "status": "QUEUED", "reason": "discovery deferred",
                    "published_event_ids": []}
        try:
            verifier = _presence(presence)
        except NativeWakeError:
            return {
                "project_id": project,
                "status": "QUEUED",
                "reason": "presence verifier unavailable",
                "published_event_ids": [],
                "idle_visibility": _idle_visibility(),
            }
        attestation, attestation_status = _prepare_attestation(
            room,
            project_state,
            current,
            client,
            verifier,
            allow_rearm=False,
        )
        if attestation is None:
            if presence is None:
                _unloaded_until[probe_key] = time.monotonic() + 30
            return {
                "project_id": project,
                "status": "QUEUED",
                "reason": attestation_status,
                "published_event_ids": [],
                "idle_visibility": _idle_visibility(),
            }
        _unloaded_until.pop(probe_key, None)
        history = project_state.get("history") or {}
        fallback = project_state.get("public_observer") or {}
        if (owner_equal(fallback, current) and fallback.get("check_anchor_after", 0) > _now()
                and not project_state.get("candidate") and not owner_inbox.pending()):
            return {
                "project_id": project,
                "status": "HISTORY_GAP",
                "published_event_ids": _visible_after_gap(
                    room, registry, current, client, verifier, attestation
                ),
            }
        try:
            meta, turns, next_cursor = _read_history_window(
                client,
                current["thread_id"],
                anchor_turn_id=history.get("anchor_turn_id"),
                stop=stop,
                deadline=deadline,
            )
        except NativeWakeStopped:
            raise
        except NativeWakeError as exc:
            return {
                "project_id": project,
                "status": "HISTORY_GAP",
                "reason": str(exc),
                "published_event_ids": _visible_after_gap(
                    room, registry, current, client, verifier, attestation
                ),
            }
        attestation, attestation_status = _verify_attestation_route(
            room,
            project_state,
            current,
            client,
            verifier,
            attestation,
            meta,
            allow_discovery=True,
        )
        if attestation is None:
            with _project_lock(registry, project):
                current_saved = registry.snapshot().get(project)
                if current_saved is not None and owner_equal(current_saved, record):
                    state_saved = _project_state(room, project)
                    _prepare_history_route(state_saved, current_saved)
                    if isinstance(project_state.get("attestation"), dict):
                        state_saved["attestation"] = project_state["attestation"]
                    _save_project_state(room, project, state_saved)
            return {
                "project_id": project,
                "status": "QUEUED",
                "reason": attestation_status,
                "published_event_ids": [],
                "idle_visibility": _idle_visibility(turns),
            }
        with _project_lock(registry, project):
            current = registry.snapshot().get(project)
            if current is None or not owner_equal(current, record):
                return {"project_id": project, "status": "OWNER_CHANGED"}
            project_state = _project_state(room, project)
            _prepare_history_route(project_state, current)
            if not owner_equal(current, attestation):
                return {"project_id": project, "status": "OWNER_CHANGED"}
            project_state["attestation"] = attestation
            initial = _mark_initial_history(project_state, turns)
            project_state.pop("public_observer", None)
            published = _relay_completed_items(
                registry,
                current,
                project_state,
                turns,
                backfill=initial,
            )
            _clear_acked_candidate(registry, current, project_state)
            candidate = project_state.get("candidate")
            if isinstance(candidate, dict) and candidate.get("event_id"):
                if candidate.get("state") == "ATTEMPTING":
                    candidate.update(
                        state="UNKNOWN",
                        updated_at=_timestamp(),
                        unknown_reason="restart_before_queue_receipt",
                    )
                _save_project_state(room, project, project_state)
                return {
                    "project_id": project,
                    "status": "OUTSTANDING",
                    "candidate_state": candidate.get("state"),
                    "event_id": candidate.get("event_id"),
                    "published_event_ids": published,
                    "idle_visibility": _idle_visibility(turns),
                }
            event = _pending_owner_event(
                registry,
                current,
                owner_events_after=owner_events_after,
            )
            _save_project_state(room, project, project_state)
            if event is None:
                return {
                    "project_id": project,
                    "status": "IDLE",
                    "published_event_ids": published,
                    "next_cursor": next_cursor,
                    "idle_visibility": _idle_visibility(turns),
                }
        built = route_owner_event(current, event, root=room)
        if not _latest_turn_completed(turns):
            return {
                "project_id": project,
                "status": "QUEUED",
                "reason": "latest native turn is not completed",
                "published_event_ids": published,
                "idle_visibility": _idle_visibility(turns),
            }
        try:
            _raise_if_stopped(stop, deadline)
            fresh_meta, fresh_turns, _ = _read_history_window(
                client,
                current["thread_id"],
                anchor_turn_id=(project_state.get("history") or {}).get(
                    "anchor_turn_id"
                ),
                stop=stop,
                deadline=deadline,
            )
            with _project_lock(registry, project):
                current_fresh = registry.snapshot().get(project)
                if current_fresh is None or not owner_equal(current_fresh, record):
                    return {"project_id": project, "status": "OWNER_CHANGED"}
                state_fresh = _project_state(room, project)
                _prepare_history_route(state_fresh, current_fresh)
                published.extend(
                    _relay_completed_items(
                        registry,
                        current_fresh,
                        state_fresh,
                        fresh_turns,
                        backfill=False,
                    )
                )
                _save_project_state(room, project, state_fresh)
                project_state = state_fresh
                current = current_fresh
            if not _latest_turn_completed(fresh_turns):
                return {
                    "project_id": project,
                    "status": "QUEUED",
                    "reason": "rapid native turn is not completed",
                    "published_event_ids": published,
                    "idle_visibility": _idle_visibility(fresh_turns),
                }
            if not _loaded_thread(
                room, verifier, attestation["receipt"], fresh_meta
            ):
                return {
                    "project_id": project,
                    "status": "QUEUED",
                    "reason": "native app-server route is no longer loaded",
                    "published_event_ids": published,
                    "idle_visibility": _idle_visibility(fresh_turns),
                }
            baseline = _candidate_baseline(fresh_turns)
            client_message_id = native_client_message_id(
                built["route"], event["event_id"]
            )
            candidate = {
                "project_id": project,
                "event_id": event["event_id"],
                "event_type": event["type"],
                "route": built["route"],
                "payload_sha256": built["payload_sha256"],
                "client_message_id": client_message_id,
                "scope": built["scope"],
                "state": "ATTEMPTING",
                "created_at": _timestamp(),
                "updated_at": _timestamp(),
                "native_receipt": None,
                **baseline,
            }
            with ListenerLease(owner_inbox):
                with _project_lock(registry, project):
                    current_reserved = registry.snapshot().get(project)
                    if (
                        current_reserved is None
                        or not owner_equal(current_reserved, record)
                    ):
                        return {"project_id": project, "status": "OWNER_CHANGED"}
                    state_reserved = _project_state(room, project)
                    _prepare_history_route(state_reserved, current_reserved)
                    saved_attestation = _attestation(
                        state_reserved, current_reserved
                    )
                    if (
                        saved_attestation is None
                        or saved_attestation.get("receipt_sha256")
                        != attestation.get("receipt_sha256")
                    ):
                        return {"project_id": project, "status": "OWNER_CHANGED"}
                    if _clear_acked_candidate(
                        registry, current_reserved, state_reserved
                    ):
                        _save_project_state(room, project, state_reserved)
                    if isinstance(state_reserved.get("candidate"), dict):
                        return {
                            "project_id": project,
                            "status": "OUTSTANDING",
                            "candidate_state": state_reserved["candidate"].get(
                                "state"
                            ),
                            "event_id": state_reserved["candidate"].get(
                                "event_id"
                            ),
                            "published_event_ids": published,
                            "idle_visibility": _idle_visibility(fresh_turns),
                        }
                    try:
                        policy_now = read_policy(room)
                    except NativeWakePolicyError:
                        policy_now = None
                    if not (
                        policy_now
                        and policy_now["automatic_publication"]
                        and (
                            policy_now["mode"] != "trial"
                            or project
                            in set(policy_now.get("project_ids") or [])
                        )
                    ):
                        return {
                            "project_id": project,
                            "status": "QUEUED",
                            "reason": "native wake policy was disabled",
                            "published_event_ids": published,
                            "idle_visibility": _idle_visibility(fresh_turns),
                        }
                    try:
                        event_now = registry.inbox(project).get(
                            event["event_id"]
                        )
                    except EventError:
                        event_now = None
                    if (
                        event_now is None
                        or not owner_equal(current_reserved, event_now)
                        or _legacy_non_action(event_now)
                        or not _event_after_cutoff(
                            event_now,
                            policy_now.get("owner_events_after"),
                        )
                        or (event_now.get("delivery") or {}).get("state")
                        != "pending"
                        or (event_now.get("delivery") or {}).get("thread_id")
                        is not None
                    ):
                        return {
                            "project_id": project,
                            "status": "TOOL_ROUTE_WON",
                            "published_event_ids": published,
                            "idle_visibility": _idle_visibility(fresh_turns),
                        }
                    state_reserved["attestation"] = attestation
                    state_reserved["candidate"] = candidate
                    _save_project_state(room, project, state_reserved)
                try:
                    receipt = client.queue(
                        current["thread_id"],
                        built["payload"],
                        client_message_id=client_message_id,
                    )
                except Exception as exc:
                    candidate.update(
                        {
                            "state": "UNKNOWN",
                            "updated_at": _timestamp(),
                            "unknown_reason": type(exc).__name__,
                        }
                    )
                    _persist_candidate_if_owner(
                        room, registry, record, candidate
                    )
                    return {
                        "project_id": project,
                        "event_id": event["event_id"],
                        "status": "UNKNOWN",
                        "candidate_state": "UNKNOWN",
                        "idle_visibility": _idle_visibility(fresh_turns),
                    }
                if not isinstance(receipt, str) or not receipt:
                    candidate.update(
                        {
                            "state": "UNKNOWN",
                            "updated_at": _timestamp(),
                            "unknown_reason": "missing_queue_receipt",
                        }
                    )
                    _persist_candidate_if_owner(
                        room, registry, record, candidate
                    )
                    return {
                        "project_id": project,
                        "event_id": event["event_id"],
                        "status": "UNKNOWN",
                        "candidate_state": "UNKNOWN",
                        "idle_visibility": _idle_visibility(fresh_turns),
                    }
                candidate.update(
                    {
                        "state": "ISSUED",
                        "native_receipt": receipt,
                        "updated_at": _timestamp(),
                    }
                )
                status = (
                    "ISSUED"
                    if _persist_candidate_if_owner(
                        room, registry, record, candidate
                    )
                    else "ISSUED_UNPERSISTED"
                )
                return {
                    "project_id": project,
                    "event_id": event["event_id"],
                    "status": status,
                    "native_receipt": receipt,
                    "client_message_id": client_message_id,
                    "route": built["route"],
                    "payload_sha256": built["payload_sha256"],
                    "published_event_ids": published,
                    "idle_visibility": _idle_visibility(fresh_turns),
                }
        except NativeWakeStopped:
            raise
        except (EventError, NativeWakeError) as exc:
            return {
                "project_id": project,
                "status": "ACTIVE_WAIT",
                "reason": str(exc)[:160],
                "published_event_ids": published,
                "idle_visibility": _idle_visibility(turns),
            }


def wake_tick(
    root: str | Path,
    *,
    native: Any | None = None,
    presence: Any | None = None,
    stop: Any | None = None,
    deadline: float | None = None,
) -> dict[str, Any]:
    """Perform one bounded, non-retrying arbitration pass."""

    room = _root(root)
    try:
        policy = read_policy(room)
    except NativeWakePolicyError as exc:
        return {
            "schema_version": 1,
            "enabled": False,
            "status": "POLICY_INVALID",
            "reason": str(exc),
            "idle_visibility": IDLE_VISIBILITY,
            "outcomes": [],
        }
    if policy is None:
        return {
            "schema_version": 1,
            "enabled": False,
            "status": "DISABLED",
            "reason": "native wake policy is absent",
            "idle_visibility": IDLE_VISIBILITY,
            "outcomes": [],
        }
    if not policy["automatic_publication"]:
        return {
            "schema_version": 1,
            "enabled": False,
            "mode": policy["mode"],
            "status": "OWNER_AUTHORIZATION_REQUIRED",
            "reason": "automatic publication lacks written Owner authorization",
            "idle_visibility": IDLE_VISIBILITY,
            "outcomes": [],
        }

    registry = BossRegistry(room)
    selected = _policy_projects(room, policy, registry)
    outcomes: list[dict[str, Any]] = []
    if not selected:
        return {
            "schema_version": 1,
            "enabled": True,
            "mode": policy["mode"],
            "status": "NO_PROJECTS",
            "idle_visibility": IDLE_VISIBILITY,
            "outcomes": outcomes,
        }
    try:
        with native_session(room, native) as client:
            for project, _ in selected:
                if _stop_requested(stop, deadline):
                    return {
                        "schema_version": 1,
                        "enabled": True,
                        "mode": policy["mode"],
                        "status": "STOPPED",
                        "idle_visibility": IDLE_VISIBILITY,
                        "outcomes": outcomes,
                    }
                try:
                    outcomes.append(
                        _tick_project(
                            room,
                            registry,
                            project,
                            client,
                            presence,
                            owner_events_after=policy.get(
                                "owner_events_after"
                            ),
                            stop=stop,
                            deadline=deadline,
                        )
                    )
                except NativeWakeStopped:
                    return {
                        "schema_version": 1,
                        "enabled": True,
                        "mode": policy["mode"],
                        "status": "STOPPED",
                        "idle_visibility": IDLE_VISIBILITY,
                        "outcomes": outcomes,
                    }
                except (NativeWakeError, EventError, OSError) as exc:
                    outcomes.append(
                        {
                            "project_id": project,
                            "status": "ERROR",
                            "reason": str(exc)[:200],
                        }
                    )
                except Exception as exc:
                    outcomes.append(
                        {
                            "project_id": project,
                            "status": "ERROR",
                            "reason": type(exc).__name__,
                        }
                    )
    except NativeWakeError as exc:
        return {
            "schema_version": 1,
            "enabled": False,
            "mode": policy["mode"],
            "status": "TRANSPORT_UNAVAILABLE",
            "reason": str(exc),
            "idle_visibility": IDLE_VISIBILITY,
            "outcomes": outcomes,
        }
    return {
        "schema_version": 1,
        "enabled": True,
        "mode": policy["mode"],
        "status": "TICKED",
        "idle_visibility": IDLE_VISIBILITY,
        "outcomes": outcomes,
    }


__all__ = [
    "FILES_READY_DELIMITER",
    "IDLE_VISIBILITY",
    "NativeWakeError",
    "NativeWakePolicyError",
    "NativeWakeStopped",
    "arm_native",
    "assert_native_handoff_safe",
    "filter_owner_events",
    "inbox_owner_entries",
    "native_arm",
    "native_client_message_id",
    "native_receive",
    "owner_compatible",
    "owner_equal",
    "pending_native_receipts",
    "publish_visible_message",
    "read_policy",
    "receive_native",
    "route_owner_event",
    "wake_tick",
]

# Command-shaped aliases are kept explicit for callers that mirror the CLI.
native_arm = arm_native
native_receive = receive_native
