"""Read-only, compact API accounting for the paired Telegram Owner."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from html import escape
import json
from pathlib import Path
import re
from typing import Any, Mapping

from devroom_admission import ACTIVE_RESERVATION_STATES, AdmissionError, AdmissionStore


UTC_PLUS_7 = timezone(timedelta(hours=7))
TASK_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
MAX_RUNTIME_BYTES = 1024 * 1024
DEEPSEEK = "deepseek"
LOGIN = "openai-login"
PROVIDER_LABELS = {
    DEEPSEEK: "DeepSeek",
    LOGIN: "ChatGPT Login",
}


def _read_json(path: Path, default: Mapping[str, Any]) -> dict[str, Any]:
    try:
        if path.is_symlink() or not path.is_file():
            return dict(default)
        data = path.read_bytes()
        if len(data) > MAX_RUNTIME_BYTES:
            return dict(default)
        value = json.loads(data)
    except (OSError, UnicodeError, json.JSONDecodeError):
        return dict(default)
    return value if isinstance(value, dict) else dict(default)


def _provider_capacity(root: Path) -> dict[str, int | None]:
    # The controller's DeepSeek capacity defaults apply per credential.
    # This read-only view has no credential inventory or provider quota.
    login_policy = _read_json(root / "config" / "worker-login.json", {})
    enabled = login_policy.get("enabled", False)
    login = int(enabled) if type(enabled) is bool else None
    return {DEEPSEEK: None, LOGIN: login}


def _active_reservations(queue: Mapping[str, Any]) -> list[dict[str, Any]]:
    reservations = queue.get("reservations")
    if not isinstance(reservations, dict):
        return []
    return [
        dict(reservation)
        for reservation in reservations.values()
        if isinstance(reservation, Mapping)
        and reservation.get("state") in ACTIVE_RESERVATION_STATES
        and not reservation.get("provider_slot_release")
    ]


def _cooldowns(
    queue: Mapping[str, Any],
    now: float,
) -> tuple[dict[str, int], int]:
    cooldowns = queue.get("key_cooldowns")
    cooldowns = cooldowns if isinstance(cooldowns, dict) else {}
    key_providers: dict[str, str] = {}
    all_reservations = queue.get("reservations")
    all_reservations = all_reservations if isinstance(all_reservations, dict) else {}
    for reservation in all_reservations.values():
        if not isinstance(reservation, Mapping):
            continue
        key_id = reservation.get("key_id")
        provider = reservation.get("provider")
        if isinstance(key_id, str) and isinstance(provider, str):
            key_providers[key_id] = provider

    counts = {provider: 0 for provider in PROVIDER_LABELS}
    unattributed = 0
    for key_id, value in cooldowns.items():
        if not isinstance(key_id, str) or not isinstance(value, Mapping):
            continue
        until = value.get("cooldown_until")
        if (
            isinstance(until, bool)
            or not isinstance(until, (int, float))
            or not now < float(until) < float("inf")
        ):
            continue
        provider = key_providers.get(key_id)
        if provider in counts:
            counts[provider] += 1
        else:
            unattributed += 1

    return counts, unattributed


def _matched_turn_acks(
    root: Path,
    reservations: list[dict[str, Any]],
) -> tuple[dict[str, int], int]:
    """Count only ACK evidence whose task, attempt, provider and turn agree."""
    counts = {provider: 0 for provider in PROVIDER_LABELS}
    unknown = 0
    checked: set[tuple[str, int]] = set()
    for reservation in reservations:
        task_id = reservation.get("task_id")
        attempt = reservation.get("attempt")
        provider = reservation.get("provider")
        if (
            not isinstance(task_id, str)
            or not TASK_ID.fullmatch(task_id)
            or isinstance(attempt, bool)
            or not isinstance(attempt, int)
            or attempt < 1
            or provider not in PROVIDER_LABELS
            or (task_id, attempt) in checked
        ):
            continue
        checked.add((task_id, attempt))
        path = root / "tasks" / task_id / "runtime.json"
        runtime = _read_json(path, {})
        if not runtime:
            continue
        if (
            runtime.get("task_id") != task_id
            or runtime.get("attempt") != attempt
            or runtime.get("reservation_id") != reservation.get("reservation_id")
            or reservation.get("state") != "launched"
        ):
            unknown += 1
            continue
        binding = runtime.get("credential_binding")
        binding = binding if isinstance(binding, Mapping) else {}
        runtime_provider = (
            runtime.get("provider")
            or runtime.get("model_provider")
            or binding.get("provider")
        )
        if runtime_provider != provider:
            unknown += 1
            continue
        turn_id = runtime.get("turn_id")
        pending = runtime.get("pending_turn_send")
        if (
            isinstance(turn_id, str)
            and turn_id
            and isinstance(pending, Mapping)
            and pending.get("state") in {"ACK", "RECOVERED"}
            and pending.get("turn_id") == turn_id
        ):
            counts[provider] += 1
        elif isinstance(pending, Mapping) and pending:
            unknown += 1
    return counts, unknown


def api_accounting_snapshot(root: str | Path, *, now: float | None = None) -> dict[str, Any]:
    """Return counts only; never return IDs, credentials or request contents."""
    room_root = Path(root).resolve(strict=False)
    current = datetime.now(timezone.utc).timestamp() if now is None else float(now)
    try:
        queue = AdmissionStore(room_root).read_queue()
    except (AdmissionError, OSError, ValueError):
        return {
            "observed_at": datetime.fromtimestamp(current, UTC_PLUS_7)
            .replace(microsecond=0)
            .isoformat(),
            "providers": [],
            "matched_turn_acks": 0,
            "unattributed_cooldowns": 0,
            "unmatched_runtime_metadata": 0,
            "provider_http_requests": "UNKNOWN",
            "provider_quota": "UNKNOWN",
            "admission": "UNKNOWN",
            "unknowns": [
                "Không đọc được sổ admission local.",
                "Request HTTP provider chưa có counter local.",
                "Quota provider chưa có telemetry đáng tin cậy.",
            ],
        }

    reservations = _active_reservations(queue)
    capacity = _provider_capacity(room_root)
    cooldown_counts, unattributed = _cooldowns(queue, current)
    ack_counts, unmatched = _matched_turn_acks(room_root, reservations)
    active_counts = {provider: 0 for provider in PROVIDER_LABELS}
    for reservation in reservations:
        provider = reservation.get("provider")
        if provider in active_counts:
            active_counts[provider] += 1

    providers: list[dict[str, Any]] = []
    for provider in (DEEPSEEK, LOGIN):
        slot_capacity = capacity.get(provider)
        active = active_counts[provider]
        available = (
            max(0, slot_capacity - active) if slot_capacity is not None else None
        )
        providers.append(
            {
                "key": provider,
                "label": PROVIDER_LABELS[provider],
                "active_reservations": active,
                "capacity": slot_capacity,
                "available": available,
                "active_cooldowns": cooldown_counts[provider],
                "matched_turn_acks": ack_counts[provider],
                "provider_http_requests": None,
                "quota": None,
            }
        )

    unknowns = [
        "Request HTTP provider chưa có counter local.",
        "Quota provider chưa có telemetry đáng tin cậy.",
    ]
    if any(item["capacity"] is None for item in providers):
        unknowns.append("Tổng slot DeepSeek chưa có số liệu local.")
    if unattributed:
        unknowns.append("Có cooldown key chưa quy được provider.")
    if unmatched:
        unknowns.append("Có runtime turn ack không khớp đầy đủ.")

    return {
        "observed_at": datetime.fromtimestamp(current, UTC_PLUS_7)
        .replace(microsecond=0)
        .isoformat(),
        "providers": providers,
        "matched_turn_acks": sum(ack_counts.values()),
        "unattributed_cooldowns": unattributed,
        "unmatched_runtime_metadata": unmatched,
        "provider_http_requests": "UNKNOWN",
        "provider_quota": "UNKNOWN",
        "admission": "READ_ONLY_LOCAL",
        "unknowns": unknowns,
    }


def _provider_line(item: Mapping[str, Any]) -> str:
    label = escape(str(item.get("label") or "API provider"), quote=False)
    active = int(item.get("active_reservations") or 0)
    capacity = item.get("capacity")
    available = item.get("available")
    if capacity is None:
        slots = f"giữ chỗ <b>{active}</b> · slot khả dụng <b>?</b>"
    elif capacity == 0:
        slots = f"giữ chỗ <b>{active}</b> · ngừng cấp mới"
    else:
        slots = (
            f"giữ chỗ <b>{active}</b>/<b>{capacity}</b> · "
            f"khả dụng <b>{available}</b>"
        )
    cooldowns = int(item.get("active_cooldowns") or 0)
    ack = int(item.get("matched_turn_acks") or 0)
    suffix = f" · cooldown <b>{cooldowns}</b>" if cooldowns else ""
    suffix += f" · ACK lượt Host <b>{ack}</b>"
    return f"• <b>{label}</b> · {slots}{suffix}"


def render_api_accounting(snapshot: Mapping[str, Any]) -> str:
    """Render one short, ID-free message suitable for Telegram HTML."""
    observed_at = escape(str(snapshot.get("observed_at") or "UNKNOWN"), quote=False)
    lines = ["🔌 <b>API · Admission</b>", f"<i>{observed_at}</i>"]
    providers = snapshot.get("providers")
    providers = providers if isinstance(providers, list) else []
    lines.extend(
        _provider_line(item)
        for item in providers
        if isinstance(item, Mapping)
    )
    if not providers:
        lines.append("Không đọc được snapshot API local.")
    if snapshot.get("unattributed_cooldowns"):
        count = int(snapshot["unattributed_cooldowns"])
        lines.append(f"Cooldown chưa rõ provider · <b>{count}</b>")
    lines.extend([
        "Request HTTP provider · <b>UNKNOWN</b>",
        "Quota provider · <b>UNKNOWN</b>",
    ])
    return "\n".join(lines)
