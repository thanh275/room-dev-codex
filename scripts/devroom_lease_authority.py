"""Lease-authority boundaries for GATE-A legacy LAB reconciliation.

The module keeps inventory mutation out of ordinary scheduler leases.  A
legacy inventory hold can be released only by an explicit BOSS/controller
route after the exact owner task, physical environment, admission ledger,
handoff fence, and lifecycle receipt agree.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Callable, Mapping


POLICY_VERSION = 3
ACTIVE_RESERVATION_STATES = {"reserved", "launched"}
ACTIVE_HANDOFF_STATES = {"offered", "borrowed"}
SAFE_ENVIRONMENT_STATUSES = {"AVAILABLE_VERIFIED", "AVAILABLE_UNTESTED"}
RELEASE_PROOF = "boss_legacy_lifecycle_stopped"


class LeaseAuthorityError(RuntimeError):
    """Expected refusal of an unsafe lease-authority transition."""


def _read_json(path: Path, default: dict[str, Any]) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return dict(default)
    except (OSError, json.JSONDecodeError) as exc:
        raise LeaseAuthorityError(f"Unable to read {path.name}") from exc
    if not isinstance(value, dict):
        raise LeaseAuthorityError(f"{path.name} must contain a JSON object")
    return value


def _json_digest(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def policy_v3_enabled(root: str | Path) -> bool:
    """Return true only for an explicit room scheduler resource-policy v3."""

    room_root = Path(root).expanduser().resolve(strict=False)
    config = _read_json(room_root / "config" / "room.json", {})
    scheduler = config.get("scheduler", {})
    if not isinstance(scheduler, Mapping):
        raise LeaseAuthorityError("scheduler configuration must be an object")
    policy = scheduler.get("resource_policy", {})
    if not isinstance(policy, Mapping):
        raise LeaseAuthorityError("scheduler.resource_policy must be an object")
    values = (
        policy.get("version"),
        policy.get("policy_version"),
        scheduler.get("policy_version"),
    )
    return any(str(value).strip() == str(POLICY_VERSION) for value in values if value is not None)


def enforce_legacy_reserve_authority(
    inventory_path: str | Path,
    *,
    authority: str | None = None,
) -> None:
    """Reject new untyped legacy reserves after scheduler policy v3 is active.

    Non-production fixture inventories remain usable.  Production scheduler
    leases are admission records and must never be synthesized by the legacy
    inventory CLI.
    """

    path = Path(inventory_path).expanduser().resolve(strict=False)
    if path.name != "lab-inventory.json":
        return
    if not policy_v3_enabled(path.parent):
        return
    if authority in {"scheduler", "boss-handoff"}:
        raise LeaseAuthorityError(
            "Policy v3 forbids creating a legacy inventory hold from the reserve "
            "CLI; scheduler leases use AdmissionStore.try_acquire and handoffs "
            "must fence an already-existing exact hold"
        )
    raise LeaseAuthorityError(
        "Untyped standalone legacy reserve is disabled under policy v3; use "
        "AdmissionStore.try_acquire with an environment claim"
    )


def enforce_legacy_release_authority(inventory_path: str | Path) -> None:
    """Reject a standalone inventory release after policy v3 is active."""

    path = Path(inventory_path).expanduser().resolve(strict=False)
    if path.name != "lab-inventory.json":
        return
    if not policy_v3_enabled(path.parent):
        return
    raise LeaseAuthorityError(
        "Policy v3 forbids standalone legacy inventory release; use the exact "
        "BOSS/controller lab-retire route with a terminal lifecycle receipt"
    )


def active_legacy_holds(
    inventory: Mapping[str, Any],
    *,
    environment_id: str | None = None,
) -> list[dict[str, Any]]:
    values: list[dict[str, Any]] = []
    for reservation in inventory.get("reservations", []):
        if not isinstance(reservation, Mapping):
            continue
        if reservation.get("released_at"):
            continue
        if environment_id is not None and reservation.get("environment_id") != environment_id:
            continue
        values.append(dict(reservation))
    return values


def _environment_claim(environment_id: str) -> str:
    return f"lab:environment:{environment_id}"


def _active_claims_environment(reservation: Mapping[str, Any], environment_id: str) -> bool:
    claim = _environment_claim(environment_id)
    if claim in reservation.get("resource_claims", {}):
        return True
    if claim in reservation.get("lab_claims", {}):
        return True
    return claim in reservation.get("shared_resources", [])


def _assert_no_physical_consumer(
    environment: Mapping[str, Any],
    reservation: Mapping[str, Any],
    status_reader: Callable[[str], str] | None,
) -> None:
    from devroom_lab_handoff import (
        _default_utmctl_status,
        _vm_is_stopped,
        lab_handoff_control_pending,
    )

    if environment.get("kind") != "vm":
        raise LeaseAuthorityError(
            "Legacy retirement needs an approved physical consumer verifier for this LAB kind"
        )
    _vm_is_stopped(environment, status_reader or _default_utmctl_status)
    if lab_handoff_control_pending(environment) or lab_handoff_control_pending(
        reservation
    ):
        raise LeaseAuthorityError(
            "The exact legacy environment has a pending control operation or conflict"
        )


def _release_fields(
    reservation_id: str,
    *,
    lender_project: str,
    lifecycle_sha256: str,
    checkpoint_sha256: str,
    cleanup_evidence: str,
    released_at: str,
) -> dict[str, Any]:
    return {
        "released_at": released_at,
        "release_proof": RELEASE_PROOF,
        "retired_at": released_at,
        "retired_by_project": lender_project,
        "retirement_lifecycle_sha256": lifecycle_sha256,
        "retirement_checkpoint_sha256": checkpoint_sha256,
        "retirement_cleanup_evidence": cleanup_evidence,
        "retirement_reservation_id": reservation_id,
    }


def _release_matches(
    reservation: Mapping[str, Any],
    *,
    reservation_id: str,
    lender_project: str,
    lifecycle_sha256: str,
    checkpoint_sha256: str,
) -> bool:
    return bool(
        reservation.get("released_at")
        and reservation.get("release_proof") == RELEASE_PROOF
        and reservation.get("retirement_reservation_id") == reservation_id
        and reservation.get("retired_by_project") == lender_project
        and reservation.get("retirement_lifecycle_sha256") == lifecycle_sha256
        and reservation.get("retirement_checkpoint_sha256") == checkpoint_sha256
    )


def retire_legacy_hold(
    root: str | Path,
    current_record: Mapping[str, Any],
    *,
    environment_id: str,
    reservation_id: str,
    cleanup_evidence: str,
    status_reader: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Atomically retire one exact, proven-ended legacy inventory hold.

    No environment, toolchain, workspace, volume, cache, profile, database, or
    other asset is removed.  Only release metadata on the exact inventory
    reservation changes.  TTL is never consulted as proof.
    """

    from devroom_admission import AdmissionStore
    from devroom_lab import atomic_write_json, inventory_lock, load_inventory, utc_now
    from devroom_lab_handoff import (
        _assert_registry_record,
        _bounded,
        _checkpoint,
        _json_digest as handoff_json_digest,
        _registry_projects,
        _runtime_receipt,
        _safe_id,
        _task_packet,
    )
    from devroom_resources import claims

    room_root = Path(root).expanduser().resolve(strict=False)
    environment_id = _safe_id(environment_id, "environment ID")
    reservation_id = _safe_id(reservation_id, "legacy reservation ID")
    cleanup_evidence = _bounded(cleanup_evidence, "cleanup evidence")
    if not policy_v3_enabled(room_root):
        raise LeaseAuthorityError(
            "Legacy retirement is enabled only after scheduler policy v3"
        )

    projects = _registry_projects(room_root)
    lender = _assert_registry_record(current_record, projects, role="lender")
    _, checkpoint_sha256 = _checkpoint(room_root, lender, role="lender")
    store = AdmissionStore(room_root)
    inventory_path = room_root / "lab-inventory.json"

    # Every existing handoff path takes inventory before admission.  Keep that
    # order so retirement cannot deadlock with offer/return/cancel.
    with inventory_lock(inventory_path):
        inventory = load_inventory(inventory_path)
        environment = next(
            (
                item
                for item in inventory.get("environments", [])
                if isinstance(item, dict) and item.get("id") == environment_id
            ),
            None,
        )
        if not isinstance(environment, dict):
            raise LeaseAuthorityError("The exact legacy environment is not registered")
        if environment.get("status") not in SAFE_ENVIRONMENT_STATUSES:
            raise LeaseAuthorityError("The exact legacy environment is blocked or unsafe")

        active = active_legacy_holds(inventory, environment_id=environment_id)
        candidates = [
            item
            for item in inventory.get("reservations", [])
            if isinstance(item, dict)
            and item.get("environment_id") == environment_id
            and item.get("reservation_id") == reservation_id
        ]
        if len(candidates) != 1:
            raise LeaseAuthorityError("The exact legacy inventory identity is ambiguous")
        reservation = candidates[0]
        if len(active) > 1 or (
            active and active[0].get("reservation_id") != reservation_id
        ):
            raise LeaseAuthorityError(
                "The exact legacy inventory hold is not the only active owner"
            )
        owner_task = _safe_id(reservation.get("owner"), "legacy owner task")
        owner_packet, owner_digest = _task_packet(room_root, owner_task)
        if owner_packet.get("project_id") != lender.get("project_id"):
            raise LeaseAuthorityError(
                "The legacy owner task belongs to a different BOSS project"
            )

        queue = store.read_queue()
        registered = next(
            (
                item
                for item in queue.get("tasks", [])
                if item.get("task_id") == owner_task
            ),
            None,
        )
        if (
            not isinstance(registered, dict)
            or registered.get("project_id") != lender.get("project_id")
            or registered.get("attempt") != owner_packet.get("attempt")
            or registered.get("packet_sha256") != owner_digest
        ):
            raise LeaseAuthorityError(
                "The legacy owner task registration does not match its exact packet"
            )

        lifecycle = _runtime_receipt(
            room_root,
            owner_packet,
            task_id=owner_task,
            attempt=int(registered["attempt"]),
            role="lender",
        )
        if lifecycle.get("state") != "TERMINAL":
            raise LeaseAuthorityError(
                "The legacy owner lifecycle is not safely terminal; hold remains"
            )
        lifecycle_sha256 = handoff_json_digest(lifecycle)
        release_identity = {
            "environment_id": environment_id,
            "reservation_id": reservation_id,
            "owner_task": owner_task,
            "lender_project": lender["project_id"],
            "lender_generation": lender["generation"],
            "lifecycle_sha256": lifecycle_sha256,
            "checkpoint_sha256": checkpoint_sha256,
        }
        retirement_id = "LEGACY-" + _json_digest(release_identity)[:20].upper()

        with store._locked():
            state = store._read_state()
            history = state.setdefault("legacy_retirements", {})
            if not isinstance(history, dict):
                raise LeaseAuthorityError("legacy_retirements ledger is invalid")
            previous = history.get(retirement_id)
            already_released = _release_matches(
                reservation,
                reservation_id=reservation_id,
                lender_project=lender["project_id"],
                lifecycle_sha256=lifecycle_sha256,
                checkpoint_sha256=checkpoint_sha256,
            )
            if isinstance(previous, Mapping) and previous.get("state") == "RETIRED":
                if not already_released:
                    raise LeaseAuthorityError(
                        "A completed legacy retirement receipt disagrees with inventory"
                    )
                return dict(previous)
            if already_released:
                pending = (previous or {}).get("receipt") if isinstance(previous, Mapping) else None
                if (
                    not isinstance(pending, dict)
                    or previous.get("state") != "RELEASING"
                    or previous.get("receipt_sha256") != _json_digest(pending)
                    or pending.get("released_at") != reservation.get("released_at")
                ):
                    raise LeaseAuthorityError(
                        "Legacy inventory was released without a matching retirement receipt"
                    )
                history[retirement_id] = pending
                store._write_state(state)
                return dict(pending)
            _assert_no_physical_consumer(environment, reservation, status_reader)

            handoff = state.get("lab_handoffs", {}).get(environment_id)
            if isinstance(handoff, Mapping) and handoff.get("state") in ACTIVE_HANDOFF_STATES:
                raise LeaseAuthorityError(
                    "A live LAB handoff still owns the exact environment"
                )
            for active_reservation in state.get("reservations", {}).values():
                if not isinstance(active_reservation, Mapping):
                    continue
                if active_reservation.get("state") not in ACTIVE_RESERVATION_STATES:
                    continue
                if (
                    active_reservation.get("task_id") == owner_task
                    or _active_claims_environment(
                        active_reservation, environment_id
                    )
                    or _environment_claim(environment_id)
                    in claims(active_reservation)
                ):
                    raise LeaseAuthorityError(
                        "A foreign or legacy-owner admission consumer is still active"
                    )

            released_at = utc_now()
            receipt = {
                "schema_version": 1,
                "retirement_id": retirement_id,
                "state": "RETIRED",
                "environment_id": environment_id,
                "reservation_id": reservation_id,
                "legacy_owner_task": owner_task,
                "lender_project": lender["project_id"],
                "lender_generation": lender["generation"],
                "released_at": released_at,
                "release_proof": RELEASE_PROOF,
                "lifecycle_sha256": lifecycle_sha256,
                "checkpoint_sha256": checkpoint_sha256,
                "cleanup_evidence": cleanup_evidence,
                "environment_sha256": handoff_json_digest(environment),
                "deleted_assets": False,
                "ttl_used_as_proof": False,
            }
            history[retirement_id] = {
                "schema_version": 1,
                "retirement_id": retirement_id,
                "state": "RELEASING",
                "receipt": receipt,
                "receipt_sha256": _json_digest(receipt),
            }
            store._write_state(state)

            reservation.update(
                _release_fields(
                    reservation_id,
                    lender_project=lender["project_id"],
                    lifecycle_sha256=lifecycle_sha256,
                    checkpoint_sha256=checkpoint_sha256,
                    cleanup_evidence=cleanup_evidence,
                    released_at=released_at,
                )
            )
            atomic_write_json(inventory_path, inventory)

            history[retirement_id] = receipt
            store._write_state(state)
            return dict(receipt)
