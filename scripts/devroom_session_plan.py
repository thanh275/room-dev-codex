#!/usr/bin/env python3
"""Bounded, dependency-only verifier for Dev Room session groups.

This module intentionally has no executor and no resource authority. It reads a
small JSON plan and, when supplied, a checkpoint. AdmissionStore remains the
source of truth for the parent task/lease and all resources.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any


SCHEMA_VERSION = 1
PLAN_KIND = "devroom-session-group"
CHECKPOINT_KIND = "devroom-session-checkpoint"
MAX_JSON_BYTES = 1_048_576
MAX_CASES = 256
MAX_RECEIPTS = 4096
VALID_RECEIPT_STATUSES = frozenset({"PASS", "FAIL", "BLOCKED", "SKIP"})
VALID_ACTORS = frozenset({"deepseek", "login"})


class SessionPlanError(ValueError):
    """Raised when a plan or checkpoint fails closed."""


def _fail(message: str) -> None:
    raise SessionPlanError(message)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _nonempty_string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        _fail(f"{field} must be a non-empty string")
    return value


def _object(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail(f"{field} must be an object")
    return value


def _array(value: Any, field: str) -> list[Any]:
    if not isinstance(value, list):
        _fail(f"{field} must be an array")
    return value


def _boolean(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        _fail(f"{field} must be a boolean")
    return value


def _required(mapping: dict[str, Any], key: str, field: str) -> Any:
    if key not in mapping:
        _fail(f"{field}.{key} is required")
    return mapping[key]


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            _fail(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def load_bounded_json(
    path: str | os.PathLike[str], *, max_bytes: int = MAX_JSON_BYTES
) -> dict[str, Any]:
    """Load one bounded JSON object, rejecting duplicate keys and trailing data."""

    source = Path(path)
    try:
        size = source.stat().st_size
    except OSError as exc:
        _fail(f"cannot stat {source}: {exc}")
    if size > max_bytes:
        _fail(f"{source} is {size} bytes; limit is {max_bytes}")
    try:
        raw = source.read_bytes()
        if len(raw) > max_bytes:
            _fail(f"{source} is {len(raw)} bytes; limit is {max_bytes}")
        text = raw.decode("utf-8")
        value = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except UnicodeDecodeError as exc:
        _fail(f"{source} is not UTF-8: {exc}")
    except json.JSONDecodeError as exc:
        _fail(f"invalid JSON in {source}: line {exc.lineno}: {exc.msg}")
    if not isinstance(value, dict):
        _fail(f"{source} must contain a JSON object")
    return value


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def plan_digest(plan: dict[str, Any]) -> str:
    stable_plan = copy.deepcopy(plan)
    stable_plan.pop("plan_digest", None)
    return hashlib.sha256(_canonical_bytes(stable_plan)).hexdigest()


def case_digest(case: dict[str, Any], artifact: Any = None) -> str:
    stable_case = copy.deepcopy(case)
    stable_case.pop("case_digest", None)
    return hashlib.sha256(_canonical_bytes({"case": stable_case, "artifact": artifact})).hexdigest()


def _safe_relative_path(value: Any, field: str) -> str:
    text = _nonempty_string(value, field)
    pure = PurePosixPath(text)
    if pure.is_absolute() or text != pure.as_posix():
        _fail(f"{field} must be a normalized relative POSIX path")
    if not pure.parts or any(part in {"", ".", ".."} for part in pure.parts):
        _fail(f"{field} must not contain empty, '.' or '..' segments")
    return text


def _validate_actor(actor: Any, field: str) -> dict[str, Any]:
    actor_obj = _object(actor, field)
    provider = _nonempty_string(_required(actor_obj, "provider", field), f"{field}.provider")
    if provider not in VALID_ACTORS:
        _fail(f"{field}.provider must be one of {sorted(VALID_ACTORS)}")
    _nonempty_string(_required(actor_obj, "worker_id", field), f"{field}.worker_id")
    return actor_obj


def _validate_environment(environment: Any, field: str) -> dict[str, Any]:
    env = _object(environment, field)
    expected_keys = {"id", "platform", "arch", "identity"}
    actual_keys = set(env)
    if actual_keys != expected_keys:
        _fail(f"{field} must contain exactly {sorted(expected_keys)}")
    for key in sorted(expected_keys):
        _nonempty_string(env[key], f"{field}.{key}")
    return env


def _validate_admission(admission: Any, cases: list[dict[str, Any]]) -> dict[str, Any]:
    field = "admission"
    obj = _object(admission, field)
    _nonempty_string(_required(obj, "parent_task_id", field), f"{field}.parent_task_id")
    lease_id = _required(obj, "lease_id", field)
    if lease_id is not None:
        _nonempty_string(lease_id, f"{field}.lease_id")
    if _required(obj, "lease_source", field) != "AdmissionStore":
        _fail(f"{field}.lease_source must be AdmissionStore")
    _boolean(
        _required(obj, "independent_groups_concurrent", field),
        f"{field}.independent_groups_concurrent",
    )
    writers = _object(_required(obj, "writers", field), f"{field}.writers")
    isolation = _nonempty_string(
        _required(writers, "isolation", f"{field}.writers"),
        f"{field}.writers.isolation",
    )
    if isolation not in {"worktree", "task-scoped"}:
        _fail(f"{field}.writers.isolation must be worktree or task-scoped")
    _boolean(writers.get("parallel_writers"), f"{field}.writers.parallel_writers")

    handoff = _object(
        _required(obj, "provider_handoff", field), f"{field}.provider_handoff"
    )
    if handoff.get("mode") != "worker-fallback":
        _fail(f"{field}.provider_handoff.mode must be worker-fallback")
    _boolean(
        handoff.get("checkpoint_required"),
        f"{field}.provider_handoff.checkpoint_required",
    )

    login = _object(_required(obj, "login", field), f"{field}.login")
    _boolean(login.get("independent"), f"{field}.login.independent")
    _boolean(
        login.get("tied_to_parent_lease"),
        f"{field}.login.tied_to_parent_lease",
    )
    if login["independent"] is not True or login["tied_to_parent_lease"] is not False:
        _fail("Login admission must be independent and not tied to the VM lease")
    if any(case["actor"]["provider"] == "login" for case in cases):
        if handoff["checkpoint_required"] is not True:
            _fail("provider handoff must preserve a checkpoint")
    return obj


def validate_plan(plan: dict[str, Any]) -> dict[str, Any]:
    """Validate a session plan and return it unchanged.

    Validation is local and deterministic. The parent lease fields are checked
    as references only; this function never contacts AdmissionStore.
    """

    plan_obj = _object(plan, "plan")
    if plan_obj.get("schema_version") != SCHEMA_VERSION:
        _fail(f"plan.schema_version must be {SCHEMA_VERSION}")
    if plan_obj.get("kind") != PLAN_KIND:
        _fail(f"plan.kind must be {PLAN_KIND}")
    _nonempty_string(plan_obj.get("project_id"), "plan.project_id")
    _nonempty_string(plan_obj.get("group_id"), "plan.group_id")
    revision = plan_obj.get("revision")
    if not _is_int(revision) or revision < 1:
        _fail("plan.revision must be a positive integer")
    if "plan_digest" in plan_obj and plan_obj["plan_digest"] != plan_digest(plan_obj):
        _fail("plan.plan_digest does not match the plan content")

    environment = _validate_environment(plan_obj.get("environment"), "environment")
    output_root = _nonempty_string(plan_obj.get("output_root"), "output_root")
    if not os.path.isabs(output_root):
        _fail("output_root must be absolute")
    if os.path.normpath(output_root) != output_root:
        _fail("output_root must be normalized")

    resources = _object(plan_obj.get("resources"), "resources")
    for key in ("cpu", "memory_mb", "disk_mb"):
        value = resources.get(key)
        if not _is_int(value) or value < 1:
            _fail(f"resources.{key} must be a positive integer")

    setup = _object(plan_obj.get("setup"), "setup")
    _boolean(setup.get("run_once"), "setup.run_once")
    if setup["run_once"] is not True:
        _fail("setup.run_once must be true")
    preflight = _array(setup.get("preflight"), "setup.preflight")
    for index, item in enumerate(preflight):
        _nonempty_string(item, f"setup.preflight[{index}]")
    login = _object(setup.get("login"), "setup.login")
    _boolean(login.get("required"), "setup.login.required")
    _boolean(login.get("run_once"), "setup.login.run_once")
    if login["run_once"] is not True:
        _fail("setup.login.run_once must be true")

    continuation = _object(plan_obj.get("continuation"), "continuation")
    if continuation.get("mode") != "resume-checkpoint":
        _fail("continuation.mode must be resume-checkpoint")
    if continuation.get("on_failure") != "continue_independent":
        _fail("continuation.on_failure must be continue_independent")
    retries = continuation.get("max_retries")
    if not _is_int(retries) or retries < 0:
        _fail("continuation.max_retries must be a non-negative integer")
    if continuation.get("rerun_completed") is not False:
        _fail("continuation.rerun_completed must be false")
    if continuation.get("preserve_checkpoint") is not True:
        _fail("continuation.preserve_checkpoint must be true")

    release = _object(plan_obj.get("release"), "release")
    criteria = _array(release.get("criteria"), "release.criteria")
    if not criteria:
        _fail("release.criteria must not be empty")
    for index, criterion in enumerate(criteria):
        _nonempty_string(criterion, f"release.criteria[{index}]")
    if release.get("preserve_evidence") is not True:
        _fail("release.preserve_evidence must be true")
    if release.get("release_once") is not True:
        _fail("release.release_once must be true")

    fairness = _object(plan_obj.get("fairness"), "fairness")
    if fairness.get("yield_supported") is not False:
        _boolean(fairness.get("yield_supported"), "fairness.yield_supported")
    if fairness.get("checkpoint_required") is not True:
        _fail("fairness.checkpoint_required must be true")

    capabilities = _object(plan_obj.get("capabilities"), "capabilities")
    if capabilities.get("executes") is not False:
        _fail("capabilities.executes must be false")
    if capabilities.get("reserves_resources") is not False:
        _fail("capabilities.reserves_resources must be false")

    cases_raw = _array(plan_obj.get("cases"), "cases")
    if not cases_raw or len(cases_raw) > MAX_CASES:
        _fail(f"cases must contain 1..{MAX_CASES} items")

    seen_ids: set[str] = set()
    seen_outputs: set[str] = set()
    cases: list[dict[str, Any]] = []
    for index, case_raw in enumerate(cases_raw):
        case_field = f"cases[{index}]"
        case = _object(case_raw, case_field)
        case_id = _nonempty_string(case.get("case_id"), f"{case_field}.case_id")
        if case_id in seen_ids:
            _fail(f"duplicate case_id: {case_id}")
        seen_ids.add(case_id)

        dependencies = _array(case.get("depends_on"), f"{case_field}.depends_on")
        dep_seen: set[str] = set()
        for dep_index, dependency in enumerate(dependencies):
            dep_field = f"{case_field}.depends_on[{dep_index}]"
            dep_id = _nonempty_string(dependency, dep_field)
            if dep_id in dep_seen:
                _fail(f"{case_field} repeats dependency {dep_id}")
            dep_seen.add(dep_id)
            if dep_id not in seen_ids or dep_id == case_id:
                _fail(f"{case_field} dependency must reference an earlier unique case")

        _nonempty_string(case.get("oracle"), f"{case_field}.oracle")
        _nonempty_string(case.get("writer_id"), f"{case_field}.writer_id")
        _validate_actor(case.get("actor"), f"{case_field}.actor")

        gui = _boolean(case.get("gui"), f"{case_field}.gui")
        if gui:
            gui_scope = _nonempty_string(
                case.get("gui_scope"), f"{case_field}.gui_scope"
            )
            if "\x00" in gui_scope:
                _fail(f"{case_field}.gui_scope contains NUL")

        clean_state = case.get("required_state") == "clean"
        destructive = _boolean(case.get("destructive"), f"{case_field}.destructive")
        isolated = _boolean(case.get("isolated"), f"{case_field}.isolated")
        is_last = index == len(cases_raw) - 1
        if (clean_state or destructive) and not (isolated or is_last):
            _fail(
                f"{case_field} requires clean/destructive state; mark it isolated or last"
            )
        if "setup" in case or "login" in case or "bootstrap" in case:
            _fail(f"{case_field} must not perform setup/login/bootstrap")

        output_dir = _safe_relative_path(
            case.get("output_dir"), f"{case_field}.output_dir"
        )
        if output_dir in seen_outputs:
            _fail(f"duplicate case output_dir: {output_dir}")
        seen_outputs.add(output_dir)

        case_continuation = _object(
            case.get("continuation"), f"{case_field}.continuation"
        )
        if case_continuation.get("preserve_state") is not True:
            _fail(f"{case_field}.continuation.preserve_state must be true")
        if case_continuation.get("on_failure") != "continue_independent":
            _fail(
                f"{case_field}.continuation.on_failure must be continue_independent"
            )
        cases.append(case)

    _validate_admission(plan_obj.get("admission"), cases)
    if any(case["actor"]["provider"] == "login" for case in cases):
        if login["required"] is not True:
            _fail("setup.login.required must be true when a case uses Login")

    if environment["id"] == "":
        _fail("environment.id must be non-empty")
    return plan_obj


def _case_map(plan: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in plan["cases"]}


def _validate_evidence_path(case: dict[str, Any], value: Any, field: str) -> str:
    relative = _safe_relative_path(value, field)
    case_output = PurePosixPath(case["output_dir"])
    evidence_path = PurePosixPath(relative)
    if case_output not in evidence_path.parents:
        _fail(f"{field} must be strictly inside {case['output_dir']}")
    return relative


def _validate_receipt(
    receipt: Any,
    index: int,
    plan: dict[str, Any],
    cases: dict[str, dict[str, Any]],
    checkpoint_revision: int,
) -> dict[str, Any]:
    field = f"checkpoint.receipts[{index}]"
    obj = _object(receipt, field)
    sequence = obj.get("sequence")
    if not _is_int(sequence) or sequence != index + 1:
        _fail(f"{field}.sequence must be {index + 1}")
    case_id = _nonempty_string(_required(obj, "case_id", field), f"{field}.case_id")
    status = _nonempty_string(_required(obj, "status", field), f"{field}.status")
    if status not in VALID_RECEIPT_STATUSES:
        _fail(f"{field}.status must be one of {sorted(VALID_RECEIPT_STATUSES)}")
    receipt_revision = obj.get("plan_revision")
    if not _is_int(receipt_revision) or receipt_revision < 1:
        _fail(f"{field}.plan_revision must be a positive integer")
    if receipt_revision > checkpoint_revision:
        _fail(f"{field}.plan_revision cannot exceed the checkpoint revision")
    digest = _nonempty_string(obj.get("case_digest"), f"{field}.case_digest")
    if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
        _fail(f"{field}.case_digest must be lowercase SHA-256")
    actor = _validate_actor(obj.get("actor"), f"{field}.actor")
    if status != "PASS":
        _nonempty_string(obj.get("reason"), f"{field}.reason")
    if case_id not in cases:
        if receipt_revision == plan["revision"]:
            _fail(f"{field}.case_id is not in the current plan revision")
        _nonempty_string(obj.get("writer_id"), f"{field}.writer_id")
        _safe_relative_path(obj.get("evidence"), f"{field}.evidence")
        return obj
    case = cases[case_id]
    if receipt_revision < plan["revision"] and digest != case_digest(case, plan.get("artifact")):
        _nonempty_string(obj.get("writer_id"), f"{field}.writer_id")
        _safe_relative_path(obj.get("evidence"), f"{field}.evidence")
        return obj
    if obj.get("writer_id") != case["writer_id"]:
        _fail(f"{field}.writer_id does not match the case")
    if actor != case["actor"]:
        _fail(f"{field}.actor does not match the case")
    _validate_evidence_path(case, obj.get("evidence"), f"{field}.evidence")
    return obj


def validate_checkpoint(
    plan: dict[str, Any], checkpoint: dict[str, Any]
) -> dict[str, Any]:
    """Verify checkpoint identity and append-only receipt structure."""

    validate_plan(plan)
    obj = _object(checkpoint, "checkpoint")
    if obj.get("schema_version") != SCHEMA_VERSION:
        _fail(f"checkpoint.schema_version must be {SCHEMA_VERSION}")
    if obj.get("kind") != CHECKPOINT_KIND:
        _fail(f"checkpoint.kind must be {CHECKPOINT_KIND}")
    if obj.get("project_id") != plan["project_id"]:
        _fail("checkpoint.project_id does not match the plan")
    if obj.get("group_id") != plan["group_id"]:
        _fail("checkpoint.group_id does not match the plan")
    if obj.get("environment") != plan["environment"]:
        _fail("checkpoint environment/arch/identity does not exactly match the plan")
    if obj.get("output_root") != plan["output_root"]:
        _fail("checkpoint.output_root does not match the plan")

    checkpoint_revision = obj.get("plan_revision")
    if not _is_int(checkpoint_revision) or checkpoint_revision < 1:
        _fail("checkpoint.plan_revision must be a positive integer")
    if checkpoint_revision > plan["revision"]:
        _fail("checkpoint.plan_revision cannot exceed the current plan")
    digest = _nonempty_string(obj.get("plan_digest"), "checkpoint.plan_digest")
    if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
        _fail("checkpoint.plan_digest must be lowercase SHA-256")
    if checkpoint_revision == plan["revision"] and digest != plan_digest(plan):
        _fail("checkpoint plan digest does not match the current revision")

    parent = _object(obj.get("parent"), "checkpoint.parent")
    if parent.get("task_id") != plan["admission"]["parent_task_id"]:
        _fail("checkpoint parent task does not match the plan")
    if not parent.get("lease_id") or parent["lease_id"] != plan["admission"]["lease_id"]:
        _fail("checkpoint parent lease does not match the plan")
    if parent.get("lease_source") != "AdmissionStore":
        _fail("checkpoint parent lease source must be AdmissionStore")

    receipts_raw = _array(obj.get("receipts"), "checkpoint.receipts")
    if len(receipts_raw) > MAX_RECEIPTS:
        _fail(f"checkpoint.receipts exceeds {MAX_RECEIPTS} items")
    cases = _case_map(plan)
    seen_sequences: set[int] = set()
    for index, receipt_raw in enumerate(receipts_raw):
        receipt = _validate_receipt(
            receipt_raw, index, plan, cases, checkpoint_revision
        )
        if receipt["sequence"] in seen_sequences:
            _fail("checkpoint receipt sequences must be unique")
        seen_sequences.add(receipt["sequence"])

    fairness_yield = obj.get("fairness_yield")
    if fairness_yield is not None:
        _validate_fairness_yield(plan, fairness_yield)
    return obj


def _validate_fairness_yield(plan: dict[str, Any], value: Any) -> dict[str, Any]:
    field = "checkpoint.fairness_yield"
    obj = _object(value, field)
    yielded = _boolean(_required(obj, "yielded", field), f"{field}.yielded")
    if not yielded:
        return obj
    for key in (
        "checkpoint_saved",
        "resources_released",
        "active_work_preserved",
        "evidence_preserved",
    ):
        if _required(obj, key, field) is not True:
            _fail(f"{field}.{key} must be true for a yielded group")
    safe_index = obj.get("safe_case_index")
    if not _is_int(safe_index) or not 0 <= safe_index <= len(plan["cases"]):
        _fail(f"{field}.safe_case_index is outside the ordered case list")
    pending = _array(obj.get("pending_case_ids"), f"{field}.pending_case_ids")
    case_ids = [case["case_id"] for case in plan["cases"]]
    if len(set(pending)) != len(pending):
        _fail(f"{field}.pending_case_ids contains duplicates")
    if any(case_id not in case_ids for case_id in pending):
        _fail(f"{field}.pending_case_ids contains an unknown case")
    return obj


def _latest_receipts(checkpoint: dict[str, Any]) -> dict[str, dict[str, Any]]:
    latest: dict[str, dict[str, Any]] = {}
    for receipt in checkpoint["receipts"]:
        latest[receipt["case_id"]] = receipt
    return latest


def resume_plan(
    plan: dict[str, Any], checkpoint: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Return dependency-only resume state without executing any case."""

    validate_plan(plan)
    if checkpoint is None:
        latest: dict[str, dict[str, Any]] = {}
        yield_state = "absent"
        checkpoint_revision: int | None = None
    else:
        validate_checkpoint(plan, checkpoint)
        latest = _latest_receipts(checkpoint)
        yield_state = (
            "verified"
            if (checkpoint.get("fairness_yield") or {}).get("yielded") is True
            else "not_yielded"
        )
        checkpoint_revision = checkpoint["plan_revision"]

    completed: list[str] = []
    carried_forward: list[str] = []
    changed_after_receipt: list[str] = []
    skipped: list[str] = []
    exhausted: list[str] = []
    ready: list[str] = []
    dependency_blocked: list[str] = []

    for case in plan["cases"]:
        case_id = case["case_id"]
        receipt = latest.get(case_id)
        digest = case_digest(case, plan.get("artifact"))
        missing_dependencies = [
            dependency for dependency in case["depends_on"] if dependency not in completed
        ]
        current_pass = (
            receipt is not None
            and receipt["status"] == "PASS"
            and receipt["case_digest"] == digest
            and not missing_dependencies
        )
        if current_pass:
            completed.append(case_id)
            if receipt["plan_revision"] < plan["revision"]:
                carried_forward.append(case_id)
            continue
        if receipt is not None and receipt["case_digest"] != digest:
            changed_after_receipt.append(case_id)
        if receipt is not None and receipt["status"] == "SKIP" and receipt["case_digest"] == digest:
            skipped.append(case_id)
            continue
        attempts = sum(
            row["case_id"] == case_id and row["case_digest"] == digest
            and row["status"] == "FAIL"
            for row in (checkpoint or {}).get("receipts", [])
        )
        if attempts > plan["continuation"]["max_retries"]:
            exhausted.append(case_id)
            continue
        if missing_dependencies:
            dependency_blocked.append(case_id)
        else:
            ready.append(case_id)

    if ready:
        next_action = "execute_ready_cases"
    elif dependency_blocked:
        next_action = "resolve_dependency_or_record_blocked"
    elif skipped or exhausted:
        next_action = "review_case_outcomes"
    else:
        next_action = "release_group"

    return {
        "schema_version": SCHEMA_VERSION,
        "project_id": plan["project_id"],
        "group_id": plan["group_id"],
        "plan_revision": plan["revision"],
        "checkpoint_revision": checkpoint_revision,
        "plan_digest": plan_digest(plan),
        "completed_case_ids": completed,
        "carried_forward_case_ids": carried_forward,
        "changed_after_receipt_case_ids": changed_after_receipt,
        "skipped_case_ids": skipped,
        "exhausted_case_ids": exhausted,
        "ready_case_ids": ready,
        "dependency_blocked_case_ids": dependency_blocked,
        "fairness_yield": yield_state,
        "setup_actions": 1,
        "login_actions": 1 if plan["setup"]["login"]["required"] else 0,
        "next_action": next_action,
    }


def append_receipt(
    plan: dict[str, Any],
    checkpoint: dict[str, Any],
    *,
    case_id: str,
    status: str,
    evidence: str,
    reason: str | None = None,
) -> dict[str, Any]:
    """Append one receipt in memory and return a new checkpoint.

    Existing receipt objects are copied verbatim. The caller is responsible for
    an atomic write if persistence is desired.
    """

    validate_plan(plan)
    validate_checkpoint(plan, checkpoint)
    if status not in VALID_RECEIPT_STATUSES:
        _fail(f"status must be one of {sorted(VALID_RECEIPT_STATUSES)}")
    cases = _case_map(plan)
    if case_id not in cases:
        _fail(f"unknown case_id: {case_id}")
    case = cases[case_id]
    _validate_evidence_path(case, evidence, "receipt.evidence")
    current = resume_plan(plan, checkpoint)
    if status in {"PASS", "FAIL"} and case_id not in current["ready_case_ids"]:
        _fail("PASS/FAIL requires a ready case with satisfied dependencies and retry budget")
    if status != "PASS" and not reason:
        _fail("non-PASS receipts require a reason")

    updated = copy.deepcopy(checkpoint)
    receipt: dict[str, Any] = {
        "sequence": len(updated["receipts"]) + 1,
        "case_id": case_id,
        "status": status,
        "plan_revision": plan["revision"],
        "case_digest": case_digest(case, plan.get("artifact")),
        "writer_id": case["writer_id"],
        "actor": copy.deepcopy(case["actor"]),
        "evidence": evidence,
    }
    if reason:
        receipt["reason"] = reason
    updated["receipts"].append(receipt)
    updated.update(plan_revision=plan["revision"], plan_digest=plan_digest(plan))
    validate_checkpoint(plan, updated)
    return updated


def empty_checkpoint(plan: dict[str, Any]) -> dict[str, Any]:
    validate_plan(plan)
    if not plan["admission"]["lease_id"]:
        _fail("An admitted parent lease is required to start a checkpoint")
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": CHECKPOINT_KIND,
        "project_id": plan["project_id"],
        "group_id": plan["group_id"],
        "plan_revision": plan["revision"],
        "plan_digest": plan_digest(plan),
        "environment": copy.deepcopy(plan["environment"]),
        "output_root": plan["output_root"],
        "parent": {
            "task_id": plan["admission"]["parent_task_id"],
            "lease_id": plan["admission"]["lease_id"],
            "lease_source": "AdmissionStore",
        },
        "receipts": [],
    }


def rebind_checkpoint(
    old_plan: dict[str, Any],
    checkpoint: dict[str, Any],
    new_plan: dict[str, Any],
    reservations: dict[str, Any],
) -> dict[str, Any]:
    """Resume on a new grant while preserving the reviewed case receipts."""
    validate_checkpoint(old_plan, checkpoint)
    validate_plan(new_plan)
    for field in ("project_id", "group_id", "output_root"):
        if new_plan[field] != old_plan[field]:
            _fail(f"Continuation must preserve {field}")
    for field in ("id", "platform", "arch"):
        if new_plan["environment"][field] != old_plan["environment"][field]:
            _fail(f"Continuation must preserve environment {field}")
    if new_plan["revision"] <= old_plan["revision"]:
        _fail("Continuation must increase the plan revision")
    if new_plan.get("artifact") != old_plan.get("artifact"):
        _fail("Artifact changes need a separate reviewed plan and case applicability review")
    old_id = old_plan["admission"]["lease_id"]
    new_id = new_plan["admission"]["lease_id"]
    if not new_id or old_id == new_id:
        _fail("Continuation requires two distinct scheduler leases")
    for plan, lease_id, state in (
        (old_plan, old_id, "released"),
        (new_plan, new_id, "launched"),
    ):
        reservation = reservations.get(lease_id) or {}
        if (
            reservation.get("state") != state
            or reservation.get("project_id") != plan["project_id"]
            or reservation.get("task_id") != plan["admission"]["parent_task_id"]
        ):
            _fail(f"Scheduler did not verify the {state} parent lease")
    result = empty_checkpoint(new_plan)
    result["receipts"] = copy.deepcopy(checkpoint["receipts"])
    result["previous_binding"] = {
        "plan_digest": plan_digest(old_plan),
        "lease_id": old_id,
        "environment": copy.deepcopy(old_plan["environment"]),
    }
    validate_checkpoint(new_plan, result)
    return result


def atomic_write_json(path: str | os.PathLike[str], value: Any) -> None:
    """Write JSON atomically in the target directory."""

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(
        value, ensure_ascii=False, indent=2, sort_keys=False
    ).encode("utf-8") + b"\n"
    fd, temp_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=target.parent
    )
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, target)
    except BaseException:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass
        raise


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validate/resume Dev Room session plans without executing them"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate_parser = subparsers.add_parser("validate")
    validate_parser.add_argument("--plan", required=True)
    validate_parser.add_argument("--checkpoint")

    resume_parser = subparsers.add_parser("resume")
    resume_parser.add_argument("--plan", required=True)
    resume_parser.add_argument("--checkpoint")

    init_parser = subparsers.add_parser("init-checkpoint")
    init_parser.add_argument("--plan", required=True)

    rebind_parser = subparsers.add_parser("rebind")
    rebind_parser.add_argument("--old-plan", required=True)
    rebind_parser.add_argument("--plan", required=True)
    rebind_parser.add_argument("--checkpoint", required=True)

    receipt_parser = subparsers.add_parser("append-receipt")
    receipt_parser.add_argument("--plan", required=True)
    receipt_parser.add_argument("--checkpoint", required=True)
    receipt_parser.add_argument("--case-id", required=True)
    receipt_parser.add_argument("--status", required=True, choices=sorted(VALID_RECEIPT_STATUSES))
    receipt_parser.add_argument("--evidence", required=True)
    receipt_parser.add_argument("--reason")
    receipt_parser.add_argument("--in-place", action="store_true")
    return parser


def _json_print(value: Any) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        plan = load_bounded_json(args.plan)
        if args.command == "validate":
            validate_plan(plan)
            checkpoint = (
                load_bounded_json(args.checkpoint) if args.checkpoint else None
            )
            if checkpoint is not None:
                validate_checkpoint(plan, checkpoint)
            _json_print(
                {
                    "status": "VALID",
                    "project_id": plan["project_id"],
                    "group_id": plan["group_id"],
                    "revision": plan["revision"],
                    "plan_digest": plan_digest(plan),
                    "checkpoint_checked": checkpoint is not None,
                    "capabilities": {
                        "executes": False,
                        "reserves_resources": False,
                    },
                }
            )
            return 0
        if args.command == "resume":
            checkpoint = (
                load_bounded_json(args.checkpoint) if args.checkpoint else None
            )
            _json_print(resume_plan(plan, checkpoint))
            return 0
        if args.command == "init-checkpoint":
            _json_print(empty_checkpoint(plan))
            return 0
        if args.command == "rebind":
            from devroom_admission import AdmissionStore
            checkpoint = load_bounded_json(args.checkpoint)
            root = Path(__file__).resolve().parent.parent
            reservations = AdmissionStore(root).read_queue()["reservations"]
            _json_print(rebind_checkpoint(
                load_bounded_json(args.old_plan), checkpoint, plan, reservations
            ))
            return 0
        if args.command == "append-receipt":
            checkpoint = load_bounded_json(args.checkpoint)
            evidence_root = Path(plan["output_root"]).resolve()
            evidence = (evidence_root / args.evidence).resolve()
            if not evidence.is_relative_to(evidence_root) or not evidence.is_file():
                _fail("Receipt needs an existing evidence file inside the output root")
            updated = append_receipt(
                plan,
                checkpoint,
                case_id=args.case_id,
                status=args.status,
                evidence=args.evidence,
                reason=args.reason,
            )
            if args.in_place:
                atomic_write_json(args.checkpoint, updated)
            _json_print(updated)
            return 0
    except (OSError, SessionPlanError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
