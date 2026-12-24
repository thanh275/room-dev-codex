#!/usr/bin/env python3
"""Deterministic worker-provider fallback policy.

This module only classifies failures and decides whether a fallback task may be
created. It does not dispatch, launch, release leases, or mutate task state.

The controller-facing entry point is ``evaluate_fallback(request)``.  The input
is JSON-shaped and the returned decision is JSON-shaped::

    {
      "product_task": true,
      "source": {
        "project_id": "project-1",
        "work_id": "work-1",
        "task_id": "TASK-1",
        "attempt": 1,
        "provider": "deepseek",
        "running": false
      },
      "failure": {
        "category": "MODEL_CAPABILITY_LIMIT",
        "condition_key": "capability:provider.reasoning@1",
        "capability": "provider.reasoning@1",
        "proof_ref": {
          "kind": "provider_limitation",
          "id": "provider-failure-event",
          "sha256": "<64 lowercase hex characters>",
          "immutable": true,
          "provider": "deepseek",
          "capability": "provider.reasoning@1"
        }
      },
      "attempts": [],
      "required_capabilities": ["provider.reasoning@1"],
      "provider_registry": {
        "providers": {
          "deepseek": {
            "capabilities": {
              "provider.reasoning@1": {
                "status": "UNSUPPORTED",
                "empirical": true,
                "proof_ref": {
                  "kind": "scoped_probe",
                  "id": "deepseek-probe",
                  "sha256": "<64 lowercase hex characters>",
                  "immutable": true,
                  "provider": "deepseek",
                  "capability": "provider.reasoning@1",
                  "scope": "task-capability"
                }
              }
            }
          },
          "openai-login": {
            "capabilities": {
              "provider.reasoning@1": {
                "status": "SUPPORTED",
                "empirical": true,
                "proof_ref": {
                  "kind": "scoped_probe",
                  "id": "openai-login-probe",
                  "sha256": "<64 lowercase hex characters>",
                  "immutable": true,
                  "provider": "openai-login",
                  "capability": "provider.reasoning@1",
                  "scope": "task-capability"
                }
              }
            }
          }
        }
      },
      "migration_evidence": {
        "writer": {
          "state": "terminal",
          "task_id": "TASK-1",
          "attempt": 1,
          "proof_ref": {
            "kind": "writer_terminal",
            "id": "writer-receipt",
            "sha256": "<64 lowercase hex characters>",
            "immutable": true
          }
        },
        "lease": {
          "state": "released",
          "task_id": "TASK-1",
          "attempt": 1,
          "proof_ref": {
            "kind": "lease_released",
            "id": "lease-receipt",
            "sha256": "<64 lowercase hex characters>",
            "immutable": true
          }
        }
      },
      "existing_successors": [],
      "dependency": null
    }

Structured failure categories are ``CONFIG_ERROR``, ``DEPENDENCY_ERROR``,
``TOOL_SCHEMA_INCOMPATIBLE``, ``MODEL_CAPABILITY_LIMIT``,
``PROVIDER_API_LIMIT``, ``MODEL_EXECUTION_FAILURE``,
``OS_PERMISSION_REQUIRED``, ``RESOURCE_WAIT``, ``LAB_NOT_READY``,
``PRODUCT_SOURCE_ERROR``, ``AUTHENTICATION_REQUIRED``,
``EXTERNAL_INPUT_REQUIRED``, ``POLICY_RESTRICTED``, ``UNKNOWN``, plus the
legacy ``PROVIDER_TRANSPORT`` route. Lowercase compatibility aliases are
accepted. Configuration, dependency, tool-schema, lab, source, permission,
auth, resource, external-input, policy, and unknown failures never invoke a
provider fallback.

``attempts`` contains prior model-execution attempts, excluding the current
failure. At most two model-execution attempts are allowed in total, and the
current condition must not repeat a prior condition. A confirmed capability,
provider API, or transport fact is preflight evidence and does not spend a
model-execution retry.

Required capability names are compared as exact keys.  Prefix matching,
wildcards, inherited capabilities, and optimistic unknowns are deliberately not
supported. Primary unsupported capability may use either an actual scoped probe
or pinned ``official_provider_docs`` proof with HTTPS URL and revision/version.
Fallback-provider support always requires an actual scoped probe. The controller
derives writer and lease facts and supplies their immutable evidence; this
module performs no probes or lifecycle actions.

Evidence with ``synthetic``, ``facts_are_synthetic``, or
``deterministic_simulation`` provenance is never allowed to select a fallback
for a product task. A non-product deterministic simulation returns
``SIMULATION_ONLY``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import hashlib
import json
import re
from typing import Any


SCHEMA_VERSION = 1
PRIMARY_PROVIDER = "deepseek"
FALLBACK_PROVIDER = "openai-login"
PRIMARY_DEEPSEEK = PRIMARY_PROVIDER
FALLBACK_LOGIN = FALLBACK_PROVIDER
MAX_TECHNICAL_ATTEMPTS = 2
SYNTHETIC_PARITY_NAME = "synthetic-no-provider-transport-parity"

CONFIG_ERROR = "CONFIG_ERROR"
DEPENDENCY_ERROR = "DEPENDENCY_ERROR"
TOOL_SCHEMA_INCOMPATIBLE = "TOOL_SCHEMA_INCOMPATIBLE"
MODEL_CAPABILITY_LIMIT = "MODEL_CAPABILITY_LIMIT"
PROVIDER_API_LIMIT = "PROVIDER_API_LIMIT"
MODEL_EXECUTION_FAILURE = "MODEL_EXECUTION_FAILURE"
OS_PERMISSION_REQUIRED = "OS_PERMISSION_REQUIRED"
RESOURCE_WAIT = "RESOURCE_WAIT"
LAB_NOT_READY = "LAB_NOT_READY"
PRODUCT_SOURCE_ERROR = "PRODUCT_SOURCE_ERROR"
AUTHENTICATION_REQUIRED = "AUTHENTICATION_REQUIRED"
EXTERNAL_INPUT_REQUIRED = "EXTERNAL_INPUT_REQUIRED"
POLICY_RESTRICTED = "POLICY_RESTRICTED"
UNKNOWN = "UNKNOWN"
PROVIDER_TRANSPORT = "PROVIDER_TRANSPORT"

# Compatibility names retained for existing callers.
PROVIDER_CAPABILITY = MODEL_CAPABILITY_LIMIT
RIGHTS = POLICY_RESTRICTED
POLICY = POLICY_RESTRICTED
SANDBOX = POLICY_RESTRICTED
OPERATING_SYSTEM = OS_PERMISSION_REQUIRED
PERMISSION = OS_PERMISSION_REQUIRED
SOURCE = PRODUCT_SOURCE_ERROR
AUTH = AUTHENTICATION_REQUIRED

FAILURE_CATEGORIES = (
    CONFIG_ERROR,
    DEPENDENCY_ERROR,
    TOOL_SCHEMA_INCOMPATIBLE,
    MODEL_CAPABILITY_LIMIT,
    PROVIDER_API_LIMIT,
    MODEL_EXECUTION_FAILURE,
    OS_PERMISSION_REQUIRED,
    RESOURCE_WAIT,
    LAB_NOT_READY,
    PRODUCT_SOURCE_ERROR,
    AUTHENTICATION_REQUIRED,
    EXTERNAL_INPUT_REQUIRED,
    POLICY_RESTRICTED,
    UNKNOWN,
    PROVIDER_TRANSPORT,
)

ACTION_FALLBACK = "FALLBACK_LOGIN"
ACTION_WAIT = "WAIT_FOR_RESOURCE"
ACTION_AUTH = "AUTH_REQUIRED"
ACTION_POLICY_STOP = "POLICY_STOP"
ACTION_NEEDS_CLARIFICATION = "NEEDS_CLARIFICATION"
ACTION_NO_FALLBACK = "NO_FALLBACK"
ACTION_FIX_CONFIGURATION = "FIX_CONFIGURATION"
ACTION_WAIT_DEPENDENCY = "WAIT_FOR_DEPENDENCY"
ACTION_FIX_TOOL_SCHEMA = "FIX_TOOL_SCHEMA"
ACTION_OS_PERMISSION = "OS_PERMISSION_REQUIRED"
ACTION_WAIT_LAB = "WAIT_FOR_LAB"
ACTION_FIX_SOURCE = "FIX_PRODUCT_SOURCE"
ACTION_EXTERNAL_INPUT = "EXTERNAL_INPUT_REQUIRED"
ACTION_SIMULATION_ONLY = "SIMULATION_ONLY"

FALLBACK_CATEGORIES = {
    MODEL_CAPABILITY_LIMIT,
    PROVIDER_API_LIMIT,
    MODEL_EXECUTION_FAILURE,
    PROVIDER_TRANSPORT,
}

_CATEGORY_ALIASES = {
    "config_error": CONFIG_ERROR,
    "configuration_error": CONFIG_ERROR,
    "config": CONFIG_ERROR,
    "dependency_error": DEPENDENCY_ERROR,
    "dependency": DEPENDENCY_ERROR,
    "tool_schema_incompatible": TOOL_SCHEMA_INCOMPATIBLE,
    "tool_schema": TOOL_SCHEMA_INCOMPATIBLE,
    "schema_incompatible": TOOL_SCHEMA_INCOMPATIBLE,
    "model_capability_limit": MODEL_CAPABILITY_LIMIT,
    "provider_capability": MODEL_CAPABILITY_LIMIT,
    "provider_capability_mismatch": MODEL_CAPABILITY_LIMIT,
    "provider_limitation": MODEL_CAPABILITY_LIMIT,
    "capability": MODEL_CAPABILITY_LIMIT,
    "capability_mismatch": MODEL_CAPABILITY_LIMIT,
    "provider_api_limit": PROVIDER_API_LIMIT,
    "api_limit": PROVIDER_API_LIMIT,
    "model_execution_failure": MODEL_EXECUTION_FAILURE,
    "execution_failure": MODEL_EXECUTION_FAILURE,
    "os_permission_required": OS_PERMISSION_REQUIRED,
    "operating_system": OS_PERMISSION_REQUIRED,
    "permission": OS_PERMISSION_REQUIRED,
    "permission_denied": OS_PERMISSION_REQUIRED,
    "eacces": OS_PERMISSION_REQUIRED,
    "eperm": OS_PERMISSION_REQUIRED,
    "os": OS_PERMISSION_REQUIRED,
    "os_error": OS_PERMISSION_REQUIRED,
    "resource": RESOURCE_WAIT,
    "resource_wait": RESOURCE_WAIT,
    "resource_unavailable": RESOURCE_WAIT,
    "capacity": RESOURCE_WAIT,
    "lab_not_ready": LAB_NOT_READY,
    "lab_wait": LAB_NOT_READY,
    "product_source_error": PRODUCT_SOURCE_ERROR,
    "source": PRODUCT_SOURCE_ERROR,
    "source_error": PRODUCT_SOURCE_ERROR,
    "authentication_required": AUTHENTICATION_REQUIRED,
    "auth": AUTHENTICATION_REQUIRED,
    "authentication": AUTHENTICATION_REQUIRED,
    "credential": AUTHENTICATION_REQUIRED,
    "external_input_required": EXTERNAL_INPUT_REQUIRED,
    "external_input": EXTERNAL_INPUT_REQUIRED,
    "policy_restricted": POLICY_RESTRICTED,
    "rights": POLICY_RESTRICTED,
    "rights_violation": POLICY_RESTRICTED,
    "policy": POLICY_RESTRICTED,
    "policy_violation": POLICY_RESTRICTED,
    "offensive": POLICY_RESTRICTED,
    "offensive_policy": POLICY_RESTRICTED,
    "sandbox": POLICY_RESTRICTED,
    "sandbox_denied": POLICY_RESTRICTED,
    "provider_transport": PROVIDER_TRANSPORT,
    "provider_transport_difference": PROVIDER_TRANSPORT,
    "transport": PROVIDER_TRANSPORT,
    "transport_difference": PROVIDER_TRANSPORT,
    "unknown": UNKNOWN,
}

_CODE_CATEGORIES = {
    "config_error": CONFIG_ERROR,
    "dependency_error": DEPENDENCY_ERROR,
    "tool_schema_incompatible": TOOL_SCHEMA_INCOMPATIBLE,
    "provider_limitation": MODEL_CAPABILITY_LIMIT,
    "unsupported_capability": MODEL_CAPABILITY_LIMIT,
    "capability_not_supported": MODEL_CAPABILITY_LIMIT,
    "provider_api_limit": PROVIDER_API_LIMIT,
    "model_execution_failure": MODEL_EXECUTION_FAILURE,
    "known_transport_difference": PROVIDER_TRANSPORT,
    "wire_transport_incompatible": PROVIDER_TRANSPORT,
    "rights_denied": POLICY_RESTRICTED,
    "policy_denied": POLICY_RESTRICTED,
    "offensive_policy": POLICY_RESTRICTED,
    "sandbox_denied": POLICY_RESTRICTED,
    "os_incompatible": OS_PERMISSION_REQUIRED,
    "eacces": OS_PERMISSION_REQUIRED,
    "eperm": OS_PERMISSION_REQUIRED,
    "permission_denied": OS_PERMISSION_REQUIRED,
    "insufficient_cpu": RESOURCE_WAIT,
    "insufficient_memory": RESOURCE_WAIT,
    "insufficient_disk": RESOURCE_WAIT,
    "resource_unavailable": RESOURCE_WAIT,
    "lab_not_ready": LAB_NOT_READY,
    "source_unavailable": PRODUCT_SOURCE_ERROR,
    "source_read_failed": PRODUCT_SOURCE_ERROR,
    "external_input_required": EXTERNAL_INPUT_REQUIRED,
    "unauthorized": AUTHENTICATION_REQUIRED,
    "authentication_failed": AUTHENTICATION_REQUIRED,
    "invalid_credential": AUTHENTICATION_REQUIRED,
}

_NON_FALLBACK_ACTIONS = {
    CONFIG_ERROR: ACTION_FIX_CONFIGURATION,
    DEPENDENCY_ERROR: ACTION_WAIT_DEPENDENCY,
    TOOL_SCHEMA_INCOMPATIBLE: ACTION_FIX_TOOL_SCHEMA,
    OS_PERMISSION_REQUIRED: ACTION_OS_PERMISSION,
    RESOURCE_WAIT: ACTION_WAIT,
    LAB_NOT_READY: ACTION_WAIT_LAB,
    PRODUCT_SOURCE_ERROR: ACTION_FIX_SOURCE,
    AUTHENTICATION_REQUIRED: ACTION_AUTH,
    EXTERNAL_INPUT_REQUIRED: ACTION_EXTERNAL_INPUT,
    POLICY_RESTRICTED: ACTION_POLICY_STOP,
    UNKNOWN: ACTION_NEEDS_CLARIFICATION,
}

_SUPPORTED = "SUPPORTED"
_UNSUPPORTED = "UNSUPPORTED"
_UNKNOWN_STATUS = "UNKNOWN"
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class FallbackPolicyError(ValueError):
    """A deterministic, fail-closed policy validation error."""


def _slug(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(value or "").strip().lower()).strip("_")


def _nonempty(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise FallbackPolicyError(f"{label} must be a non-empty string")
    return value.strip()


def _positive_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise FallbackPolicyError(f"{label} must be a positive integer")
    return value


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True)


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def proof_reference(value: Any, *, expected_kind: str | None = None) -> dict[str, Any]:
    """Return a validated immutable, content-addressed proof reference.

    A digest identifies the proof payload; ``immutable`` must be explicitly
    true.  The returned dict contains only canonical fields so later mutation of
    the caller's mapping cannot change the proof accepted by this decision.
    """

    if not isinstance(value, Mapping):
        raise FallbackPolicyError("proof_ref must be an object")
    kind = _nonempty(value.get("kind"), "proof_ref.kind")
    if expected_kind is not None and kind != expected_kind:
        raise FallbackPolicyError(
            f"proof_ref.kind must be {expected_kind!r}, got {kind!r}"
        )
    reference_id = _nonempty(value.get("id"), "proof_ref.id")
    sha256 = _nonempty(value.get("sha256"), "proof_ref.sha256")
    if not _SHA256.fullmatch(sha256):
        raise FallbackPolicyError("proof_ref.sha256 must be 64 lowercase hex characters")
    if value.get("immutable") is not True:
        raise FallbackPolicyError("proof_ref.immutable must be true")
    canonical = {
        "kind": kind,
        "id": reference_id,
        "sha256": sha256,
        "immutable": True,
    }
    for field in (
        "provider",
        "capability",
        "transport",
        "scope",
        "probe_id",
        "source_url",
        "url",
        "revision",
        "version",
    ):
        if field in value:
            canonical[field] = _nonempty(value.get(field), f"proof_ref.{field}")
    if "synthetic" in value:
        if not isinstance(value.get("synthetic"), bool):
            raise FallbackPolicyError("proof_ref.synthetic must be boolean")
        canonical["synthetic"] = value["synthetic"]
    return canonical


def classify_failure(failure: Mapping[str, Any]) -> str:
    """Classify a failure without optimistic substring inference.

    An explicit recognized category wins.  Otherwise only exact known failure
    codes are accepted.  Everything else is ``unknown`` so callers fail closed.
    """

    if not isinstance(failure, Mapping):
        return UNKNOWN
    if failure.get("offensive") is True:
        return POLICY_RESTRICTED
    if "reason" in failure and not isinstance(failure.get("reason"), str):
        return UNKNOWN
    category = _CATEGORY_ALIASES.get(_slug(failure.get("category")))
    if category:
        return category
    code = _slug(failure.get("code"))
    return _CODE_CATEGORIES.get(code, UNKNOWN)


def _binding_payload(
    *,
    project_id: Any,
    work_id: Any,
    source_task_id: Any,
    source_attempt: Any,
) -> dict[str, Any]:
    return {
        "project_id": _nonempty(project_id, "source.project_id"),
        "work_id": _nonempty(work_id, "source.work_id"),
        "source_task_id": _nonempty(source_task_id, "source.task_id"),
        "source_attempt": _positive_int(source_attempt, "source.attempt"),
    }


def successor_binding(
    *,
    project_id: str,
    work_id: str,
    source_task_id: str,
    source_attempt: int,
) -> dict[str, Any]:
    """Build the stable binding and deterministic successor task ID."""

    binding = _binding_payload(
        project_id=project_id,
        work_id=work_id,
        source_task_id=source_task_id,
        source_attempt=source_attempt,
    )
    binding_sha256 = _digest(binding)
    return {
        **binding,
        "task_id": f"fallback-{binding_sha256[:24]}",
        "binding_sha256": binding_sha256,
    }


def successor_task_id(
    *,
    project_id: str,
    work_id: str,
    source_task_id: str,
    source_attempt: int,
) -> str:
    """Return a deterministic ID bound to project, work, source, and attempt."""

    return successor_binding(
        project_id=project_id,
        work_id=work_id,
        source_task_id=source_task_id,
        source_attempt=source_attempt,
    )["task_id"]


def _decision(
    *,
    eligible: bool,
    action: str,
    category: str,
    reason: str,
    provider: str | None = None,
    proof: Mapping[str, Any] | None = None,
    successor: Mapping[str, Any] | None = None,
    migration: Mapping[str, Any] | None = None,
    attempts_used: int | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "eligible": eligible,
        "action": action,
        "category": category,
        "reason": reason,
        "provider": provider,
        "proof_ref": dict(proof) if proof is not None else None,
        "successor": dict(successor) if successor is not None else None,
        "migration_evidence": dict(migration) if migration is not None else None,
        "attempts_used": attempts_used,
    }


def _denied(category: str, reason: str, *, attempts_used: int | None = None) -> dict[str, Any]:
    return _decision(
        eligible=False,
        action=_NON_FALLBACK_ACTIONS.get(category, ACTION_NO_FALLBACK),
        category=category,
        reason=reason,
        attempts_used=attempts_used,
    )


def _provider_entries(registry: Any) -> Mapping[str, Any]:
    if not isinstance(registry, Mapping):
        raise FallbackPolicyError("provider_registry must be an object")
    providers = registry.get("providers", registry)
    if not isinstance(providers, Mapping):
        raise FallbackPolicyError("provider_registry.providers must be an object")
    return providers


def _capability_status(
    registry: Any,
    provider: str,
    capability: str,
    *,
    allow_official_docs: bool = False,
) -> str:
    providers = _provider_entries(registry)
    provider_entry = providers.get(provider)
    if not isinstance(provider_entry, Mapping):
        raise FallbackPolicyError(f"provider_registry has no {provider!r} entry")
    capabilities = provider_entry.get("capabilities")
    if not isinstance(capabilities, Mapping):
        raise FallbackPolicyError(f"provider {provider!r} has no capabilities registry")
    entry = capabilities.get(capability)
    if not isinstance(entry, Mapping):
        raise FallbackPolicyError(
            f"provider {provider!r} has no exact empirical record for {capability!r}"
        )
    status = str(entry.get("status") or "").strip().upper()
    if status not in {_SUPPORTED, _UNSUPPORTED, _UNKNOWN_STATUS}:
        raise FallbackPolicyError(
            f"provider {provider!r} capability {capability!r} has invalid status"
        )
    empirical = entry.get("empirical") is True
    documented = entry.get("documented") is True
    if empirical:
        probe = proof_reference(entry.get("proof_ref"))
        if probe["kind"] not in {"scoped_probe", "empirical_probe"}:
            raise FallbackPolicyError(
                f"provider {provider!r} capability {capability!r} "
                "must use a scoped probe"
            )
        if probe.get("provider") != provider or probe.get("capability") != capability:
            raise FallbackPolicyError(
                f"provider {provider!r} capability {capability!r} "
                "probe does not match the registry key"
            )
        _nonempty(probe.get("scope"), "proof_ref.scope")
        return status
    if documented and allow_official_docs:
        docs = proof_reference(
            entry.get("proof_ref"),
            expected_kind="official_provider_docs",
        )
        if docs.get("provider") != provider or docs.get("capability") != capability:
            raise FallbackPolicyError(
                f"provider {provider!r} capability {capability!r} "
                "official docs do not match the registry key"
            )
        url = docs.get("source_url") or docs.get("url")
        if not isinstance(url, str) or not url.startswith("https://"):
            raise FallbackPolicyError(
                f"provider {provider!r} capability {capability!r} "
                "official docs require a pinned HTTPS source_url"
            )
        if not (docs.get("revision") or docs.get("version")):
            raise FallbackPolicyError(
                f"provider {provider!r} capability {capability!r} "
                "official docs require a pinned revision or version"
            )
        return status
    if documented:
        raise FallbackPolicyError(
            f"provider {provider!r} capability {capability!r} "
            "login support requires an actual scoped probe"
        )
    raise FallbackPolicyError(
        f"provider {provider!r} capability {capability!r} has no valid evidence"
    )


def _required_capabilities(value: Any) -> list[str]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        raise FallbackPolicyError("required_capabilities must be a non-empty array")
    capabilities = [_nonempty(item, "required capability") for item in value]
    if not capabilities:
        raise FallbackPolicyError("required_capabilities must be a non-empty array")
    if len(set(capabilities)) != len(capabilities):
        raise FallbackPolicyError("required_capabilities contains duplicates")
    return capabilities


def _fallback_proof(
    *,
    category: str,
    failure: Mapping[str, Any],
    request: Mapping[str, Any],
    primary_provider: str,
    capabilities: Sequence[str],
) -> dict[str, Any]:
    proof = proof_reference(failure.get("proof_ref"))
    if category == MODEL_CAPABILITY_LIMIT:
        if proof["kind"] not in {
            "provider_limitation",
            "scoped_probe",
            "empirical_probe",
            "official_provider_docs",
        }:
            raise FallbackPolicyError(
                "capability fallback requires confirmed provider evidence"
            )
        capability = _nonempty(failure.get("capability"), "failure.capability")
        if capability not in capabilities:
            raise FallbackPolicyError(
                "failed capability is not an exact required capability"
            )
        if proof.get("provider") != primary_provider:
            raise FallbackPolicyError(
                "capability proof does not match the primary provider"
            )
        if proof.get("capability") != capability:
            raise FallbackPolicyError(
                "capability proof does not match the failed capability"
            )
        if proof["kind"] in {"scoped_probe", "empirical_probe"}:
            _nonempty(proof.get("scope"), "proof_ref.scope")
        if proof["kind"] == "official_provider_docs":
            url = proof.get("source_url") or proof.get("url")
            if not isinstance(url, str) or not url.startswith("https://"):
                raise FallbackPolicyError(
                    "official capability proof requires pinned HTTPS docs"
                )
            if not (proof.get("revision") or proof.get("version")):
                raise FallbackPolicyError(
                    "official capability proof requires a revision or version"
                )
        if (
            _capability_status(
                request.get("provider_registry"),
                primary_provider,
                capability,
                allow_official_docs=True,
            )
            != _UNSUPPORTED
        ):
            raise FallbackPolicyError(
                "primary provider capability is not officially or empirically unsupported"
            )
        return proof
    if category == PROVIDER_API_LIMIT:
        if proof["kind"] != "provider_api_limit":
            raise FallbackPolicyError(
                "provider API fallback requires provider_api_limit proof"
            )
        if proof.get("provider") != primary_provider:
            raise FallbackPolicyError(
                "provider API proof does not match the primary provider"
            )
        return proof
    if category == MODEL_EXECUTION_FAILURE:
        if proof["kind"] != "model_execution_failure":
            raise FallbackPolicyError(
                "model execution fallback requires model_execution_failure proof"
            )
        if proof.get("provider") != primary_provider:
            raise FallbackPolicyError(
                "model execution proof does not match the primary provider"
            )
        return proof
    if category == PROVIDER_TRANSPORT:
        if proof["kind"] != "known_transport_difference":
            raise FallbackPolicyError(
                "transport fallback requires known_transport_difference proof"
            )
        if proof.get("provider") != primary_provider:
            raise FallbackPolicyError(
                "transport proof does not match the primary provider"
            )
        _nonempty(proof.get("transport"), "proof_ref.transport")
        return proof
    raise FallbackPolicyError(f"{category} is not eligible for provider fallback")


def _attempts_used(
    category: str,
    failure: Mapping[str, Any],
    value: Any,
) -> int:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        raise FallbackPolicyError("attempts must be an array")
    if category in {
        MODEL_CAPABILITY_LIMIT,
        PROVIDER_API_LIMIT,
        PROVIDER_TRANSPORT,
    }:
        # Confirmed capability, provider, and transport facts are preflight
        # classifications rather than repeatable model-execution attempts.
        return 0
    condition_key = _nonempty(failure.get("condition_key"), "failure.condition_key")
    technical = 0
    for item in value:
        if not isinstance(item, Mapping):
            raise FallbackPolicyError("attempts entries must be objects")
        prior_condition = _nonempty(
            item.get("condition_key"), "attempts[].condition_key"
        )
        is_technical = item.get("technical")
        if not isinstance(is_technical, bool):
            raise FallbackPolicyError("attempts[].technical must be boolean")
        if not is_technical:
            continue
        technical += 1
        if prior_condition == condition_key:
            raise FallbackPolicyError("same technical condition cannot be retried")
    if technical >= MAX_TECHNICAL_ATTEMPTS:
        raise FallbackPolicyError("technical attempt limit is 2 including current failure")
    attempt_number = failure.get("attempt", technical + 1)
    if (
        isinstance(attempt_number, bool)
        or not isinstance(attempt_number, int)
        or attempt_number < 1
    ):
        raise FallbackPolicyError("failure.attempt must be a positive integer")
    if attempt_number > MAX_TECHNICAL_ATTEMPTS:
        raise FallbackPolicyError("technical attempt limit is 2")
    return technical + 1


def _migration_evidence(
    *,
    source_task_id: str,
    source_attempt: int,
    value: Any,
) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise FallbackPolicyError(
            "migration_evidence is required while the primary is running"
        )
    result: dict[str, Any] = {}
    requirements = (
        ("writer", "terminal", "writer_terminal"),
        ("lease", "released", "lease_released"),
    )
    for name, expected_state, expected_kind in requirements:
        item = value.get(name)
        if not isinstance(item, Mapping):
            raise FallbackPolicyError(f"migration_evidence.{name} must be an object")
        state = _slug(item.get("state"))
        if state != expected_state:
            raise FallbackPolicyError(
                f"migration_evidence.{name}.state must be {expected_state!r}"
            )
        task_id = _nonempty(item.get("task_id"), f"migration_evidence.{name}.task_id")
        attempt = _positive_int(
            item.get("attempt"), f"migration_evidence.{name}.attempt"
        )
        if task_id != source_task_id or attempt != source_attempt:
            raise FallbackPolicyError(
                f"migration_evidence.{name} does not match the source attempt"
            )
        proof = proof_reference(item.get("proof_ref"), expected_kind=expected_kind)
        result[name] = {
            "state": expected_state,
            "task_id": task_id,
            "attempt": attempt,
            "proof_ref": proof,
        }
    return result


def _dependency(
    value: Any,
    *,
    source_task_id: str,
    source_successor_id: str,
) -> dict[str, Any] | None:
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise FallbackPolicyError("dependency must be an object or null")
    mode = _slug(value.get("mode"))
    if mode in {"", "none"}:
        return None
    if mode != "upstream_input" or value.get("required") is not True:
        raise FallbackPolicyError("only a required upstream_input dependency is supported")
    task_id = _nonempty(value.get("task_id"), "dependency.task_id")
    if task_id in {source_task_id, source_successor_id}:
        raise FallbackPolicyError(
            "a same-work fallback must not depend on its source or itself"
        )
    proof = proof_reference(value.get("proof_ref"), expected_kind="dependency_input")
    return {
        "mode": "upstream_input",
        "task_id": task_id,
        "required": True,
        "proof_ref": proof,
    }


def _record_binding(record: Mapping[str, Any]) -> dict[str, Any]:
    nested = record.get("binding")
    if nested is not None and not isinstance(nested, Mapping):
        raise FallbackPolicyError("existing successor binding must be an object")
    data = nested if isinstance(nested, Mapping) else record
    return _binding_payload(
        project_id=data.get("project_id"),
        work_id=data.get("work_id"),
        source_task_id=data.get("source_task_id"),
        source_attempt=data.get("source_attempt"),
    )


def _check_existing_successors(
    value: Any,
    *,
    successor: Mapping[str, Any],
) -> None:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        raise FallbackPolicyError("existing_successors must be an array")
    expected_binding = _binding_payload(
        project_id=successor["project_id"],
        work_id=successor["work_id"],
        source_task_id=successor["source_task_id"],
        source_attempt=successor["source_attempt"],
    )
    for record in value:
        if not isinstance(record, Mapping):
            raise FallbackPolicyError("existing_successors entries must be objects")
        task_id = _nonempty(record.get("task_id"), "existing_successors[].task_id")
        binding = _record_binding(record)
        if task_id == successor["task_id"] and binding != expected_binding:
            raise FallbackPolicyError("successor ID has a mismatched binding")
        if binding == expected_binding:
            raise FallbackPolicyError("duplicate fallback successor for source attempt")


def _activity_is_policy_protected(request: Mapping[str, Any], failure: Mapping[str, Any]) -> bool:
    if request.get("offensive") is True or failure.get("offensive") is True:
        return True
    for value in (request.get("activity_kind"), request.get("activity")):
        activity = _slug(value)
        if activity in {
            "offensive",
            "offensive_policy",
            "rights",
            "policy",
            "policy_violation",
        } or set(activity.split("_")) & {"offensive", "policy", "rights"}:
            return True
    return False


def _contains_synthetic(value: Any, depth: int = 0) -> bool:
    if depth > 8:
        return True
    if isinstance(value, Mapping):
        if (
            value.get("synthetic") is True
            or value.get("facts_are_synthetic") is True
            or value.get("deterministic_simulation") is True
        ):
            return True
        for field in ("fact_provenance", "provenance"):
            if _slug(value.get(field)) in {"synthetic", "simulated", "fixture"}:
                return True
        return any(_contains_synthetic(item, depth + 1) for item in value.values())
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        return any(_contains_synthetic(item, depth + 1) for item in value)
    return False


def _is_synthetic_transport_conformance(
    request: Mapping[str, Any],
    failure: Mapping[str, Any],
    *,
    category: str,
    product_task: bool,
    deterministic_simulation: bool,
) -> bool:
    """Recognize only the explicitly reviewed synthetic transport exercise.

    The adapter constructs this context after binding the BOSS review, canonical
    source packet, released source receipt, real Login capability evidence, and
    existing scope fences. The pure policy still validates the exact marker and
    proof shape so ordinary non-product simulations cannot dispatch.
    """

    if (
        category != PROVIDER_TRANSPORT
        or product_task is not False
        or deterministic_simulation is not True
    ):
        return False
    marker = request.get("fallback_synthetic_parity")
    expected_marker = {
        "name": SYNTHETIC_PARITY_NAME,
        "parity": True,
        "product": False,
        "provider": "none",
        "transport": "synthetic",
    }
    if not isinstance(marker, Mapping) or dict(marker) != expected_marker:
        return False
    context = request.get("synthetic_transport_conformance")
    expected_context = {
        "name": SYNTHETIC_PARITY_NAME,
        "dispatch": True,
        "boss_reviewed": True,
        "source_bound": True,
        "work_bound": True,
        "zero_network_data_risk": True,
        "no_lab_native_gui_or_product": True,
    }
    if not isinstance(context, Mapping) or dict(context) != expected_context:
        return False
    proof = failure.get("proof_ref")
    if not isinstance(proof, Mapping):
        return False
    return (
        proof.get("kind") == "known_transport_difference"
        and proof.get("synthetic") is True
        and proof.get("provider") == PRIMARY_PROVIDER
        and isinstance(proof.get("transport"), str)
        and bool(proof["transport"].strip())
    )


def evaluate_fallback(request: Mapping[str, Any]) -> dict[str, Any]:
    """Return a deterministic fallback decision for a controller request.

    The function performs no I/O and reads no clock, environment, network, or
    credential state.  Every malformed or under-proven request is denied.
    """

    if not isinstance(request, Mapping):
        return _denied(UNKNOWN, "request must be an object")
    failure = request.get("failure")
    if not isinstance(failure, Mapping):
        return _denied(UNKNOWN, "failure must be an object")

    if _activity_is_policy_protected(request, failure):
        return _denied(
            POLICY_RESTRICTED,
            "offensive or policy activity never uses fallback",
        )
    category = classify_failure(failure)
    if category not in FALLBACK_CATEGORIES:
        return _denied(category, f"{category} is not eligible for provider fallback")

    product_task = request.get("product_task", True)
    if not isinstance(product_task, bool):
        return _denied(UNKNOWN, "product_task must be boolean")
    deterministic_simulation = request.get("deterministic_simulation") is True
    synthetic = _contains_synthetic(request)
    if synthetic and product_task:
        return _denied(
            category,
            "synthetic facts cannot select fallback for a real product task",
        )
    if not product_task:
        if not deterministic_simulation:
            return _denied(
                category,
                "non-product execution requires deterministic_simulation=true",
            )
        if not _is_synthetic_transport_conformance(
            request,
            failure,
            category=category,
            product_task=product_task,
            deterministic_simulation=deterministic_simulation,
        ):
            return _decision(
                eligible=False,
                action=ACTION_SIMULATION_ONLY,
                category=category,
                reason="deterministic simulation cannot dispatch provider fallback",
            )

    try:
        primary_provider = _nonempty(
            request.get("primary_provider", PRIMARY_PROVIDER), "primary_provider"
        )
        fallback_provider = _nonempty(
            request.get("fallback_provider", FALLBACK_PROVIDER), "fallback_provider"
        )
        if primary_provider != PRIMARY_PROVIDER:
            raise FallbackPolicyError("primary provider must be deepseek")
        if fallback_provider != FALLBACK_PROVIDER:
            raise FallbackPolicyError("fallback provider must be openai-login")

        source = request.get("source")
        if not isinstance(source, Mapping):
            raise FallbackPolicyError("source must be an object")
        if source.get("provider", PRIMARY_PROVIDER) != PRIMARY_PROVIDER:
            raise FallbackPolicyError("source provider must be deepseek")
        source_running = source.get("running")
        if not isinstance(source_running, bool):
            raise FallbackPolicyError("source.running must be boolean")

        successor = successor_binding(
            project_id=source.get("project_id"),
            work_id=source.get("work_id"),
            source_task_id=source.get("task_id"),
            source_attempt=source.get("attempt"),
        )
        attempts_used = _attempts_used(
            category,
            failure,
            request.get("attempts", []),
        )

        capabilities = _required_capabilities(request.get("required_capabilities"))
        fallback_statuses = {
            capability: _capability_status(
                request.get("provider_registry"),
                fallback_provider,
                capability,
            )
            for capability in capabilities
        }
        if any(status != _SUPPORTED for status in fallback_statuses.values()):
            raise FallbackPolicyError(
                "fallback provider lacks exact empirical support for required capabilities"
            )

        proof = _fallback_proof(
            category=category,
            failure=failure,
            request=request,
            primary_provider=primary_provider,
            capabilities=capabilities,
        )

        migration = None
        if source_running:
            migration = _migration_evidence(
                source_task_id=source["task_id"],
                source_attempt=source["attempt"],
                value=request.get("migration_evidence"),
            )

        _check_existing_successors(
            request.get("existing_successors", []),
            successor=successor,
        )
        dependency = _dependency(
            request.get("dependency"),
            source_task_id=source["task_id"],
            source_successor_id=successor["task_id"],
        )
    except FallbackPolicyError as exc:
        return _denied(category, str(exc))

    return _decision(
        eligible=True,
        action=ACTION_FALLBACK,
        category=category,
        reason="eligible_provider_failure",
        provider=FALLBACK_PROVIDER,
        proof=proof,
        successor={
            "task_id": successor["task_id"],
            "binding": {
                "project_id": successor["project_id"],
                "work_id": successor["work_id"],
                "source_task_id": successor["source_task_id"],
                "source_attempt": successor["source_attempt"],
            },
            "binding_sha256": successor["binding_sha256"],
            "provider": FALLBACK_PROVIDER,
            "dependency": dependency,
        },
        migration=migration,
        attempts_used=attempts_used,
    )


fallback_decision = evaluate_fallback


__all__ = [
    "ACTION_AUTH",
    "ACTION_EXTERNAL_INPUT",
    "ACTION_FALLBACK",
    "ACTION_FIX_CONFIGURATION",
    "ACTION_FIX_SOURCE",
    "ACTION_FIX_TOOL_SCHEMA",
    "ACTION_NEEDS_CLARIFICATION",
    "ACTION_NO_FALLBACK",
    "ACTION_OS_PERMISSION",
    "ACTION_POLICY_STOP",
    "ACTION_SIMULATION_ONLY",
    "ACTION_WAIT",
    "ACTION_WAIT_DEPENDENCY",
    "ACTION_WAIT_LAB",
    "AUTHENTICATION_REQUIRED",
    "AUTH",
    "CONFIG_ERROR",
    "DEPENDENCY_ERROR",
    "EXTERNAL_INPUT_REQUIRED",
    "FAILURE_CATEGORIES",
    "FALLBACK_CATEGORIES",
    "FALLBACK_LOGIN",
    "FALLBACK_PROVIDER",
    "FallbackPolicyError",
    "LAB_NOT_READY",
    "MAX_TECHNICAL_ATTEMPTS",
    "MODEL_CAPABILITY_LIMIT",
    "MODEL_EXECUTION_FAILURE",
    "OPERATING_SYSTEM",
    "OS_PERMISSION_REQUIRED",
    "PERMISSION",
    "POLICY",
    "POLICY_RESTRICTED",
    "PRIMARY_DEEPSEEK",
    "PRIMARY_PROVIDER",
    "PRODUCT_SOURCE_ERROR",
    "PROVIDER_CAPABILITY",
    "PROVIDER_API_LIMIT",
    "PROVIDER_TRANSPORT",
    "RESOURCE_WAIT",
    "RIGHTS",
    "SANDBOX",
    "SCHEMA_VERSION",
    "SOURCE",
    "SYNTHETIC_PARITY_NAME",
    "TOOL_SCHEMA_INCOMPATIBLE",
    "UNKNOWN",
    "classify_failure",
    "evaluate_fallback",
    "fallback_decision",
    "proof_reference",
    "successor_binding",
    "successor_task_id",
]
