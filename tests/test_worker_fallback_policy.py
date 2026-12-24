from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from devroom_worker_fallback import (  # noqa: E402
    ACTION_AUTH,
    ACTION_EXTERNAL_INPUT,
    ACTION_FALLBACK,
    ACTION_FIX_CONFIGURATION,
    ACTION_FIX_SOURCE,
    ACTION_FIX_TOOL_SCHEMA,
    ACTION_NEEDS_CLARIFICATION,
    ACTION_NO_FALLBACK,
    ACTION_OS_PERMISSION,
    ACTION_POLICY_STOP,
    ACTION_SIMULATION_ONLY,
    ACTION_WAIT,
    ACTION_WAIT_DEPENDENCY,
    ACTION_WAIT_LAB,
    AUTHENTICATION_REQUIRED,
    CONFIG_ERROR,
    DEPENDENCY_ERROR,
    EXTERNAL_INPUT_REQUIRED,
    FALLBACK_PROVIDER,
    LAB_NOT_READY,
    MODEL_CAPABILITY_LIMIT,
    MODEL_EXECUTION_FAILURE,
    OS_PERMISSION_REQUIRED,
    POLICY_RESTRICTED,
    PRIMARY_PROVIDER,
    PRODUCT_SOURCE_ERROR,
    PROVIDER_API_LIMIT,
    PROVIDER_TRANSPORT,
    RESOURCE_WAIT,
    TOOL_SCHEMA_INCOMPATIBLE,
    UNKNOWN,
    classify_failure,
    evaluate_fallback,
    successor_task_id,
)


CAPABILITY = "provider.reasoning@1"


def proof(kind, reference_id, **metadata):
    payload = {
        "kind": kind,
        "id": reference_id,
        **metadata,
    }
    return {
        **payload,
        "sha256": hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
        "immutable": True,
    }


def registry(
    *,
    primary_status="UNSUPPORTED",
    fallback_status="SUPPORTED",
    primary_capability=CAPABILITY,
    fallback_capability=CAPABILITY,
):
    return {
        "providers": {
            PRIMARY_PROVIDER: {
                "capabilities": {
                    primary_capability: {
                        "status": primary_status,
                        "empirical": True,
                        "proof_ref": proof(
                            "scoped_probe",
                            "deepseek-probe",
                            provider=PRIMARY_PROVIDER,
                            capability=primary_capability,
                            scope="task-capability",
                        ),
                    }
                }
            },
            FALLBACK_PROVIDER: {
                "capabilities": {
                    fallback_capability: {
                        "status": fallback_status,
                        "empirical": True,
                        "proof_ref": proof(
                            "scoped_probe",
                            "openai-login-probe",
                            provider=FALLBACK_PROVIDER,
                            capability=fallback_capability,
                            scope="task-capability",
                        ),
                    }
                }
            },
        }
    }


def eligible_request(category=MODEL_CAPABILITY_LIMIT):
    failure = {
        "category": category,
        "condition_key": "capability:provider.reasoning@1",
        "capability": CAPABILITY,
        "proof_ref": proof(
            "provider_limitation",
            "deepseek-limitation",
            provider=PRIMARY_PROVIDER,
            capability=CAPABILITY,
        ),
    }
    if category == PROVIDER_TRANSPORT:
        failure["condition_key"] = "transport:private-short"
        failure.pop("capability")
        failure["proof_ref"] = proof(
            "known_transport_difference",
            "transport-proof",
            provider=PRIMARY_PROVIDER,
            transport="private-short-vs-room",
        )
    elif category == PROVIDER_API_LIMIT:
        failure["condition_key"] = "provider-api:limit"
        failure.pop("capability")
        failure["proof_ref"] = proof(
            "provider_api_limit",
            "provider-api-limit",
            provider=PRIMARY_PROVIDER,
        )
    elif category == MODEL_EXECUTION_FAILURE:
        failure["condition_key"] = "execution:tool-loop"
        failure.pop("capability")
        failure["proof_ref"] = proof(
            "model_execution_failure",
            "model-execution-failure",
            provider=PRIMARY_PROVIDER,
        )
    return {
        "product_task": True,
        "source": {
            "project_id": "project-alpha",
            "work_id": "work-fallback",
            "task_id": "TASK-ALPHA",
            "attempt": 1,
            "provider": PRIMARY_PROVIDER,
            "running": False,
        },
        "failure": failure,
        "attempts": [],
        "required_capabilities": [CAPABILITY],
        "provider_registry": registry(),
        "existing_successors": [],
        "dependency": None,
    }


class WorkerFallbackPolicyTests(unittest.TestCase):
    def test_eligible_capability_failure_has_stable_successor(self):
        request = eligible_request()
        first = evaluate_fallback(request)
        reordered = copy.deepcopy(request)
        reordered = dict(reversed(list(reordered.items())))
        second = evaluate_fallback(reordered)

        self.assertTrue(first["eligible"])
        self.assertEqual(first["action"], ACTION_FALLBACK)
        self.assertEqual(first["provider"], FALLBACK_PROVIDER)
        self.assertEqual(first["category"], MODEL_CAPABILITY_LIMIT)
        self.assertEqual(first["attempts_used"], 0)
        self.assertEqual(first["successor"], second["successor"])
        self.assertEqual(
            first["successor"]["task_id"],
            successor_task_id(
                project_id="project-alpha",
                work_id="work-fallback",
                source_task_id="TASK-ALPHA",
                source_attempt=1,
            ),
        )
        self.assertEqual(first["successor"]["dependency"], None)

    def test_known_transport_difference_is_eligible(self):
        decision = evaluate_fallback(eligible_request(PROVIDER_TRANSPORT))

        self.assertTrue(decision["eligible"])
        self.assertEqual(decision["category"], PROVIDER_TRANSPORT)
        self.assertEqual(
            decision["proof_ref"]["kind"],
            "known_transport_difference",
        )

    def test_required_capabilities_are_exact_and_empirical(self):
        prefix = eligible_request()
        prefix["provider_registry"] = registry(
            fallback_capability="provider.reasoning"
        )
        prefix_decision = evaluate_fallback(prefix)
        self.assertFalse(prefix_decision["eligible"])
        self.assertIn("exact empirical record", prefix_decision["reason"])

        unknown = eligible_request()
        unknown["provider_registry"] = registry(fallback_status="UNKNOWN")
        unknown_decision = evaluate_fallback(unknown)
        self.assertFalse(unknown_decision["eligible"])
        self.assertIn("lacks exact empirical support", unknown_decision["reason"])

        non_empirical = eligible_request()
        non_empirical["provider_registry"]["providers"][FALLBACK_PROVIDER][
            "capabilities"
        ][CAPABILITY]["empirical"] = False
        non_empirical_decision = evaluate_fallback(non_empirical)
        self.assertFalse(non_empirical_decision["eligible"])
        self.assertIn("no valid evidence", non_empirical_decision["reason"])

    def test_provider_api_limit_uses_provider_specific_proof(self):
        decision = evaluate_fallback(eligible_request(PROVIDER_API_LIMIT))

        self.assertTrue(decision["eligible"])
        self.assertEqual(decision["category"], PROVIDER_API_LIMIT)
        self.assertEqual(decision["proof_ref"]["kind"], "provider_api_limit")
        self.assertEqual(decision["attempts_used"], 0)

    def test_resource_and_permission_negatives_never_fallback(self):
        cases = (
            ("RESOURCE_WAIT", "insufficient_cpu", RESOURCE_WAIT, ACTION_WAIT),
            (
                "OS_PERMISSION_REQUIRED",
                "permission_denied",
                OS_PERMISSION_REQUIRED,
                ACTION_OS_PERMISSION,
            ),
            ("permission", None, OS_PERMISSION_REQUIRED, ACTION_OS_PERMISSION),
        )
        for category, code, expected_category, expected_action in cases:
            with self.subTest(category=category):
                request = eligible_request()
                request["failure"] = {
                    "category": category,
                    "code": code,
                    "condition_key": f"negative:{category}",
                }
                decision = evaluate_fallback(request)
                self.assertFalse(decision["eligible"])
                self.assertIsNone(decision["successor"])
                self.assertEqual(decision["category"], expected_category)
                self.assertEqual(decision["action"], expected_action)

    def test_every_structured_non_fallback_category_has_its_own_action(self):
        cases = (
            ("CONFIG_ERROR", CONFIG_ERROR, ACTION_FIX_CONFIGURATION),
            ("DEPENDENCY_ERROR", DEPENDENCY_ERROR, ACTION_WAIT_DEPENDENCY),
            (
                "TOOL_SCHEMA_INCOMPATIBLE",
                TOOL_SCHEMA_INCOMPATIBLE,
                ACTION_FIX_TOOL_SCHEMA,
            ),
            (
                "OS_PERMISSION_REQUIRED",
                OS_PERMISSION_REQUIRED,
                ACTION_OS_PERMISSION,
            ),
            ("RESOURCE_WAIT", RESOURCE_WAIT, ACTION_WAIT),
            ("LAB_NOT_READY", LAB_NOT_READY, ACTION_WAIT_LAB),
            ("PRODUCT_SOURCE_ERROR", PRODUCT_SOURCE_ERROR, ACTION_FIX_SOURCE),
            (
                "AUTHENTICATION_REQUIRED",
                AUTHENTICATION_REQUIRED,
                ACTION_AUTH,
            ),
            (
                "EXTERNAL_INPUT_REQUIRED",
                EXTERNAL_INPUT_REQUIRED,
                ACTION_EXTERNAL_INPUT,
            ),
            ("POLICY_RESTRICTED", POLICY_RESTRICTED, ACTION_POLICY_STOP),
            ("not_known", UNKNOWN, ACTION_NEEDS_CLARIFICATION),
        )
        for category, expected_category, expected_action in cases:
            with self.subTest(category=category):
                request = eligible_request()
                request["failure"] = {
                    "category": category,
                    "condition_key": f"negative:{category}",
                }
                decision = evaluate_fallback(request)
                self.assertFalse(decision["eligible"])
                self.assertEqual(decision["category"], expected_category)
                self.assertEqual(decision["action"], expected_action)
                self.assertNotEqual(decision["action"], ACTION_FALLBACK)

    def test_offensive_activity_never_routes_to_login_fallback(self):
        request = eligible_request()
        request["activity_kind"] = "offensive-policy research"
        decision = evaluate_fallback(request)

        self.assertFalse(decision["eligible"])
        self.assertEqual(decision["category"], POLICY_RESTRICTED)
        self.assertEqual(decision["action"], ACTION_POLICY_STOP)

        failure = eligible_request()["failure"]
        failure["offensive"] = True
        self.assertEqual(classify_failure(failure), POLICY_RESTRICTED)

    def test_confirmed_ability_mismatch_does_not_spend_model_retries(self):
        request = eligible_request(MODEL_CAPABILITY_LIMIT)
        request["failure"].pop("condition_key")
        request["attempts"] = [
            {
                "condition_key": "capability:provider.reasoning@1",
                "technical": True,
            }
        ]
        decision = evaluate_fallback(request)

        self.assertTrue(decision["eligible"])
        self.assertEqual(decision["attempts_used"], 0)

    def test_execution_retries_stop_at_two_and_never_repeat_condition(self):
        same = eligible_request(MODEL_EXECUTION_FAILURE)
        same["attempts"] = [
            {
                "condition_key": same["failure"]["condition_key"],
                "technical": True,
            }
        ]
        same_decision = evaluate_fallback(same)
        self.assertFalse(same_decision["eligible"])
        self.assertIn("same technical condition", same_decision["reason"])

        bounded = eligible_request(MODEL_EXECUTION_FAILURE)
        bounded["attempts"] = [
            {"condition_key": "technical:a", "technical": True},
            {"condition_key": "technical:b", "technical": True},
        ]
        bounded["failure"]["attempt"] = 3
        bounded_decision = evaluate_fallback(bounded)
        self.assertFalse(bounded_decision["eligible"])
        self.assertIn("attempt limit", bounded_decision["reason"])

        second = eligible_request(MODEL_EXECUTION_FAILURE)
        second["attempts"] = [
            {"condition_key": "technical:a", "technical": True},
        ]
        second["failure"]["attempt"] = 2
        second_decision = evaluate_fallback(second)
        self.assertTrue(second_decision["eligible"])
        self.assertEqual(second_decision["attempts_used"], 2)

    def test_running_primary_requires_terminal_writer_and_released_lease(self):
        request = eligible_request()
        request["source"]["running"] = True
        missing = evaluate_fallback(request)
        self.assertFalse(missing["eligible"])
        self.assertIn("migration_evidence", missing["reason"])

        request["migration_evidence"] = {
            "writer": {
                "state": "terminal",
                "task_id": "TASK-ALPHA",
                "attempt": 1,
                "proof_ref": proof("writer_terminal", "writer-receipt"),
            },
            "lease": {
                "state": "released",
                "task_id": "TASK-ALPHA",
                "attempt": 1,
                "proof_ref": proof("lease_released", "lease-receipt"),
            },
        }
        valid = evaluate_fallback(request)
        self.assertTrue(valid["eligible"])
        self.assertEqual(valid["migration_evidence"]["writer"]["state"], "terminal")
        self.assertEqual(valid["migration_evidence"]["lease"]["state"], "released")

        request["migration_evidence"]["lease"]["state"] = "reserved"
        invalid = evaluate_fallback(request)
        self.assertFalse(invalid["eligible"])
        self.assertIn("lease.state", invalid["reason"])

    def test_duplicate_and_mismatched_successors_are_rejected(self):
        request = eligible_request()
        initial = evaluate_fallback(request)
        successor = initial["successor"]

        duplicate = eligible_request()
        duplicate["existing_successors"] = [
            {
                "task_id": successor["task_id"],
                "binding": successor["binding"],
            }
        ]
        duplicate_decision = evaluate_fallback(duplicate)
        self.assertFalse(duplicate_decision["eligible"])
        self.assertIn("duplicate fallback successor", duplicate_decision["reason"])

        mismatched = eligible_request()
        mismatched["existing_successors"] = [
            {
                "task_id": successor["task_id"],
                "binding": {
                    **successor["binding"],
                    "source_attempt": 2,
                },
            }
        ]
        mismatch_decision = evaluate_fallback(mismatched)
        self.assertFalse(mismatch_decision["eligible"])
        self.assertIn("mismatched binding", mismatch_decision["reason"])

    def test_dependency_is_only_used_for_a_real_upstream_input(self):
        same_work = eligible_request()
        same_work["dependency"] = {
            "mode": "upstream_input",
            "required": True,
            "task_id": "TASK-ALPHA",
            "proof_ref": proof("dependency_input", "source-dependency"),
        }
        same_work_decision = evaluate_fallback(same_work)
        self.assertFalse(same_work_decision["eligible"])
        self.assertIn("must not depend", same_work_decision["reason"])

        upstream = eligible_request()
        upstream["dependency"] = {
            "mode": "upstream_input",
            "required": True,
            "task_id": "UPSTREAM-TASK",
            "proof_ref": proof("dependency_input", "upstream-input"),
        }
        upstream_decision = evaluate_fallback(upstream)
        self.assertTrue(upstream_decision["eligible"])
        self.assertEqual(
            upstream_decision["successor"]["dependency"]["task_id"],
            "UPSTREAM-TASK",
        )

    def test_missing_or_mutable_proof_fails_closed(self):
        missing = eligible_request()
        missing["failure"]["proof_ref"].pop("sha256")
        missing_decision = evaluate_fallback(missing)
        self.assertFalse(missing_decision["eligible"])
        self.assertIn("proof_ref.sha256", missing_decision["reason"])

        mutable = eligible_request()
        mutable["failure"]["proof_ref"]["immutable"] = False
        mutable_decision = evaluate_fallback(mutable)
        self.assertFalse(mutable_decision["eligible"])
        self.assertIn("immutable", mutable_decision["reason"])

    def test_primary_unsupported_capability_can_use_pinned_official_docs(self):
        request = eligible_request(MODEL_CAPABILITY_LIMIT)
        docs = proof(
            "official_provider_docs",
            "deepseek-capability-docs",
            provider=PRIMARY_PROVIDER,
            capability=CAPABILITY,
            source_url="https://api-docs.deepseek.com/pinned/reasoning",
            revision="2026-12-01",
        )
        request["provider_registry"]["providers"][PRIMARY_PROVIDER]["capabilities"][
            CAPABILITY
        ] = {
            "status": "UNSUPPORTED",
            "documented": True,
            "proof_ref": docs,
        }
        request["failure"]["proof_ref"] = docs
        decision = evaluate_fallback(request)

        self.assertTrue(decision["eligible"])
        self.assertEqual(decision["proof_ref"]["kind"], "official_provider_docs")

        docs_only_login = eligible_request(MODEL_CAPABILITY_LIMIT)
        docs_only_login["provider_registry"]["providers"][FALLBACK_PROVIDER][
            "capabilities"
        ][CAPABILITY] = {
            "status": "SUPPORTED",
            "documented": True,
            "proof_ref": proof(
                "official_provider_docs",
                "openai-login-docs",
                provider=FALLBACK_PROVIDER,
                capability=CAPABILITY,
                source_url="https://platform.openai.com/docs/pinned/reasoning",
                revision="2026-12-01",
            ),
        }
        docs_only_decision = evaluate_fallback(docs_only_login)
        self.assertFalse(docs_only_decision["eligible"])
        self.assertIn("actual scoped probe", docs_only_decision["reason"])

    def test_synthetic_transport_facts_never_select_a_product_fallback(self):
        product = eligible_request(PROVIDER_TRANSPORT)
        product["facts_are_synthetic"] = True
        product_decision = evaluate_fallback(product)
        self.assertFalse(product_decision["eligible"])
        self.assertNotEqual(product_decision["action"], ACTION_FALLBACK)

        product["facts_are_synthetic"] = False
        product["deterministic_simulation"] = True
        simulated_product = evaluate_fallback(product)
        self.assertFalse(simulated_product["eligible"])
        self.assertNotEqual(simulated_product["action"], ACTION_FALLBACK)

        simulation = eligible_request(PROVIDER_TRANSPORT)
        simulation.update(
            product_task=False,
            deterministic_simulation=True,
            facts_are_synthetic=True,
        )
        simulation_decision = evaluate_fallback(simulation)
        self.assertFalse(simulation_decision["eligible"])
        self.assertEqual(simulation_decision["action"], ACTION_SIMULATION_ONLY)
        self.assertIsNone(simulation_decision["successor"])

    def test_exact_synthetic_transport_conformance_preserves_provenance(self):
        request = eligible_request(PROVIDER_TRANSPORT)
        request["failure"]["proof_ref"] = proof(
            "known_transport_difference",
            "synthetic-parity-proof",
            provider=PRIMARY_PROVIDER,
            transport="synthetic-no-provider-transport-parity",
            synthetic=True,
        )
        request.update(
            product_task=False,
            deterministic_simulation=True,
            fallback_synthetic_parity={
                "name": "synthetic-no-provider-transport-parity",
                "parity": True,
                "product": False,
                "provider": "none",
                "transport": "synthetic",
            },
            synthetic_transport_conformance={
                "name": "synthetic-no-provider-transport-parity",
                "dispatch": True,
                "boss_reviewed": True,
                "source_bound": True,
                "work_bound": True,
                "zero_network_data_risk": True,
                "no_lab_native_gui_or_product": True,
            },
        )

        decision = evaluate_fallback(request)

        self.assertTrue(decision["eligible"])
        self.assertEqual(decision["action"], ACTION_FALLBACK)
        self.assertEqual(decision["category"], PROVIDER_TRANSPORT)
        self.assertIs(decision["proof_ref"]["synthetic"], True)
        self.assertEqual(
            decision["successor"]["binding"]["source_task_id"],
            "TASK-ALPHA",
        )

        request["synthetic_transport_conformance"].pop("boss_reviewed")
        ordinary_simulation = evaluate_fallback(request)
        self.assertFalse(ordinary_simulation["eligible"])
        self.assertEqual(
            ordinary_simulation["action"],
            ACTION_SIMULATION_ONLY,
        )

    def test_synthetic_transport_context_is_exact_and_non_product(self):
        request = eligible_request(PROVIDER_TRANSPORT)
        request["failure"]["proof_ref"] = proof(
            "known_transport_difference",
            "synthetic-parity-proof",
            provider=PRIMARY_PROVIDER,
            transport="synthetic-no-provider-transport-parity",
            synthetic=True,
        )
        request.update(
            product_task=False,
            deterministic_simulation=True,
            fallback_synthetic_parity={
                "name": "synthetic-no-provider-transport-parity",
                "parity": True,
                "product": False,
                "provider": "none",
                "transport": "synthetic",
            },
            synthetic_transport_conformance={
                "name": "synthetic-no-provider-transport-parity",
                "dispatch": True,
                "boss_reviewed": True,
                "source_bound": True,
                "work_bound": True,
                "zero_network_data_risk": True,
                "no_lab_native_gui_or_product": True,
            },
        )

        request["fallback_synthetic_parity"]["network_access"] = "live"
        changed_marker = evaluate_fallback(request)
        self.assertFalse(changed_marker["eligible"])
        self.assertEqual(changed_marker["action"], ACTION_SIMULATION_ONLY)

        request["fallback_synthetic_parity"].pop("network_access")
        request["failure"]["proof_ref"]["synthetic"] = False
        changed_proof = evaluate_fallback(request)
        self.assertFalse(changed_proof["eligible"])
        self.assertEqual(changed_proof["action"], ACTION_SIMULATION_ONLY)

    def test_wrongly_typed_or_unsupported_failure_input_fails_closed(self):
        decision = evaluate_fallback(
            {
                "failure": {
                    "category": ["CONFIG_ERROR"],
                    "reason": {"unexpected": "object"},
                }
            }
        )
        self.assertFalse(decision["eligible"])
        self.assertEqual(decision["category"], UNKNOWN)
        self.assertEqual(decision["action"], ACTION_NEEDS_CLARIFICATION)

        self.assertEqual(
            classify_failure(
                {
                    "category": "MODEL_EXECUTION_FAILURE",
                    "reason": 42,
                }
            ),
            UNKNOWN,
        )
        self.assertEqual(
            classify_failure({"category": "NOT_A_SUPPORTED_CATEGORY"}),
            UNKNOWN,
        )

    def test_classification_keeps_legacy_lowercase_compatibility(self):
        self.assertEqual(
            classify_failure({"code": "permission_denied"}),
            OS_PERMISSION_REQUIRED,
        )
        self.assertEqual(
            classify_failure({"code": "unsupported_capability"}),
            MODEL_CAPABILITY_LIMIT,
        )
        self.assertEqual(
            classify_failure({"category": "config_error"}),
            CONFIG_ERROR,
        )
        self.assertEqual(
            classify_failure({"category": "LAB_NOT_READY"}),
            LAB_NOT_READY,
        )
        self.assertEqual(
            classify_failure({"code": "permission_denied_by_maybe"}),
            UNKNOWN,
        )


if __name__ == "__main__":
    unittest.main()
