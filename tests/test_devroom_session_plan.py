from __future__ import annotations

import copy
import json
import tempfile
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "scripts"))
import devroom_session_plan as planner


TEMPLATE = ROOT.parent / "templates" / "session-group.json"


def fixture_cases() -> list[dict]:
    actor = {"provider": "deepseek", "worker_id": "deepseek-primary"}
    return [
        {
            "case_id": "S01",
            "depends_on": [],
            "oracle": "one setup/login for the group",
            "writer_id": "writer-a",
            "gui": False,
            "actor": actor,
            "required_state": "clean",
            "destructive": False,
            "isolated": True,
            "output_dir": "S01",
            "continuation": {
                "preserve_state": True,
                "on_failure": "continue_independent",
            },
        },
        {
            "case_id": "S02",
            "depends_on": ["S01"],
            "oracle": "failed case does not stop independent work",
            "writer_id": "writer-a",
            "gui": False,
            "actor": actor,
            "required_state": "shared",
            "destructive": False,
            "isolated": False,
            "output_dir": "S02",
            "continuation": {
                "preserve_state": True,
                "on_failure": "continue_independent",
            },
        },
        {
            "case_id": "S03",
            "depends_on": ["S02"],
            "oracle": "dependent case blocks truthfully",
            "writer_id": "writer-b",
            "gui": False,
            "actor": actor,
            "required_state": "shared",
            "destructive": False,
            "isolated": False,
            "output_dir": "S03",
            "continuation": {
                "preserve_state": True,
                "on_failure": "continue_independent",
            },
        },
        {
            "case_id": "S04",
            "depends_on": ["S01"],
            "oracle": "independent branch stays ready",
            "writer_id": "writer-c",
            "gui": True,
            "gui_scope": "host:fixture-window",
            "actor": actor,
            "required_state": "shared",
            "destructive": False,
            "isolated": False,
            "output_dir": "S04",
            "continuation": {
                "preserve_state": True,
                "on_failure": "continue_independent",
            },
        },
        {
            "case_id": "S06",
            "depends_on": ["S01"],
            "oracle": "destructive state is last",
            "writer_id": "writer-a",
            "gui": False,
            "actor": actor,
            "required_state": "clean",
            "destructive": True,
            "isolated": False,
            "output_dir": "S06",
            "continuation": {
                "preserve_state": True,
                "on_failure": "continue_independent",
            },
        },
    ]


def make_plan(**changes) -> dict:
    plan = {
        "schema_version": 1,
        "kind": "devroom-session-group",
        "project_id": "fixture-project",
        "group_id": "fixture-group",
        "revision": 1,
        "environment": {
            "id": "host-fixture",
            "platform": "host",
            "arch": "arm64",
            "identity": "runner-a",
        },
        "admission": {
            "parent_task_id": "TASK-FIXTURE",
            "lease_id": "lease-task-fixture-1",
            "lease_source": "AdmissionStore",
            "independent_groups_concurrent": True,
            "writers": {"isolation": "worktree", "parallel_writers": True},
            "provider_handoff": {
                "mode": "worker-fallback",
                "checkpoint_required": True,
            },
            "login": {"independent": True, "tied_to_parent_lease": False},
        },
        "resources": {"cpu": 2, "memory_mb": 2048, "disk_mb": 512},
        "setup": {
            "run_once": True,
            "preflight": ["verify identity"],
            "login": {"required": True, "run_once": True},
        },
        "output_root": str(ROOT / "session-fixture"),
        "continuation": {
            "mode": "resume-checkpoint",
            "on_failure": "continue_independent",
            "max_retries": 1,
            "rerun_completed": False,
            "preserve_checkpoint": True,
        },
        "release": {
            "criteria": ["no ready case remains", "evidence is preserved"],
            "preserve_evidence": True,
            "release_once": True,
        },
        "fairness": {"yield_supported": True, "checkpoint_required": True},
        "capabilities": {"executes": False, "reserves_resources": False},
        "cases": fixture_cases(),
    }
    plan.update(changes)
    return plan


def add_receipt(plan, checkpoint, case_id, status, reason=None):
    case = planner._case_map(plan)[case_id]
    return planner.append_receipt(
        plan,
        checkpoint,
        case_id=case_id,
        status=status,
        evidence=f"{case['output_dir']}/case-result.json",
        reason=reason,
    )


class SessionPlanTests(unittest.TestCase):
    def test_s01_one_group_has_one_setup_and_login(self):
        plan = make_plan()
        planner.validate_plan(plan)
        resumed = planner.resume_plan(plan)
        self.assertEqual(resumed["setup_actions"], 1)
        self.assertEqual(resumed["login_actions"], 1)
        self.assertEqual(
            resumed["ready_case_ids"], ["S01"]
        )
        self.assertEqual(
            resumed["dependency_blocked_case_ids"], ["S02", "S03", "S04", "S06"]
        )

        invalid = copy.deepcopy(plan)
        invalid["cases"][1]["setup"] = {"run_once": True}
        with self.assertRaisesRegex(planner.SessionPlanError, "must not perform setup"):
            planner.validate_plan(invalid)

    def test_s02_failure_continues_independent_and_blocks_dependents(self):
        plan = make_plan()
        checkpoint = planner.empty_checkpoint(plan)
        checkpoint = add_receipt(plan, checkpoint, "S01", "PASS")
        checkpoint = add_receipt(plan, checkpoint, "S02", "FAIL", "fixture failure")
        checkpoint = add_receipt(plan, checkpoint, "S03", "BLOCKED", "S02 failed")
        resumed = planner.resume_plan(plan, checkpoint)
        self.assertEqual(resumed["completed_case_ids"], ["S01"])
        self.assertEqual(resumed["ready_case_ids"], ["S02", "S04", "S06"])
        self.assertEqual(resumed["dependency_blocked_case_ids"], ["S03"])
        self.assertEqual(resumed["setup_actions"], 1)

    def test_s03_login_handoff_is_independent_and_checkpointed(self):
        plan = make_plan()
        plan["cases"][2]["actor"] = {
            "provider": "login",
            "worker_id": "chatgpt-login",
        }
        planner.validate_plan(plan)

        invalid = copy.deepcopy(plan)
        invalid["admission"]["provider_handoff"]["mode"] = "restart-vm"
        with self.assertRaisesRegex(planner.SessionPlanError, "worker-fallback"):
            planner.validate_plan(invalid)

        invalid = copy.deepcopy(plan)
        invalid["admission"]["login"]["tied_to_parent_lease"] = True
        with self.assertRaisesRegex(planner.SessionPlanError, "independent"):
            planner.validate_plan(invalid)

    def test_s04_fairness_yield_requires_truthful_safe_checkpoint(self):
        plan = make_plan()
        checkpoint = planner.empty_checkpoint(plan)
        checkpoint = add_receipt(plan, checkpoint, "S01", "PASS")
        checkpoint["fairness_yield"] = {
            "yielded": True,
            "checkpoint_saved": True,
            "resources_released": True,
            "active_work_preserved": True,
            "evidence_preserved": True,
            "safe_case_index": 1,
            "pending_case_ids": ["S02", "S03", "S04", "S06"],
        }
        resumed = planner.resume_plan(plan, checkpoint)
        self.assertEqual(resumed["completed_case_ids"], ["S01"])
        self.assertEqual(resumed["fairness_yield"], "verified")
        self.assertEqual(resumed["setup_actions"], 1)

        checkpoint["fairness_yield"]["resources_released"] = False
        with self.assertRaisesRegex(planner.SessionPlanError, "resources_released"):
            planner.resume_plan(plan, checkpoint)

    def test_s05_independent_environments_validate_without_shared_lease(self):
        first = make_plan()
        second = make_plan(
            group_id="fixture-group-b",
            environment={
                "id": "vm-fixture-b",
                "platform": "windows",
                "arch": "x86_64",
                "identity": "runner-b",
            },
        )
        planner.validate_plan(first)
        planner.validate_plan(second)
        self.assertNotEqual(first["admission"]["lease_id"], second["environment"]["id"])
        self.assertTrue(first["admission"]["independent_groups_concurrent"])
        self.assertTrue(second["admission"]["independent_groups_concurrent"])

        invalid = make_plan()
        invalid["cases"][1]["depends_on"] = ["S03"]
        with self.assertRaisesRegex(planner.SessionPlanError, "earlier unique case"):
            planner.validate_plan(invalid)

    def test_s06_template_is_canonical_valid_and_has_s01_through_s06(self):
        plan = planner.load_bounded_json(TEMPLATE)
        planner.validate_plan(plan)
        self.assertEqual(
            [case["case_id"] for case in plan["cases"]],
            ["S01", "S02", "S03", "S04", "S05", "S06"],
        )
        self.assertFalse(plan["capabilities"]["executes"])
        self.assertFalse(plan["capabilities"]["reserves_resources"])

    def test_resume_carries_only_unchanged_prior_revision_pass(self):
        plan = make_plan()
        checkpoint = planner.empty_checkpoint(plan)
        checkpoint = add_receipt(plan, checkpoint, "S01", "PASS")
        revised = copy.deepcopy(plan)
        revised["revision"] = 2
        revised["cases"][1]["oracle"] = "changed oracle"
        resumed = planner.resume_plan(revised, checkpoint)
        self.assertEqual(resumed["completed_case_ids"], ["S01"])
        self.assertEqual(resumed["carried_forward_case_ids"], ["S01"])
        self.assertNotIn("S02", resumed["completed_case_ids"])

    def test_receipts_are_append_only_and_actor_scoped(self):
        plan = make_plan()
        checkpoint = planner.empty_checkpoint(plan)
        checkpoint = add_receipt(plan, checkpoint, "S01", "PASS")
        original = copy.deepcopy(checkpoint["receipts"][0])
        checkpoint = add_receipt(plan, checkpoint, "S02", "FAIL", "fixture")
        self.assertEqual(checkpoint["receipts"][0], original)
        self.assertEqual(
            [receipt["sequence"] for receipt in checkpoint["receipts"]], [1, 2]
        )

        bad_checkpoint = copy.deepcopy(checkpoint)
        bad_checkpoint["receipts"][1]["actor"] = {
            "provider": "deepseek",
            "worker_id": "wrong-writer",
        }
        with self.assertRaisesRegex(planner.SessionPlanError, "actor does not match"):
            planner.validate_checkpoint(plan, bad_checkpoint)

    def test_checkpoint_identity_and_evidence_scope_fail_closed(self):
        plan = make_plan()
        checkpoint = planner.empty_checkpoint(plan)
        wrong = copy.deepcopy(checkpoint)
        wrong["environment"]["identity"] = "runner-other"
        with self.assertRaisesRegex(planner.SessionPlanError, "identity"):
            planner.validate_checkpoint(plan, wrong)

        with self.assertRaisesRegex(planner.SessionPlanError, "strictly inside"):
            planner.append_receipt(
                plan,
                checkpoint,
                case_id="S01",
                status="PASS",
                evidence="S02/result.json",
            )

    def test_rebind_uses_released_and_launched_scheduler_identity(self):
        plan = make_plan()
        previous = add_receipt(plan, planner.empty_checkpoint(plan), "S01", "PASS")
        new = copy.deepcopy(plan)
        new["revision"] = 2
        new["environment"]["identity"] = "runner-a-restored"
        new["admission"]["lease_id"] = "next-lease"
        new["admission"]["parent_task_id"] = "TASK-FIXTURE-NEXT"
        reservations = {
            "lease-task-fixture-1": {
                "state": "released", "project_id": "fixture-project", "task_id": "TASK-FIXTURE",
            },
            "next-lease": {
                "state": "launched", "project_id": "fixture-project", "task_id": "TASK-FIXTURE-NEXT",
            },
        }
        checkpoint = planner.rebind_checkpoint(plan, previous, new, reservations)
        self.assertEqual(planner.resume_plan(new, checkpoint)["completed_case_ids"], ["S01"])
        reservations["lease-task-fixture-1"]["state"] = "launched"
        with self.assertRaisesRegex(planner.SessionPlanError, "released"):
            planner.rebind_checkpoint(plan, previous, new, reservations)

    def test_resume_rechecks_dependents_and_enforces_retry_limit(self):
        plan = make_plan()
        checkpoint = planner.empty_checkpoint(plan)
        checkpoint = add_receipt(plan, checkpoint, "S01", "PASS")
        checkpoint = add_receipt(plan, checkpoint, "S02", "PASS")
        new = copy.deepcopy(plan)
        new["revision"] = 2
        new["cases"][0]["oracle"] = "new setup"
        resumed = planner.resume_plan(new, checkpoint)
        self.assertNotIn("S02", resumed["completed_case_ids"])
        self.assertIn("S02", resumed["dependency_blocked_case_ids"])

        candidate = add_receipt(new, checkpoint, "S01", "FAIL", "first fixture attempt")
        candidate = add_receipt(new, candidate, "S01", "FAIL", "one justified retry")
        self.assertIn("S01", planner.resume_plan(new, candidate)["exhausted_case_ids"])
        with self.assertRaisesRegex(planner.SessionPlanError, "retry budget"):
            add_receipt(new, candidate, "S01", "FAIL", "not allowed")

    def test_bounded_json_and_cli_resume(self):
        plan = make_plan()
        with tempfile.TemporaryDirectory() as temp_dir:
            plan_path = Path(temp_dir) / "plan.json"
            plan_path.write_text(json.dumps(plan), encoding="utf-8")
            self.assertEqual(planner.main(["resume", "--plan", str(plan_path)]), 0)
            oversized = Path(temp_dir) / "oversized.json"
            oversized.write_bytes(b"{}" + b" " * (planner.MAX_JSON_BYTES + 1))
            with self.assertRaisesRegex(planner.SessionPlanError, "limit"):
                planner.load_bounded_json(oversized)

    def test_clean_or_destructive_state_must_be_isolated_or_last(self):
        plan = make_plan()
        plan["cases"][0]["isolated"] = False
        with self.assertRaisesRegex(planner.SessionPlanError, "isolated or last"):
            planner.validate_plan(plan)

        plan = make_plan()
        plan["cases"][0]["destructive"] = False
        plan["cases"][0]["required_state"] = "shared"
        planner.validate_plan(plan)


if __name__ == "__main__":
    unittest.main()
