"""Synthetic regression tests for scoped build and evidence controls."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from devroom_audit_evidence import (  # noqa: E402
    ArchiveLimits,
    DEFAULT_LINT_RULES,
    EvidenceError,
    HOST_READ_ONLY,
    LEGACY_REPORT,
    PRODUCT_LIVE,
    REQUIRED_COVERAGE_IDS,
    WORKER_SYNTHETIC,
    bounded_parallelism,
    coverage_document,
    create_independent_worktrees,
    create_sparse_worktree,
    diagnose_lint_config,
    reconcile_release_evidence,
    recover_lint_config,
    rg_exact_fallback,
    run_policy_lint,
    static_scope_manifest,
    tool_inventory,
    verify_manifest_archive,
    worktree_report,
    write_manifest_archive,
)


def git(repository: Path, *arguments: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repository), *arguments],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def initialize_repository(root: Path, files: dict[str, str]) -> Path:
    repository = root / "repository"
    repository.mkdir()
    subprocess.run(
        ["git", "init", "-b", "main", str(repository)],
        check=True,
        capture_output=True,
        text=True,
    )
    git(repository, "config", "user.name", "Audit Worker")
    git(repository, "config", "user.email", "audit-worker@example.invalid")
    for relative, contents in files.items():
        path = repository / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents, encoding="utf-8")
    git(repository, "add", "-A")
    git(repository, "commit", "-m", "synthetic baseline")
    return repository


class ScopedBuildAndEvidenceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def test_two_sparse_worktrees_are_independent_and_merge_sequentially(self):
        repository = initialize_repository(
            self.root,
            {
                "docs/README.md": "# Synthetic\n",
                "src/app.py": "VALUE = 'baseline'\n",
                "requirements/local.txt": "stdlib-only\n",
            },
        )
        baseline = git(repository, "rev-parse", "HEAD")
        worktrees = create_independent_worktrees(
            repository, self.root / "writers", sparse_paths=("src",)
        )
        alpha, beta = (Path(item["worktree"]) for item in worktrees)
        self.assertEqual([item["baseline"] for item in worktrees], [baseline, baseline])
        self.assertTrue((alpha / "src/app.py").is_file())
        self.assertFalse((alpha / "docs/README.md").exists())
        self.assertFalse((beta / "docs/README.md").exists())

        (alpha / "task-a.txt").write_text("A\n", encoding="utf-8")
        (beta / "task-b.txt").write_text("B\n", encoding="utf-8")
        git(alpha, "add", "task-a.txt")
        git(alpha, "commit", "-m", "task A")
        git(beta, "add", "task-b.txt")
        git(beta, "commit", "-m", "task B")

        self.assertFalse((beta / "task-a.txt").exists())
        self.assertFalse((alpha / "task-b.txt").exists())
        self.assertNotEqual(git(alpha, "rev-parse", "HEAD"), git(beta, "rev-parse", "HEAD"))
        self.assertEqual(git(repository, "rev-parse", "HEAD"), baseline)

        git(repository, "merge", "--ff-only", worktrees[0]["branch"])
        git(
            repository,
            "merge",
            "--no-ff",
            str(worktrees[1]["branch"]),
            "-m",
            "integrate task B",
        )
        self.assertEqual((repository / "task-a.txt").read_text(), "A\n")
        self.assertEqual((repository / "task-b.txt").read_text(), "B\n")

    def test_sparse_missing_tracked_dependency_blocks_before_build(self):
        repository = initialize_repository(
            self.root,
            {
                "src/app.py": "print('synthetic')\n",
                "requirements/local.txt": "stdlib-only\n",
            },
        )
        worktree = self.root / "sparse"
        create_sparse_worktree(repository, worktree, "sparse-task", ("src",))
        missing = worktree_report(
            worktree, required_dependencies=("requirements/local.txt",)
        )
        self.assertFalse(missing["ready"])
        self.assertEqual(missing["missing_required"], ["requirements/local.txt"])

        marker = self.root / "build-ran"
        if missing["ready"]:
            marker.write_text("unexpected")
        self.assertFalse(marker.exists())

        git(worktree, "sparse-checkout", "add", "requirements")
        repaired = worktree_report(
            worktree, required_dependencies=("requirements/local.txt",)
        )
        self.assertTrue(repaired["ready"])
        self.assertEqual(repaired["head"], git(repository, "rev-parse", "HEAD"))

    def test_rg_exact_fallback_is_scoped_when_serena_is_absent(self):
        workspace = self.root / "symbols"
        (workspace / "src").mkdir(parents=True)
        (workspace / "src/app.py").write_text(
            "def scoped_symbol():\n    return 1\n", encoding="utf-8"
        )
        (workspace / "src/notes.txt").write_text(
            "scoped_symbol outside source suffix\n", encoding="utf-8"
        )
        matched = rg_exact_fallback(workspace, "scoped_symbol", include_suffixes=(".py",))
        self.assertEqual(matched["status"], "MATCH")
        self.assertEqual(len(matched["matches"]), 1)
        self.assertIn("src/app.py", matched["matches"][0])
        self.assertFalse(matched["serena_used"])
        missing = rg_exact_fallback(
            workspace, "not_present", include_suffixes=(".py",)
        )
        self.assertEqual(missing["status"], "NO_MATCH")

    def test_lint_config_missing_fails_closed_and_recovers_with_provenance(self):
        workspace = self.root / "lint"
        workspace.mkdir()
        source = workspace / "app.js"
        source.write_text("// audit-disable\nrun();\n", encoding="utf-8")

        initial = run_policy_lint(workspace, DEFAULT_LINT_RULES)
        self.assertEqual((initial["status"], initial["exit_code"]), ("CONFIG_FAILED", 2))
        self.assertEqual(initial["diagnostic"]["code"], "CONFIG_MISSING")
        self.assertFalse((workspace / ".audit-lint.json").exists())

        recovered = recover_lint_config(
            workspace,
            DEFAULT_LINT_RULES,
            source_ref="synthetic-reviewed-policy:v1",
            reason="config was absent in the approved fixture",
        )
        self.assertFalse(recovered["provenance"]["canonical_promoted"])
        self.assertFalse(recovered["provenance"]["rules_relaxed"])
        self.assertTrue(Path(recovered["successor_config"]).is_file())
        self.assertFalse((workspace / ".audit-lint.json").exists())

        failing = run_policy_lint(
            workspace,
            DEFAULT_LINT_RULES,
            config_name=".audit-lint.recovered.json",
        )
        self.assertEqual((failing["status"], failing["exit_code"]), ("FAIL", 1))
        self.assertEqual(failing["findings"][0]["rule_id"], "no-audit-disable")

        source.write_text("run();\n", encoding="utf-8")
        passing = run_policy_lint(
            workspace,
            DEFAULT_LINT_RULES,
            config_name=".audit-lint.recovered.json",
        )
        self.assertEqual((passing["status"], passing["exit_code"]), ("PASS", 0))

    def test_lint_config_cannot_relax_required_policy(self):
        workspace = self.root / "relaxed"
        workspace.mkdir()
        relaxed = [
            {
                "id": "no-audit-disable",
                "kind": "forbidden_text",
                "value": "different-sentinel",
                "suffixes": [".js", ".py"],
            }
        ]
        (workspace / ".audit-lint.json").write_text(
            json.dumps({"schema_version": 1, "rules": relaxed}),
            encoding="utf-8",
        )
        diagnostic = diagnose_lint_config(workspace, DEFAULT_LINT_RULES)
        self.assertFalse(diagnostic["ok"])
        self.assertEqual(diagnostic["code"], "CONFIG_POLICY_MISMATCH")
        result = run_policy_lint(workspace, DEFAULT_LINT_RULES)
        self.assertEqual(result["status"], "CONFIG_FAILED")

    def test_zip_manifest_pins_revision_members_and_detects_stale_bytes(self):
        source = self.root / "artifact-source"
        (source / "nested").mkdir(parents=True)
        (source / "report.md").write_text("# Synthetic\n", encoding="utf-8")
        (source / "nested/data.json").write_text('{"ok":true}\n', encoding="utf-8")
        archive = self.root / "output/bundle.zip"
        built = write_manifest_archive(
            source,
            archive,
            revision="rev-1",
            archive_format="zip",
            limits=ArchiveLimits(max_members=8, max_total_bytes=100_000),
        )
        verified = verify_manifest_archive(
            archive, built["manifest_path"], expected_revision="rev-1"
        )
        self.assertTrue(verified["ok"], verified)
        self.assertEqual(verified["member_count"], 2)

        stale = verify_manifest_archive(
            archive, built["manifest_path"], expected_revision="rev-2"
        )
        self.assertFalse(stale["ok"])
        self.assertIn("stale_revision", stale["mismatches"])

        with archive.open("ab") as handle:
            handle.write(b"stale suffix")
        modified = verify_manifest_archive(
            archive, built["manifest_path"], expected_revision="rev-1"
        )
        self.assertFalse(modified["ok"])
        self.assertIn("archive_hash", modified["mismatches"])

    def test_tar_manifest_and_zip_tar_limits_fail_closed(self):
        source = self.root / "artifact-source"
        source.mkdir()
        (source / "a.txt").write_text("123", encoding="utf-8")
        (source / "b.txt").write_text("456", encoding="utf-8")

        archive = self.root / "output/bundle.tar.gz"
        built = write_manifest_archive(
            source,
            archive,
            revision="rev-tar",
            archive_format="tar.gz",
            limits=ArchiveLimits(max_members=2, max_total_bytes=6),
        )
        verified = verify_manifest_archive(
            archive, built["manifest_path"], expected_revision="rev-tar"
        )
        self.assertTrue(verified["ok"], verified)

        for archive_format in ("zip", "tar.gz"):
            with self.subTest(archive_format=archive_format, limit="members"):
                with self.assertRaises(EvidenceError) as raised:
                    write_manifest_archive(
                        source,
                        self.root / f"limited-members.{archive_format}",
                        revision="rev-limit",
                        archive_format=archive_format,
                        limits=ArchiveLimits(max_members=1),
                    )
                self.assertEqual(raised.exception.code, "archive_member_limit")
            with self.subTest(archive_format=archive_format, limit="bytes"):
                with self.assertRaises(EvidenceError) as raised:
                    write_manifest_archive(
                        source,
                        self.root / f"limited-bytes.{archive_format}",
                        revision="rev-limit",
                        archive_format=archive_format,
                        limits=ArchiveLimits(max_total_bytes=5),
                    )
                self.assertEqual(raised.exception.code, "archive_size_limit")

    def test_inventory_bom_notice_reconciliation_is_fail_closed(self):
        artifact_root = self.root / "artifacts"
        artifact_root.mkdir()
        payload = b"synthetic shipped bytes"
        (artifact_root / "app.bin").write_bytes(payload)
        digest = hashlib.sha256(payload).hexdigest()
        inventory = [
            {"id": "alpha@1", "license": "MIT"},
            {"id": "beta@2", "license": "UNKNOWN"},
        ]
        bom = [{"id": "alpha@1"}, {"id": "missing@9"}]
        shipped = [
            {
                "path": "app.bin",
                "sha256": digest,
                "components": ["alpha@1", "beta@2", "missing@9"],
            }
        ]
        notices = [{"component": "alpha@1"}]
        result = reconcile_release_evidence(
            inventory,
            bom,
            shipped,
            notices,
            artifact_root=artifact_root,
        )
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["dangling_bom_references"], ["missing@9"])
        self.assertEqual(result["inventory_not_in_bom"], ["beta@2"])
        self.assertEqual(result["notice_missing_components"], ["beta@2", "missing@9"])
        self.assertEqual(result["unknown_licenses"], ["beta@2"])
        self.assertFalse(result["release_ready"])

        (artifact_root / "app.bin").write_bytes(b"changed")
        stale = reconcile_release_evidence(
            [{"id": "alpha@1", "license": "MIT"}],
            [{"id": "alpha@1"}],
            [
                {
                    "path": "app.bin",
                    "sha256": digest,
                    "components": ["alpha@1"],
                }
            ],
            [{"component": "alpha@1"}],
            artifact_root=artifact_root,
        )
        self.assertEqual(stale["artifact_hash_mismatches"], ["app.bin"])
        self.assertFalse(stale["release_ready"])

    def test_release_evidence_clean_projection_is_ready(self):
        artifact_root = self.root / "artifacts"
        artifact_root.mkdir()
        payload = b"exact"
        (artifact_root / "app.bin").write_bytes(payload)
        digest = hashlib.sha256(payload).hexdigest()
        result = reconcile_release_evidence(
            [{"id": "alpha@1", "license": "MIT"}],
            [{"id": "alpha@1"}],
            [{"path": "app.bin", "sha256": digest, "components": ["alpha@1"]}],
            [{"component": "alpha@1", "path": "NOTICE"}],
            artifact_root=artifact_root,
        )
        self.assertEqual(result["status"], "PASS")
        self.assertTrue(result["release_ready"])

    def test_static_scope_manifest_explains_every_tracked_file(self):
        root = self.root / "scan"
        (root / "vendor").mkdir(parents=True)
        (root / "app.py").write_text("print('ok')\n", encoding="utf-8")
        (root / "notes.txt").write_text("notes\n", encoding="utf-8")
        (root / "vendor/library.js").write_text("x();\n", encoding="utf-8")
        scope = static_scope_manifest(
            root,
            [
                "app.py",
                "notes.txt",
                "vendor/library.js",
                "missing.py",
            ],
        )
        self.assertEqual(scope["tracked_count"], 4)
        self.assertEqual(scope["included_files"], ["app.py"])
        self.assertEqual(
            scope["missing_tracked_files"], ["missing.py"]
        )
        self.assertIn("notes.txt", scope["excluded_files"])
        self.assertIn("vendor/library.js", scope["excluded_files"])
        self.assertEqual(scope["coverage_ratio"], 0.5)
        self.assertEqual(scope["status"], "FAIL")

    def test_bounded_parallelism_and_native_tool_inventory(self):
        plan = bounded_parallelism(
            4,
            available_cpu=3.0,
            cpu_per_job=1.0,
            available_memory_mb=4500,
            memory_per_job_mb=1024,
            memory_pressure=0.5,
            max_memory_pressure=0.85,
        )
        self.assertEqual(plan["allowed"], 3)
        gated = bounded_parallelism(
            4,
            available_cpu=8.0,
            available_memory_mb=16_384,
            memory_per_job_mb=1024,
            memory_pressure=0.9,
            max_memory_pressure=0.85,
        )
        self.assertEqual(gated["allowed"], 0)

        inventory = tool_inventory()
        self.assertEqual(inventory["evidence_class"], HOST_READ_ONLY)
        self.assertTrue(inventory["tools"]["git"]["available"])
        self.assertTrue(inventory["tools"]["rg"]["available"])
        self.assertEqual(
            inventory["serena_mcp"]["status"], "NOT_CONFIGURED_IN_TASK_PACKET"
        )
        self.assertFalse(inventory["serena_mcp"]["used"])
        self.assertFalse(inventory["installs_attempted"])
        self.assertIn("version", inventory["python"])

    def test_coverage_has_all_ids_and_separates_evidence_classes(self):
        evidence = self.root / "evidence"
        evidence.mkdir()
        for name in (
            "DEVROOM-AUDIT-EVIDENCE.log",
            "TELEGRAM-ARTIFACTS.log",
            "tool-inventory.json",
        ):
            (evidence / name).write_text("synthetic", encoding="utf-8")
        coverage = coverage_document(evidence)
        self.assertEqual(
            [item["id"] for item in coverage["items"]],
            list(REQUIRED_COVERAGE_IDS),
        )
        self.assertTrue(
            {
                WORKER_SYNTHETIC,
                HOST_READ_ONLY,
                LEGACY_REPORT,
                PRODUCT_LIVE,
            }.issubset(coverage["evidence_classes"])
        )
        for item in coverage["items"]:
            self.assertEqual(
                {"id", "disposition", "control", "result", "limitations", "owner", "manual_uat", "evidence"},
                set(item),
            )
            self.assertTrue(item["limitations"])
            self.assertTrue(item["owner"])
            self.assertTrue(item["manual_uat"])


if __name__ == "__main__":
    unittest.main()
