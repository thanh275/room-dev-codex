from pathlib import Path
import sys
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import devroom as dr


class WorkerResultPathsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.task_id = "AUDIT-V2-WINDOWS-LIVE-REPLAY"
        self.task_dir = self.root / "tasks" / self.task_id
        self.cwd = self.task_dir / "work"
        self.output_dir = self.task_dir / "vm-job"
        self.evidence_dir = self.task_dir / "evidence"
        self.source_dir = self.cwd / "src"
        for path in (
            self.cwd,
            self.output_dir / "attempt-1",
            self.evidence_dir,
            self.source_dir,
        ):
            path.mkdir(parents=True)

        self.changed_outputs = [
            "vm-job/attempt-1/request.json",
            "vm-job/attempt-1/app.exe",
            "vm-job/attempt-1/gui-result.json",
            "vm-job/attempt-1/oracle.json",
            "vm-job/attempt-1/receipt.json",
        ]
        for relative in self.changed_outputs:
            (self.task_dir / relative).write_bytes(relative.encode("utf-8"))

        self.result_path = self.task_dir / "result.json"
        self.task_data = {
            "schema_version": 1,
            "task_id": self.task_id,
            "attempt": 1,
            "project_id": "PROJECT",
            "role": "builder",
            "objective": "Replay the worker result path validation",
            "cwd": str(self.cwd),
            "read_paths": [str(self.cwd)],
            "write_paths": [
                str(self.output_dir),
                str(self.evidence_dir),
                str(self.result_path),
                "src/",
            ],
            "dependencies": [],
            "tools": {"cli": [], "mcp": [], "skills": []},
            "acceptance": [
                {
                    "id": "RESULT",
                    "requirement": "focused result path regression",
                    "command_argv": ["python3", "-m", "unittest"],
                    "cwd": str(self.cwd),
                }
            ],
            "worker": {"model": "deepseek-flash", "credential_slot": 1},
            "result_path": str(self.result_path),
            "output_dirs": [
                str(self.output_dir),
                str(self.evidence_dir),
                str(self.task_dir),
            ],
        }
        dr.atomic_write_json(self.task_dir / "task.json", self.task_data)
        self.task = dr.load_task(self.task_dir / "task.json", root=self.root)

    def tearDown(self):
        self.temp.cleanup()

    def _result(self, changed_files):
        evidence = self.evidence_dir / "result-paths.log"
        evidence.write_text("OK\n", encoding="utf-8")
        return {
            "schema_version": 1,
            "task_id": self.task_id,
            "attempt": 1,
            "status": "READY_FOR_REVIEW",
            "summary": "Replayed result path validation",
            "changed_files": changed_files,
            "commit": None,
            "tests": [
                {
                    "check_id": "RESULT",
                    "command_argv": ["python3", "-m", "unittest"],
                    "exit_code": 0,
                    "status": "PASS",
                    "evidence_path": str(evidence),
                }
            ],
            "tools_used": ["python"],
            "remaining_issues": [],
            "next_action": "BOSS reviews",
        }

    def test_replays_exact_windows_task_relative_result(self):
        result = self._result(self.changed_outputs)
        dr.atomic_write_json(self.result_path, result)

        validation = dr.validate_result(self.task, {"exists": False})

        self.assertEqual(validation["state"], "VALID", validation["errors"])
        self.assertTrue(
            dr.changed_file_in_scope(self.task, "vm-job/attempt-1/receipt.json")
        )

    def test_preserves_cwd_relative_and_absolute_scope(self):
        source = self.source_dir / "feature.py"
        source.write_text("VALUE = 1\n", encoding="utf-8")
        receipt = self.task_dir / "vm-job/attempt-1/receipt.json"

        self.assertTrue(dr.changed_file_in_scope(self.task, "src/feature.py"))
        self.assertTrue(dr.changed_file_in_scope(self.task, str(source)))
        self.assertTrue(dr.changed_file_in_scope(self.task, str(receipt)))

    def test_existing_cwd_path_keeps_original_semantics(self):
        source = self.source_dir / "feature.py"
        source.write_text("VALUE = 1\n", encoding="utf-8")

        self.assertTrue(dr.changed_file_in_scope(self.task, "src/feature.py"))

    def test_rejects_existing_unscoped_cwd_path_instead_of_rebasing(self):
        competing = self.cwd / "vm-job/attempt-1/receipt.json"
        competing.parent.mkdir(parents=True)
        competing.write_text("unauthorized\n", encoding="utf-8")

        self.assertFalse(
            dr.changed_file_in_scope(self.task, "vm-job/attempt-1/receipt.json")
        )

        dr.atomic_write_json(
            self.result_path,
            self._result(["vm-job/attempt-1/receipt.json"]),
        )
        validation = dr.validate_result(self.task, {"exists": False})
        self.assertEqual(validation["state"], "INVALID")
        self.assertIn(
            "changed file is outside task scope: vm-job/attempt-1/receipt.json",
            validation["errors"],
        )

    def test_rejects_unauthorized_sibling_and_absolute_paths(self):
        sibling = self.root / "tasks" / "OTHER" / "vm-job/attempt-1/receipt.json"
        sibling.parent.mkdir(parents=True)
        sibling.write_text("sibling\n", encoding="utf-8")
        outside = self.root / "outside.json"
        outside.write_text("outside\n", encoding="utf-8")

        self.assertFalse(
            dr.changed_file_in_scope(
                self.task,
                "../OTHER/vm-job/attempt-1/receipt.json",
            )
        )
        self.assertFalse(dr.changed_file_in_scope(self.task, str(sibling)))
        self.assertFalse(dr.changed_file_in_scope(self.task, str(outside)))

    def test_rejects_traversal_and_unnormalized_fallback(self):
        for value in (
            "../not-declared/receipt.json",
            "vm-job/../vm-job/attempt-1/receipt.json",
            "./vm-job/attempt-1/receipt.json",
        ):
            with self.subTest(value=value):
                self.assertFalse(dr.changed_file_in_scope(self.task, value))

    def test_rejects_symlink_escape(self):
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "receipt.json").write_text("outside\n", encoding="utf-8")
        link = self.output_dir / "escape"
        try:
            link.symlink_to(outside, target_is_directory=True)
        except OSError as exc:
            self.skipTest(f"symlink creation is unavailable: {exc}")

        self.assertFalse(
            dr.changed_file_in_scope(self.task, "vm-job/escape/receipt.json")
        )

    def test_rejects_output_path_without_declared_write_scope(self):
        unscoped = self.task_dir / "unscoped/receipt.json"
        unscoped.parent.mkdir()
        unscoped.write_text("not declared\n", encoding="utf-8")

        self.assertFalse(
            dr.changed_file_in_scope(self.task, "unscoped/receipt.json")
        )

    def test_fallback_requires_an_existing_file(self):
        directory = self.output_dir / "attempt-1/generated-dir"
        directory.mkdir()

        self.assertFalse(
            dr.changed_file_in_scope(
                self.task,
                "vm-job/attempt-1/generated-dir",
            )
        )

    def test_prompt_guides_output_absolute_and_source_cwd_relative(self):
        prompt = dr._workspace_prompt(self.task)

        self.assertIn(
            "đường dẫn tuyệt đối cho evidence/output",
            prompt,
        )
        self.assertIn(
            "đường dẫn tương đối với task cwd cho source",
            prompt,
        )


if __name__ == "__main__":
    unittest.main()
