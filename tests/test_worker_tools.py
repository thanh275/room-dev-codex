from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.devroom_worker_tools import (  # noqa: E402
    MANAGED_BLOCK_BEGIN,
    MANAGED_BLOCK_END,
    MCP_NAME,
    render_selected,
)


class WorkerToolRenderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name) / "room"
        self.home = Path(self.tempdir.name) / "worker-home"
        self.root.mkdir()
        (self.root / "scripts").mkdir()
        self.build_source = self._make_skill("build-test-fix", "build skill\n")
        self.scoped_source = self._make_skill("scoped-context", "scoped skill\n")
        self.config = {
            "entries": [
                {
                    "id": "skill.agents.build-test-fix",
                    "type": "skill",
                    "invocation": str(self.build_source),
                },
                {
                    "id": "skill.agents.scoped-context",
                    "type": "skill",
                    "invocation": str(self.scoped_source),
                },
            ]
        }

    def _make_skill(self, name: str, content: str) -> Path:
        source = Path(self.tempdir.name) / "catalog" / name / "SKILL.md"
        source.parent.mkdir(parents=True)
        source.write_text(content, encoding="utf-8")
        return source

    def _write_probe(self, content: str = "hash marker\n") -> Path:
        probe = self.root / "scripts" / "devroom_worker_mcp_probe.py"
        probe.write_text(content, encoding="utf-8")
        return probe

    @staticmethod
    def _atomic_write(path: Path, text: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f".{path.name}.tmp")
        temporary.write_text(text, encoding="utf-8")
        temporary.replace(path)

    def _task(
        self,
        *,
        task_id: str = "FINAL-WORKER-PARITY-001",
        skills: list[str] | None = None,
        mcp: list[object] | None = None,
        designation: str | None = None,
    ) -> dict[str, object]:
        task: dict[str, object] = {
            "task_id": task_id,
            "tools": {
                "skills": [] if skills is None else skills,
                "mcp": [] if mcp is None else mcp,
            },
        }
        if designation is not None:
            task["worker_conformance_designation"] = designation
        return task

    def test_renders_only_selected_fixed_skills_and_unknown_is_transparent(self) -> None:
        arbitrary = self._make_skill("arbitrary", "must not be copied\n")
        config = {
            "entries": self.config["entries"]
            + [
                {
                    "id": "skill.agents.arbitrary",
                    "type": "skill",
                    "invocation": str(arbitrary),
                }
            ]
        }
        task = self._task(
            skills=[
                "skill.agents.build-test-fix",
                "skill.agents.not-installed",
                "skill.agents.arbitrary",
            ]
        )

        result = render_selected(
            task, self.root, self.home, config, self._atomic_write
        )

        self.assertEqual(result["skills_rendered"], ["skill.agents.build-test-fix"])
        self.assertEqual(
            (self.home / "skills" / "build-test-fix" / "SKILL.md").read_text(
                encoding="utf-8"
            ),
            "build skill\n",
        )
        self.assertFalse((self.home / "skills" / "scoped-context").exists())
        self.assertFalse((self.home / "skills" / "arbitrary").exists())
        self.assertEqual(
            list((self.home / "skills" / "build-test-fix").iterdir()),
            [self.home / "skills" / "build-test-fix" / "SKILL.md"],
        )

    def test_removes_only_stale_files_owned_by_manifest(self) -> None:
        both = self._task(
            skills=[
                "skill.agents.build-test-fix",
                "skill.agents.scoped-context",
            ]
        )
        render_selected(both, self.root, self.home, self.config, self._atomic_write)
        unmanaged = self.home / "skills" / "unmanaged" / "SKILL.md"
        unmanaged.parent.mkdir(parents=True)
        unmanaged.write_text("preserve me\n", encoding="utf-8")

        selected = self._task(skills=["skill.agents.build-test-fix"])
        result = render_selected(
            selected, self.root, self.home, self.config, self._atomic_write
        )

        self.assertEqual(result["skills_removed"], ["skill.agents.scoped-context"])
        self.assertFalse((self.home / "skills" / "scoped-context").exists())
        self.assertEqual(unmanaged.read_text(encoding="utf-8"), "preserve me\n")

    def test_unmanaged_skill_directory_is_not_overwritten(self) -> None:
        conflict = self.home / "skills" / "build-test-fix" / "SKILL.md"
        conflict.parent.mkdir(parents=True)
        conflict.write_text("user skill\n", encoding="utf-8")
        task = self._task(skills=["skill.agents.build-test-fix"])

        result = render_selected(
            task, self.root, self.home, self.config, self._atomic_write
        )

        self.assertEqual(result["skills_rendered"], [])
        self.assertEqual(conflict.read_text(encoding="utf-8"), "user skill\n")

    def test_modified_stale_managed_skill_is_preserved(self) -> None:
        both = self._task(
            skills=[
                "skill.agents.build-test-fix",
                "skill.agents.scoped-context",
            ]
        )
        render_selected(both, self.root, self.home, self.config, self._atomic_write)
        stale = self.home / "skills" / "scoped-context" / "SKILL.md"
        stale.write_text("locally adjusted\n", encoding="utf-8")

        selected = self._task(skills=["skill.agents.build-test-fix"])
        result = render_selected(
            selected, self.root, self.home, self.config, self._atomic_write
        )

        self.assertEqual(result["skills_removed"], [])
        self.assertEqual(stale.read_text(encoding="utf-8"), "locally adjusted\n")

    def test_conformance_mcp_is_default_off_for_other_tasks(self) -> None:
        self._write_probe()
        task = self._task(
            task_id="FINAL-WORKER-TOOL-RENDER",
            mcp=["worker-conformance"],
        )

        result = render_selected(
            task, self.root, self.home, self.config, self._atomic_write
        )

        self.assertIsNone(result["mcp"])
        self.assertFalse((self.home / "config.toml").exists())

    def test_conformance_mcp_requires_allowlist_and_is_removed_when_stale(self) -> None:
        probe = self._write_probe()
        config_path = self.home / "config.toml"
        config_path.parent.mkdir(parents=True)
        config_path.write_text(
            'model = "deepseek-flash"\n\n[features]\nstable = true\n',
            encoding="utf-8",
        )
        selected = self._task(mcp=[{"id": "mcp.room.worker-conformance"}])

        result = render_selected(
            selected, self.root, self.home, self.config, self._atomic_write
        )

        self.assertEqual(result["mcp"], MCP_NAME)
        rendered = config_path.read_text(encoding="utf-8")
        self.assertIn('model = "deepseek-flash"', rendered)
        self.assertIn("[features]", rendered)
        self.assertIn(MANAGED_BLOCK_BEGIN, rendered)
        self.assertIn(MANAGED_BLOCK_END, rendered)
        parsed = tomllib.loads(rendered)
        entry = parsed["mcp_servers"][MCP_NAME]
        self.assertEqual(entry["command"], str(Path(sys.executable).resolve()))
        self.assertEqual(entry["args"], [str(probe.resolve())])
        self.assertNotIn("env", entry)

        stale = self._task(mcp=[])
        removed = render_selected(
            stale, self.root, self.home, self.config, self._atomic_write
        )

        self.assertTrue(removed["mcp_removed"])
        final = config_path.read_text(encoding="utf-8")
        self.assertNotIn(MANAGED_BLOCK_BEGIN, final)
        self.assertNotIn(f"[mcp_servers.{MCP_NAME}]", final)
        self.assertIn('model = "deepseek-flash"', final)
        self.assertIn("[features]", final)

    def test_conformance_requires_explicit_controller_designation_or_parity_id(self) -> None:
        self._write_probe()
        designated = self._task(
            task_id="CONTROLLED-CONFORMANCE-CASE",
            mcp=["worker-conformance"],
            designation="worker-conformance",
        )
        result = render_selected(
            designated, self.root, self.home, self.config, self._atomic_write
        )
        self.assertEqual(result["mcp"], MCP_NAME)

        other_home = Path(self.tempdir.name) / "other-worker-home"
        arbitrary = self._task(
            task_id="CONTROLLED-CONFORMANCE-CASE",
            mcp=["worker-conformance"],
            designation="some-other-designation",
        )
        other = render_selected(
            arbitrary, self.root, other_home, self.config, self._atomic_write
        )
        self.assertIsNone(other["mcp"])
        self.assertFalse((other_home / "config.toml").exists())

    def test_missing_probe_and_unmanaged_mcp_conflict_are_preserved(self) -> None:
        selected = self._task(mcp=["worker-conformance"])
        missing = render_selected(
            selected, self.root, self.home, self.config, self._atomic_write
        )
        self.assertIsNone(missing["mcp"])
        self.assertTrue(
            any(item.endswith(":probe_missing") for item in missing["ignored"])
        )

        self._write_probe()
        config_path = self.home / "config.toml"
        original = f'[mcp_servers.{MCP_NAME}]\ncommand = "/usr/bin/true"\n'
        config_path.write_text(original, encoding="utf-8")
        conflict = render_selected(
            selected, self.root, self.home, self.config, self._atomic_write
        )
        self.assertIsNone(conflict["mcp"])
        self.assertEqual(config_path.read_text(encoding="utf-8"), original)

    def test_missing_probe_removes_previous_managed_mcp_block(self) -> None:
        probe = self._write_probe()
        selected = self._task(mcp=["worker-conformance"])
        render_selected(
            selected, self.root, self.home, self.config, self._atomic_write
        )
        config_path = self.home / "config.toml"
        self.assertIn(MANAGED_BLOCK_BEGIN, config_path.read_text(encoding="utf-8"))
        probe.unlink()

        result = render_selected(
            selected, self.root, self.home, self.config, self._atomic_write
        )

        self.assertIsNone(result["mcp"])
        self.assertFalse(config_path.exists())

    def test_manifest_is_machine_readable_and_contains_no_arbitrary_paths(self) -> None:
        task = self._task(
            skills=[
                "skill.agents.build-test-fix",
                "skill.agents.scoped-context",
            ],
            mcp=[],
        )
        render_selected(task, self.root, self.home, self.config, self._atomic_write)
        manifest = json.loads(
            (self.home / ".devroom-worker-tools.json").read_text(encoding="utf-8")
        )

        self.assertEqual(manifest["schema_version"], 1)
        self.assertEqual(
            set(manifest["skills"]),
            {"skill.agents.build-test-fix", "skill.agents.scoped-context"},
        )
        for state in manifest["skills"].values():
            self.assertEqual(state["path"].split("/")[0], "skills")
            self.assertEqual(len(state["sha256"]), 64)

    def test_unconfigured_catalog_does_not_load_local_skills(self) -> None:
        registry = ROOT / "config/tools.example.json"
        task = self._task(skills=["skill.agents.build-test-fix", "skill.agents.scoped-context"])
        result = render_selected(task, self.root, self.home, registry, self._atomic_write)
        self.assertEqual(result["skills_rendered"], [])
        self.assertEqual(result["ignored"], [
            "skill.agents.build-test-fix:registry_path_invalid",
            "skill.agents.scoped-context:registry_path_invalid",
        ])
        self.assertFalse((self.home / "skills").exists())

    def test_repository_registry_materializes_both_approved_skills(self) -> None:
        registry_path = ROOT / "config/tools.json"
        if not registry_path.exists():
            registry_path = ROOT / "config/tools.example.json"
        catalog = json.loads(registry_path.read_text(encoding="utf-8"))
        sources = {"build-test-fix": self.build_source, "scoped-context": self.scoped_source}
        ids = [f"skill.agents.{name}" for name in sources]
        selected = [row for row in catalog["entries"] if row["id"] in ids]
        self.assertCountEqual([row["id"] for row in selected], ids)
        for row in selected:
            name = row["name"]
            self.assertEqual(row["id"], f"skill.agents.{name}")
            self.assertEqual(row["type"], "skill")
            source = sources[name]
            source.write_text(f"---\nname: {name}\n---\nOffline fixture.\n", encoding="utf-8")
            row["invocation"] = str(source)
        local = self.root / "tools.json"
        local.write_text(json.dumps({"entries": selected}), encoding="utf-8")
        result = render_selected(self._task(skills=ids), self.root, self.home, local, self._atomic_write)
        self.assertEqual(result["skills_rendered"], ids)
        for name, source in sources.items():
            directory = self.home / "skills" / name
            self.assertEqual(list(directory.iterdir()), [directory / "SKILL.md"])
            self.assertEqual((directory / "SKILL.md").read_bytes(), source.read_bytes())


if __name__ == "__main__":
    unittest.main()
