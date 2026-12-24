from __future__ import annotations

from datetime import datetime, timezone
import importlib
import json
from pathlib import Path
import sys
import tempfile
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from devroom_admission import AdmissionStore  # noqa: E402

dashboard = importlib.import_module("devroom_resource_snapshot")


class CompactDashboardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "config").mkdir()
        (self.root / "runtime/boss").mkdir(parents=True)
        (self.root / "tasks").mkdir()
        (self.root / "config/room.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "scheduler": {
                        "resource_policy": {
                            "measurement_max_age_seconds": 60,
                            "owner_reserve": {
                                "cpu": 0,
                                "memory_mb": 0,
                                "disk_mb": 0,
                            },
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        self.measured_at = "2026-12-11T10:00:00Z"
        self.now = datetime(2026, 12, 11, 10, 0, tzinfo=timezone.utc).timestamp()
        self.resources = self.snapshot(
            cpu_available=7,
            memory_available_mb=15360,
            disk_free_mb=101376,
        )
        self.store = AdmissionStore(
            self.root,
            clock=lambda: self.now,
            resource_provider=lambda: dict(self.resources),
        )
        self.inventory = {
            "schema_version": 1,
            "reservations": [],
            "environments": [],
        }

    def snapshot(
        self,
        *,
        cpu_available: float,
        memory_available_mb: float,
        disk_free_mb: float,
    ):
        return {
            "measured_at": self.measured_at,
            "cpu_total": 8,
            "cpu_count": 8,
            "cpu_available": cpu_available,
            "cpu_busy": 8 - cpu_available,
            "memory_total_mb": 16384,
            "memory_available_mb": memory_available_mb,
            "memory_used_mb": 16384 - memory_available_mb,
            "disk_total_mb": 102400,
            "disk_free_mb": disk_free_mb,
            "disk_used_mb": 102400 - disk_free_mb,
            "memory_pressure_state": "normal",
            "unknowns": [],
        }

    def task(
        self,
        task_id: str,
        project_id: str,
        *,
        cpu: float,
        memory_mb: float,
        disk_mb: float,
        dependencies: list[str] | None = None,
        lab_environment: str | None = None,
    ):
        worktree = self.root / "worktrees" / task_id
        worktree.mkdir(parents=True)
        value = {
            "task_id": task_id,
            "project_id": project_id,
            "attempt": 1,
            "provider": "deepseek",
            "cwd": str(worktree),
            "worktree": str(worktree),
            "write_paths": [str(worktree)],
            "output_dirs": [str(worktree / "out")],
            "dependencies": dependencies or [],
            "resource_requirements": {
                "cpu": cpu,
                "memory_mb": memory_mb,
                "disk_mb": disk_mb,
            },
        }
        if lab_environment:
            value["lab_environment"] = lab_environment
        return value

    def runtime(self, task_id: str, **value):
        path = self.root / "tasks" / task_id / "runtime.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "task_id": task_id,
                    "attempt": 1,
                    **value,
                }
            ),
            encoding="utf-8",
        )

    def registry(self):
        projects = {
            "project-alpha": {
                "boss_id": "Alpha",
                "status": "ACTIVE",
            },
            "project-beta": {
                "boss_id": "Beta",
                "status": "ACTIVE",
            },
            "project-gamma": {
                "boss_id": "Gamma",
                "status": "ACTIVE",
            },
        }
        (self.root / "runtime/boss/registry.json").write_text(
            json.dumps({"schema_version": 1, "projects": projects}),
            encoding="utf-8",
        )

    def render(self):
        return dashboard.resource_dashboard(
            self.root,
            resource_provider=lambda: dict(self.resources),
            inventory=self.inventory,
            clock=lambda: self.now,
            max_age_seconds=60,
        )

    def test_r20_accounting_and_compact_presentation(self):
        active = self.task(
            "ALPHA-ACTIVE",
            "project-alpha",
            cpu=2,
            memory_mb=1024,
            disk_mb=128,
        )
        quarantined = self.task(
            "BETA-QUARANTINE",
            "project-beta",
            cpu=1,
            memory_mb=512,
            disk_mb=64,
        )
        self.store.register_tasks([active, quarantined])
        self.assertIsNotNone(
            self.store.try_acquire(
                "ALPHA-ACTIVE",
                keys=[
                    {
                        "id": "fixture-key",
                        "provider": "deepseek",
                        "max_concurrency": 10,
                    }
                ],
                owner="fixture-owner",
            )
        )
        self.assertIsNotNone(
            self.store.try_acquire(
                "BETA-QUARANTINE",
                keys=[
                    {
                        "id": "fixture-key",
                        "provider": "deepseek",
                        "max_concurrency": 10,
                    }
                ],
                owner="fixture-owner",
            )
        )
        self.resources = self.snapshot(
            cpu_available=4,
            memory_available_mb=8192,
            disk_free_mb=51200,
        )

        waiting = self.task(
            "ALPHA-RESOURCE",
            "project-alpha",
            cpu=6,
            memory_mb=4096,
            disk_mb=256,
        )
        dependent = self.task(
            "ALPHA-DEPENDENCY",
            "project-alpha",
            cpu=1,
            memory_mb=256,
            disk_mb=32,
            dependencies=["ALPHA-RESOURCE"],
        )
        owner_wait = self.task(
            "BETA-OWNER",
            "project-beta",
            cpu=1,
            memory_mb=256,
            disk_mb=32,
        )
        legacy = self.task(
            "GAMMA-LEGACY",
            "project-gamma",
            cpu=1,
            memory_mb=256,
            disk_mb=32,
            lab_environment="vm-fixture",
        )
        self.store.register_tasks([waiting, dependent, owner_wait, legacy])
        self.registry()
        self.inventory = {
            "schema_version": 1,
            "environments": [
                {
                    "id": "vm-fixture",
                    "kind": "vm",
                    "name": "VM fixture",
                    "platform": "macos",
                    "arch": "arm64",
                    "status": "AVAILABLE_VERIFIED",
                    "capabilities": [],
                }
            ],
            "reservations": [
                {
                    "reservation_id": "LEGACY-LOCK",
                    "environment_id": "vm-fixture",
                    "owner": "legacy-owner",
                }
            ],
        }
        self.runtime(
            "ALPHA-ACTIVE",
            status="ACK",
            scheduler_state="RUNNING",
        )
        self.runtime(
            "BETA-QUARANTINE",
            status="STOP_PENDING",
            scheduler_state="RUNNING",
            release_blocked="process identity not reconciled",
        )
        self.runtime(
            "ALPHA-RESOURCE",
            status="QUEUED",
            scheduler_state="WAITING_RESOURCE",
            queue_reason="insufficient live CPU headroom",
        )
        self.runtime(
            "ALPHA-DEPENDENCY",
            status="QUEUED",
            scheduler_state="WAITING_DEPENDENCY",
            queue_reason="ALPHA-RESOURCE is not accepted",
        )
        self.runtime(
            "BETA-OWNER",
            status="NEEDS_INPUT",
            scheduler_state="WAITING_OWNER",
        )
        self.runtime(
            "GAMMA-LEGACY",
            status="QUEUED",
            scheduler_state="WAITING_RESOURCE",
            queue_reason="legacy inventory lock",
        )

        snapshot = self.render()
        summary = snapshot["summary"]
        self.assertEqual(summary["usage"]["cpu"]["used"], 4)
        self.assertEqual(summary["usage"]["cpu"]["committed"], 3)
        self.assertEqual(summary["usage"]["cpu"]["grant_headroom"], 4)
        self.assertEqual(summary["eligible_pool"]["cpu"], 4)
        self.assertEqual(
            summary["waiting_by_reason"],
            {
                "resource": 1,
                "dependency": 1,
                "owner": 1,
                "quarantine": 1,
                "legacy": 1,
            },
        )
        bosses = {item["name"]: item for item in summary["bosses"]}
        self.assertEqual(
            bosses["Alpha"]["demand"],
            {"cpu": 8.0, "memory_mb": 5120.0, "disk_mb": 384.0},
        )
        self.assertEqual(
            bosses["Alpha"]["held"],
            {"cpu": 2.0, "memory_mb": 1024.0, "disk_mb": 128.0},
        )
        self.assertEqual(
            bosses["Alpha"]["eligible_waiting"],
            {"cpu": 6.0, "memory_mb": 4096.0, "disk_mb": 256.0},
        )
        self.assertEqual(bosses["Alpha"]["waiting"], 2)
        self.assertEqual(bosses["Beta"]["held"]["cpu"], 1)
        self.assertEqual(
            bosses["Beta"]["waiting_by_reason"],
            {
                "resource": 0,
                "dependency": 0,
                "owner": 1,
                "quarantine": 1,
                "legacy": 0,
            },
        )
        self.assertEqual(bosses["Gamma"]["waiting_by_reason"]["legacy"], 1)
        self.assertTrue(all(item["actual_used"] is None for item in summary["bosses"]))
        self.assertLessEqual(len(summary["blockers"]), 2)
        self.assertTrue(any("GPU" in item for item in summary["unknowns"]))

        rendered = dashboard.render_resource_dashboard(snapshot)
        lines = rendered.splitlines()
        self.assertGreaterEqual(len(lines), 10)
        self.assertLessEqual(len(lines), 15)
        self.assertEqual(rendered.count("Vướng mắc"), 2)
        self.assertIn("thực dùng", rendered)
        self.assertIn("Pool khả dụng", rendered)
        self.assertIn("BOSS Alpha", rendered)
        self.assertIn("quarantine 1", rendered)
        self.assertNotIn("project-alpha", rendered)
        self.assertNotIn("fixture-key", rendered)
        self.assertNotIn(str(self.root), rendered)

    def test_long_queue_stays_compact_and_limits_blockers(self):
        tasks = [
            self.task(
                f"LONG-{index:03d}",
                "project-long",
                cpu=7,
                memory_mb=1024,
                disk_mb=64,
            )
            for index in range(60)
        ]
        self.store.register_tasks(tasks)
        (self.root / "runtime/boss/registry.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "projects": {
                        "project-long": {
                            "boss_id": "Long queue",
                            "status": "ACTIVE",
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        self.resources = self.snapshot(
            cpu_available=3,
            memory_available_mb=4096,
            disk_free_mb=40960,
        )
        snapshot = self.render()
        self.assertEqual(snapshot["summary"]["counts"]["waiting"], 60)
        self.assertEqual(len(snapshot["summary"]["blockers"]), 2)
        self.assertEqual(snapshot["summary"]["remaining_waiting"], 58)
        rendered = dashboard.render_resource_dashboard(snapshot)
        self.assertGreaterEqual(len(rendered.splitlines()), 10)
        self.assertLessEqual(len(rendered.splitlines()), 15)
        self.assertEqual(rendered.count("Vướng mắc"), 2)
        self.assertIn("còn 58 task chờ", rendered)
        self.assertNotIn("LONG-059", rendered)


if __name__ == "__main__":
    unittest.main()
