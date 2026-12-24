from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))

import devroom  # noqa: E402


ANDROID_EXACT = "android-avd-cukcuk_pos_tablet_01"
ANDROID_OTHER = "android-avd-bar_01"
ANDROID_BLOCKED = "android-avd-unavailable_01"
IOS_EXACT = "ios-sim-11111111-2222-3333-4444-555555555555"
IOS_OTHER = "ios-sim-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def _environment(
    environment_id: str,
    *,
    platform: str,
    priority: int,
    status: str = "AVAILABLE_VERIFIED",
) -> dict:
    return {
        "id": environment_id,
        "name": environment_id,
        "kind": "emulator" if platform == "android" else "simulator",
        "platform": platform,
        "arch": "arm64",
        "capabilities": ["artifact-transfer", "install", "launch", "test"],
        "status": status,
        "priority": priority,
    }


class ExactMobileLabBindingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.task_dir = self.root / "tasks" / "EXACT-MOBILE-FIXTURE"
        self.task_dir.mkdir(parents=True)
        self.inventory = {
            "schema_version": 1,
            "environments": [
                _environment(ANDROID_OTHER, platform="android", priority=1),
                _environment(ANDROID_EXACT, platform="android", priority=90),
                _environment(
                    ANDROID_BLOCKED,
                    platform="android",
                    priority=0,
                    status="BLOCKED",
                ),
                _environment(IOS_OTHER, platform="ios", priority=1),
                _environment(IOS_EXACT, platform="ios", priority=90),
            ],
            "reservations": [],
        }
        (self.root / "lab-inventory.json").write_text(
            json.dumps(self.inventory),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _task(
        self,
        *,
        platform: str,
        runner: str | None,
        lab_environment: str | None = None,
        capabilities: tuple[str, ...] = ("test",),
    ) -> devroom.TaskContext:
        lab = {
            "platform": platform,
            "arch": "arm64",
            "capabilities": list(capabilities),
        }
        if runner is not None:
            lab["runner"] = runner
        data = {
            "task_id": "EXACT-MOBILE-FIXTURE",
            "project_id": "exact-mobile-fixture",
            "role": "builder",
            "attempt": 1,
            "cwd": str(self.root),
            "output_dirs": [str(self.task_dir)],
            "result_path": str(self.task_dir / "result.json"),
            "dependencies": [],
            "worker": {"model": "fixture", "credential_slot": 1},
            "provider": "deepseek",
            "resource_requirements": {},
            "lab": lab,
            "write_paths": [],
            "read_paths": [],
            "acceptance": [
                {
                    "id": "fixture",
                    "command_argv": [sys.executable, "-c", "pass"],
                }
            ],
        }
        if lab_environment is not None:
            data["lab_environment"] = lab_environment
        return devroom.TaskContext(self.task_dir / "task.json", data, self.root)

    def test_exact_android_runner_ignores_higher_ranked_same_capability_target(
        self,
    ) -> None:
        task = self._task(
            platform="android",
            runner=ANDROID_EXACT,
            lab_environment=ANDROID_EXACT,
        )

        selection = devroom._select_lab_for_task(task, inventory=self.inventory)

        self.assertEqual(selection["selected"]["id"], ANDROID_EXACT)
        self.assertEqual(selection["alternatives"], [])

    def test_exact_ios_runner_ignores_higher_ranked_same_capability_target(
        self,
    ) -> None:
        task = self._task(
            platform="ios",
            runner=IOS_EXACT,
            lab_environment=IOS_EXACT,
        )

        selection = devroom._select_lab_for_task(task, inventory=self.inventory)

        self.assertEqual(selection["selected"]["id"], IOS_EXACT)
        self.assertEqual(selection["alternatives"], [])

    def test_exact_blocked_runner_fails_closed_without_fallback(self) -> None:
        task = self._task(
            platform="android",
            runner=ANDROID_BLOCKED,
            lab_environment=ANDROID_BLOCKED,
        )

        selection = devroom._select_lab_for_task(task, inventory=self.inventory)

        self.assertIsNone(selection["selected"])
        self.assertEqual(
            selection["reason"],
            "lab selection has no available matching environment",
        )

    def test_exact_runner_must_agree_with_task_lab_environment(self) -> None:
        task = self._task(
            platform="android",
            runner=ANDROID_EXACT,
            lab_environment=ANDROID_OTHER,
        )

        with self.assertRaisesRegex(devroom.RoomError, "Exact mobile"):
            devroom._select_lab_for_task(task, inventory=self.inventory)

    def test_exact_runner_must_agree_with_runtime_admission(self) -> None:
        task = self._task(platform="android", runner=ANDROID_EXACT)

        with self.assertRaisesRegex(devroom.RoomError, "Exact mobile"):
            devroom._select_lab_for_task(
                task,
                inventory=self.inventory,
                environment_id=ANDROID_OTHER,
            )

    def test_exact_runner_does_not_bypass_capability_selection(self) -> None:
        task = self._task(
            platform="android",
            runner=ANDROID_EXACT,
            lab_environment=ANDROID_EXACT,
            capabilities=("missing-capability",),
        )

        selection = devroom._select_lab_for_task(task, inventory=self.inventory)

        self.assertIsNone(selection["selected"])

    def test_non_exact_runner_preserves_broad_inventory_ranking(self) -> None:
        task = self._task(platform="android", runner=None)

        selection = devroom._select_lab_for_task(task, inventory=self.inventory)

        self.assertEqual(selection["selected"]["id"], ANDROID_OTHER)
        self.assertIn(
            ANDROID_EXACT,
            [item["id"] for item in selection["alternatives"]],
        )


if __name__ == "__main__":
    unittest.main()
