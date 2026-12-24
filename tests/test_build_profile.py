import argparse
from contextlib import redirect_stdout
from io import StringIO
import json
import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import devroom as ctl
from devroom_boss import BossRegistry

from devroom_build_profile import add_profile_parser, calculate
from devroom_events import EventError


class BuildProfileTests(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parents[1]
        self.config = json.loads((root / "config/room.json").read_text())["scheduler"]["resource_policy"]["build_profiles"]
        self.parser = argparse.ArgumentParser()
        add_profile_parser(self.parser.add_subparsers())

    def plan(self, *params, cpu=15, memory=80000, ac=True, pressure="normal"):
        args = self.parser.parse_args(["build-profile", "--large-cpp", "--compiler-mib", "512",
                                       "--compiler-mib", "768", "--peak-mib", "1202",
                                       "--other-builds", "0", *params])
        return calculate(self.config, args, cpu=cpu, memory_mib=memory, pressure=pressure, plugged=ac)

    def test_large_cpp_auto_and_profile_argv(self):
        out = self.plan("--guest-vcpu", "12", "--guest-available-mib", "58000", "--guest-cpu-percent", "3")
        self.assertEqual(out["selected"], "PERFORMANCE")
        self.assertEqual(out["driver_args"], ["--jobs", "10"])
        self.assertEqual(out["cmake_args"], ["--parallel", "10"])
        self.assertEqual(out["ninja_args"], ["-j", "10"])
        self.assertEqual(out["link_jobs"], 1)
        self.assertEqual(out["observed_mean_mib"], 640)

    def test_maximum_never_exceeds_host_or_guest(self):
        out = self.plan("--profile", "MAXIMUM", "--guest-vcpu", "12",
                        "--guest-available-mib", "55000", "--guest-cpu-percent", "0", cpu=11)
        self.assertEqual(out["compile_jobs"], 11)
        self.assertEqual(out["link_jobs"], 2)
        self.assertEqual(self.plan("--profile", "MAXIMUM", "--jobs", "3")["compile_jobs"], 3)

    def test_current_busy_guest_has_no_new_budget(self):
        out = self.plan("--guest-vcpu", "4", "--guest-available-mib", "10397", "--guest-cpu-percent", "88")
        self.assertEqual(out["decision"], "WAIT")
        self.assertEqual(out["ninja_args"], [])

    def test_guest_reserve_and_competing_builds(self):
        out = self.plan("--guest-vcpu", "12", "--guest-available-mib", "4096", "--guest-cpu-percent", "0")
        self.assertEqual(out["compile_jobs"], 0)
        self.assertEqual(self.plan("--other-builds", "1", cpu=12)["compile_jobs"], 5)

    def test_pressure_power_and_unknowns(self):
        self.assertEqual(self.plan(pressure="critical")["decision"], "WAIT")
        self.assertEqual(self.plan(ac=False)["selected"], "BALANCED")
        self.assertEqual(self.plan("--paging-out")["decision"], "WAIT")
        self.assertEqual(self.plan("--disk-busy-percent", "97")["selected"], "BALANCED")
        self.assertEqual(self.plan("--guest-vcpu", "4", "--guest-available-mib", "10000")["selected"], "BALANCED")

    def test_no_ambiguous_zero_or_invalid_percent(self):
        for params in (("--jobs","0"), ("--guest-vcpu","12"), ("--disk-busy-percent","nan"),
                       ("--peak-mib","-1"), ("--other-builds","-1")):
            with self.subTest(params=params), self.assertRaises(EventError):
                self.plan(*params)

    def test_small_memory_keeps_link_separate(self):
        out = self.plan(memory=3400)
        self.assertEqual(out["decision"], "COMPILE_ONLY")
        self.assertEqual(out["link_jobs"], 0)
        self.assertEqual(out["new_tree_pool_args"], [])

    def test_controller_entrypoint_preserves_admission_and_authority(self):
        with TemporaryDirectory() as folder:
            room = Path(folder).resolve()
            source = room / "source"
            source.mkdir()
            (room / "config").mkdir()
            policy = {"owner_reserve": {"cpu": 2, "memory_mb": 8192}, "build_profiles": self.config}
            (room / "config/room.json").write_text(json.dumps({"scheduler": {"resource_policy": policy}}))
            thread = "aaaaaaaa-0000-4000-8000-000000000001"
            boss = BossRegistry(room).claim(thread, source)
            snapshot = {"cpu_count":18, "cpu_total":18, "cpu_available":16,
                        "memory_total_mb":131072, "memory_available_mb":80000,
                        "memory_pressure_state":"normal"}
            store = ctl.AdmissionStore(room)
            before = store._read_state()
            env = {"CODEX_THREAD_ID":thread, "CODEX_HOME":str(room/"config/codex/boss")}
            capture = StringIO()
            with patch.object(ctl, "ROOT", room), patch.dict(os.environ, env), redirect_stdout(capture), \
                    patch.object(ctl.AdmissionStore, "_resource_snapshot", return_value=snapshot), \
                    patch("devroom_build_profile.ac_power", return_value=True):
                self.assertEqual(ctl.main(["boss","build-profile","--large-cpp","--guest-vcpu","12",
                    "--guest-available-mib","60000","--guest-cpu-percent","2",
                    "--peak-mib","1500","--other-builds","0"]),0)
            profile = json.loads(capture.getvalue())
            self.assertEqual(profile["driver_args"],["--jobs","10"])
            self.assertEqual(profile["scope"],"planning")
            self.assertFalse(profile["grants_admission"])
            self.assertEqual(BossRegistry(room).binding(thread),boss)
            self.assertEqual(store._read_state()["reservations"],before["reservations"])
