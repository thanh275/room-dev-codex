"""Exercise toolchain selection with inert fake tools, never boot a device."""

from pathlib import Path
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import devroom_native_execution as native


class XcodeSelectionTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.work = self.base / "work"
        self.work.mkdir()
        self.developer = self.base / "Xcode Canary.app/Contents/Developer"
        self.tool = self.developer / "usr/bin/simctl"
        self.tool.parent.mkdir(parents=True)
        self.tool.write_bytes(b"fixture")
        self.tool.chmod(0o700)
        self.version = "Xcode 16.2\nBuild version 16C5032a\n"
        self.spec = [{"recipe": native.IOS_SIMULATOR_RECIPE}]
        self.enterContext(mock.patch.dict(os.environ, {"UNRELATED_TEST_FIELD": "filtered"}))
        os.environ.pop("DEVELOPER_DIR", None)
        self.capture = self.enterContext(
            mock.patch.object(native, "_capture_process", side_effect=self.probe)
        )

    def probe(self, command, *, environment, **kwargs):
        self.assertNotIn("UNRELATED_TEST_FIELD", environment)
        if command == ("/usr/bin/xcode-select", "-p"):
            value = str(self.developer)
        else:
            self.assertEqual(environment["DEVELOPER_DIR"], str(self.developer))
            if command == ("/usr/bin/xcodebuild", "-version"):
                value = self.version
            elif command == ("/usr/bin/xcrun", "--find", "simctl"):
                value = str(self.tool)
            else:
                self.fail(f"unexpected command {command}")
        return dict(stdout=value.encode(), returncode=0, timed_out=False, output_limit_exceeded=False)

    def issue(self):
        return native._build_manifests(self.spec, native.RECIPES, self.work)

    def test_new_attempt_accepts_a_different_version_but_existing_grant_does_not(self):
        issued = self.issue()
        self.assertEqual(issued[0]["xcode"]["name"], "Xcode 16.2")
        self.assertEqual(issued[0]["tool"]["path"], str(self.tool))
        self.assertEqual(issued[0]["environment"]["DEVELOPER_DIR"], str(self.developer))
        native._verify_manifests(self.spec, issued, native.RECIPES, self.work)
        self.version = "Xcode 31.0 Beta\nBuild version 31Z9\n"
        with self.assertRaisesRegex(native.NativeJobError, "identity changed"):
            native._verify_manifests(self.spec, issued, native.RECIPES, self.work)
        renewed = self.issue()
        self.assertEqual(renewed[0]["xcode"]["build"], "31Z9")
        native._verify_manifests(self.spec, renewed, native.RECIPES, self.work)

    def test_process_can_select_an_alternate_xcode(self):
        os.environ["DEVELOPER_DIR"] = str(self.developer)
        self.issue()
        self.assertEqual(self.capture.call_args_list[0].kwargs["environment"]["DEVELOPER_DIR"],
                         str(self.developer))

    def test_xcode_must_not_come_from_job_output(self):
        os.environ["DEVELOPER_DIR"] = str(self.work)
        with self.assertRaises(native.NativeJobError):
            self.issue()
        self.capture.assert_not_called()

    def test_rejects_a_tool_from_elsewhere_or_missing(self):
        self.tool = self.base / "simctl"
        with self.assertRaises(native.NativeJobError):
            self.issue()
        self.tool.write_bytes(b"other")
        self.tool.chmod(0o700)
        with self.assertRaises(native.NativeJobError):
            self.issue()

    def test_version_output_needs_a_build_identifier(self):
        self.version = "Xcode 15.0\nBuild version \n"
        with self.assertRaises(native.NativeJobError):
            self.issue()

    def test_unrelated_jobs_never_query_xcode(self):
        self.spec = [{"recipe": "macos-arch-v1"}]
        self.assertNotIn("xcode", self.issue()[0])
        self.capture.assert_not_called()
