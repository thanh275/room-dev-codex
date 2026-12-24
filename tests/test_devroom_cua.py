from contextlib import chdir
import hashlib
import io
import json
from pathlib import Path
import plistlib
import socket
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import devroom_cua as cua


class ScopeTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name).resolve()
        cwd = root / "runtime/staging/lab"
        app = cwd / "Lab.app"
        (app / "Contents").mkdir(parents=True)
        (app / "Contents/Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "test.lab"}))
        task_dir = root / "tasks/QA-FIXTURE"
        task_dir.mkdir(parents=True)
        self.task = SimpleNamespace(
            data={
                "tools": {"mcp": [cua.MCP_ID], "skills": [cua.SKILL_ID]},
                "cua": {"app": str(app), "pid": 42, "window_id": 84, "launch_id": "1890000000000000",
                        "state_id": "fixture", "evidence_dir": str(task_dir / "evidence"), "model_images": False},
                "resource_claims": {"cua:app:test.lab": "EXCLUSIVE", "cua:window:42:84": "EXCLUSIVE",
                                    "cua:state:fixture": "EXCLUSIVE"},
            },
            cwd=cwd, root=root, task_dir=task_dir, output_dirs=[task_dir], role="qa", provider="deepseek",
            task_id="QA-FIXTURE", project_id="fixture", attempt=1,
        )

    def test_requires_qa_and_all_exclusive_claims(self):
        self.assertEqual(cua.task_scope(self.task)["pid"], 42)
        self.task.role = "builder"
        with self.assertRaises(cua.ScopeError):
            cua.task_scope(self.task)
        self.task.role = "qa"
        self.task.data["resource_claims"]["cua:state:fixture"] = "SHARED"
        with self.assertRaises(cua.ScopeError):
            cua.task_scope(self.task)

    def test_ordinary_worker_has_no_cua(self):
        self.task.data = {"tools": {"mcp": [], "skills": []}}
        self.assertIsNone(cua.task_scope(self.task))

    def test_stale_target_token_and_foreground_are_refused(self):
        backend = Mock(return_value={"structuredContent": {"elements": [
            {"element_token": "s00000a:1", "role": "AXButton", "label": "commit"},
        ]}})
        tools = cua.ScopedTools(cua.task_scope(self.task), backend, Mock(), False, lambda: cua.CAPABILITIES)
        with self.assertRaises(cua.ScopeError):
            tools.invoke("click", {"element_token": "s00000a:1"})
        tools.invoke("observe", {})
        with self.assertRaises(cua.ScopeError):
            tools.invoke("click", {"element_token": "s00000a:1", "delivery_mode": "foreground"})
        tools.invoke("click", {"element_token": "s00000a:1"})
        self.assertEqual(backend.call_args.args[1]["delivery_mode"], "background")
        self.assertEqual(backend.call_args.args[1]["scope"], "window")
        self.assertEqual(backend.call_args.args[1]["window_id"], 84)
        with self.assertRaises(cua.ScopeError):
            tools.invoke("click", {"element_token": "s00000a:1"})

    def test_unqualified_build_cannot_send_input(self):
        backend = Mock()
        tools = cua.ScopedTools(cua.task_scope(self.task), backend, Mock(), False, lambda: cua.READ_CAPABILITIES)
        self.assertEqual(cua.qualified_capabilities(self.task.root, cua.task_scope(self.task)), cua.READ_CAPABILITIES)
        self.assertNotIn("click", [tool["name"] for tool in cua.mcp_tools(False, cua.READ_CAPABILITIES)])
        with self.assertRaises(cua.ScopeError):
            tools.invoke("click", {"element_token": "s00000a:1"})
        backend.assert_not_called()

    def test_registry_grants_independent_operations_only_for_matching_executable(self):
        scope = cua.task_scope(self.task)
        bundle = Path(scope["app"]) / "Contents"
        (bundle / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "test.lab", "CFBundleExecutable": "lab"}))
        binary = bundle / "MacOS/lab"
        binary.parent.mkdir()
        binary.write_bytes(b"fixture")
        catalog = self.task.root / cua.QUALIFIED_INPUT
        catalog.parent.mkdir()
        catalog.write_text(json.dumps({"driver": "0.73.7", "targets": [{
            "bundle_id": "test.lab", "state_id": "fixture", "app": scope["app"],
            "executable_sha256": hashlib.sha256(b"fixture").hexdigest(),
            "capabilities": {
                "observe": {"status": "qualified", "evidence": ["observed.json"]},
                "type": {"status": "qualified", "evidence": ["input.json"]},
                "scroll": {"status": "blocked", "evidence": ["scroll.json"]},
                "click": {"status": "qualified", "evidence": []},
            },
        }]}))
        granted = cua.qualified_capabilities(self.task.root, scope)
        self.assertEqual(granted, {"observe", "type"})
        self.assertEqual({tool["name"] for tool in cua.mcp_tools(True, granted)}, {"observe", "type_text"})
        backend = Mock()
        tools = cua.ScopedTools(scope, backend, Mock(), True, lambda: granted)
        for unavailable in ("capture", "preview", "click", "scroll"):
            with self.subTest(unavailable=unavailable), self.assertRaises(cua.ScopeError):
                tools.invoke(unavailable, {})
        backend.assert_not_called()

        binary.write_bytes(b"changed fixture")
        self.assertEqual(cua.qualified_capabilities(self.task.root, scope), frozenset())

    def test_capture_policy_does_not_allow_tree_or_model_images(self):
        scope = cua.task_scope(self.task)
        driver = cua.Driver(self.task, scope, False, lambda: frozenset({"capture"}))
        driver.rpc = Mock()
        with socket.socket(socket.AF_UNIX) as endpoint:
            def start(argv, *, cwd, **_kwargs):
                if argv[1] == "serve":
                    with chdir(cwd):
                        endpoint.bind(argv[argv.index("--socket") + 1])
                return Mock()

            with patch.object(cua.subprocess, "Popen", side_effect=start):
                driver.start()
            rules = driver.policy.read_text()
        self.assertIn("input.arguments.include_accessibility_tree == false", rules)
        self.assertIn("input.arguments.include_screenshot == false", rules)
        self.assertIn("input.arguments.screenshot_out_file", rules)
        self.assertNotIn("include_accessibility_tree == true", rules)
        self.assertNotIn("include_screenshot == true", rules)

    def test_service_socket_is_not_nested_in_archived_evidence(self):
        scope = cua.task_scope(self.task)
        driver = cua.Driver(self.task, scope, True, lambda: cua.READ_CAPABILITIES)
        driver.rpc = Mock()
        with socket.socket(socket.AF_UNIX) as endpoint:
            def start(argv, *, cwd, **_kwargs):
                if argv[1] == "serve":
                    with chdir(cwd):
                        endpoint.bind(argv[argv.index("--socket") + 1])
                proc = Mock()
                proc.poll.return_value = None
                return proc

            with patch.object(cua.subprocess, "Popen", side_effect=start):
                driver.start()
            self.assertEqual(driver.socket.parent, self.task.task_dir)
            self.assertTrue(driver.socket.is_socket())
            self.assertFalse(list(Path(scope["evidence_dir"]).glob("**/*.sock")))

    def test_text_only_capture_ack_and_observe_omit_images(self):
        def backend(name, arguments):
            if "screenshot_out_file" in arguments:
                Path(arguments["screenshot_out_file"]).write_bytes(cua.PNG_HEADER)
            return {"structuredContent": {"elements": [{"element_token": "s00000b:1"}]},
                    "content": [{"type": "image", "data": "SHOULD_NOT_LEAK"}]}
        tools = cua.ScopedTools(cua.task_scope(self.task), backend, Mock(), False, lambda: cua.CAPABILITIES)
        messages = [
            {"id": 1, "method": "tools/list"},
            {"id": 2, "method": "tools/call", "params": {"name": "observe"}},
            {"id": 3, "method": "tools/call", "params": {"name": "capture"}},
            {"id": 4, "method": "tools/call", "params": {"name": "preview"}},
        ]
        response = io.StringIO()
        cua.serve([json.dumps(message) for message in messages], response, tools)
        self.assertNotIn("SHOULD_NOT_LEAK", response.getvalue())
        lines = [json.loads(line)["result"] for line in response.getvalue().splitlines()]
        self.assertNotIn("preview", [tool["name"] for tool in lines[0]["tools"]])
        self.assertTrue(Path(lines[2]["content"][0]["text"]).is_file())
        self.assertTrue(lines[3]["isError"])
