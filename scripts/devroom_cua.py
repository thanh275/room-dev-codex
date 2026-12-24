"""Task-scoped Cua Driver tools for native QA Workers."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import selectors
import signal
import subprocess
import sys
import tempfile
import time


MCP_ID = "cua-driver"
SKILL_ID = "skill.room.background-computer-use"
DRIVER = Path("runtime/tools/cua-driver/cua-driver-rs-0.73.7-darwin-arm64/"
              "CuaDriver.app/Contents/MacOS/cua-driver")
PROBE = Path("runtime/tools/cua-driver/window-probe")
SKILL = Path("config/skills/background-computer-use/SKILL.md")
QUALIFIED_INPUT = Path("config/cua-input-qualification.json")
INPUT_TRIAL = Path("runtime/tools/cua-driver/input-trial.json")
READ_CAPABILITIES = frozenset({"observe", "capture", "preview"})
INPUT_CAPABILITIES = frozenset({"click", "type", "scroll"})
CAPABILITIES = READ_CAPABILITIES | INPUT_CAPABILITIES
TOKEN = re.compile(r"s[0-9a-f]+:[0-9]+")
STATE_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,79}")
BUNDLE_ID = re.compile(r"[A-Za-z0-9.-]{1,200}")
PNG_HEADER = b"\x89PNG\r\n\x1a\n"


class ScopeError(ValueError):
    pass


def _selected(data, kind, name):
    tools = data.get("tools") or {}
    selected = tools.get(kind, []) if isinstance(tools, dict) else []
    return isinstance(selected, list) and name in selected


def task_scope(task):
    """Validate an explicitly scheduled, single-window QA assignment."""
    scope = task.data.get("cua")
    requested = _selected(task.data, "mcp", MCP_ID)
    skill = _selected(task.data, "skills", SKILL_ID)
    if scope is None and not requested and not skill:
        return None
    if (
        not requested
        or not skill
        or task.role.casefold() != "qa"
        or task.provider not in {"deepseek", "openai-login"}
    ):
        raise ScopeError("CUA requires an explicit native QA assignment with its MCP and skill")
    fields = {"app", "pid", "window_id", "launch_id", "state_id", "evidence_dir", "model_images"}
    if not isinstance(scope, dict) or not fields <= set(scope) <= fields | {"capabilities"}:
        raise ScopeError("Invalid CUA assignment fields")
    requested_capabilities = scope.get("capabilities", sorted(CAPABILITIES))
    if (not isinstance(requested_capabilities, list) or not requested_capabilities
            or any(not isinstance(name, str) or name not in CAPABILITIES for name in requested_capabilities)
            or len(requested_capabilities) != len(set(requested_capabilities))):
        raise ScopeError("Invalid CUA capability selection")
    if any(type(scope[key]) is not int or not 1 < scope[key] < 2**31
           for key in ("pid", "window_id")):
        raise ScopeError("CUA requires a valid target PID and window ID")
    if (not isinstance(scope["launch_id"], str) or not re.fullmatch(r"[0-9]{10,18}", scope["launch_id"])
            or not isinstance(scope["state_id"], str) or not STATE_ID.fullmatch(scope["state_id"])
            or type(scope["model_images"]) is not bool):
        raise ScopeError("Invalid CUA launch identity, state or image mode")
    if task.provider == "openai-login" and scope["model_images"]:
        raise ScopeError("Login Worker CUA is limited to the qualified text-only route")
    if not all(isinstance(scope[key], str) and Path(scope[key]).is_absolute()
               for key in ("app", "evidence_dir")):
        raise ScopeError("CUA app and evidence paths must be absolute")
    app = Path(scope["app"]).resolve()
    evidence = Path(scope["evidence_dir"]).resolve()
    if (app.suffix != ".app" or not app.is_relative_to(task.cwd)
            or not any(app.is_relative_to(task.root / "runtime" / area) for area in ("staging", "worktrees"))):
        raise ScopeError("CUA targets must be isolated application bundles staged inside the room")
    if (evidence == task.task_dir or not evidence.is_relative_to(task.task_dir)
            or not any(evidence.is_relative_to(output) for output in task.output_dirs)):
        raise ScopeError("CUA evidence must be inside this task's declared output")
    try:
        bundle = plistlib.loads((app / "Contents/Info.plist").read_bytes())["CFBundleIdentifier"]
    except (OSError, ValueError, KeyError, plistlib.InvalidFileException):
        raise ScopeError("Cannot verify the staged CUA application bundle") from None
    if not isinstance(bundle, str) or not BUNDLE_ID.fullmatch(bundle):
        raise ScopeError("Invalid CUA bundle identifier")
    claims = {
        f"cua:app:{bundle.casefold()}": "EXCLUSIVE",
        f"cua:window:{scope['pid']}:{scope['window_id']}": "EXCLUSIVE",
        f"cua:state:{scope['state_id']}": "EXCLUSIVE",
    }
    declared = task.data.get("resource_claims")
    if not isinstance(declared, dict) or any(declared.get(key) != value for key, value in claims.items()):
        raise ScopeError("CUA app, window and shared state require EXCLUSIVE reservations")
    return {**scope, "app": str(app), "bundle_id": bundle.casefold(),
            "evidence_dir": str(evidence), "claims": claims, "capabilities": frozenset(requested_capabilities)}


def render_worker_config(task, root, model_catalog, worker_home, config, write_text):
    scope = task_scope(task)
    installed_skill = worker_home / "skills/background-computer-use/SKILL.md"
    if scope is None:
        installed_skill.unlink(missing_ok=True)
        return
    image_input = False
    if scope["model_images"]:
        models = json.loads(model_catalog.read_text(encoding="utf-8"))["models"]
        image_input = any(model["slug"] == task.model and "image" in model.get("input_modalities", ())
                          for model in models)
        if not image_input:
            raise ScopeError("The selected model is not verified for images in the room catalog")
    args = [str(root / "scripts/devroom_cua.py"), str(task.path), "--attempt", str(task.attempt)]
    if not image_input:
        args.append("--text-only")
    config.setdefault("mcp_servers", {})[MCP_ID] = {
        "command": sys.executable, "args": args, "env_vars": ["CODEX_HOME"], "startup_timeout_sec": 15, "tool_timeout_sec": 60,
        "default_tools_approval_mode": "approve",
    }
    write_text(installed_skill,
               (root / SKILL).read_text(encoding="utf-8"), mode=0o600)



def executable_digest(scope):
    app = Path(scope["app"])
    name = plistlib.loads((app / "Contents/Info.plist").read_bytes())["CFBundleExecutable"]
    directory = app / "Contents/MacOS"
    binary = (directory / name).resolve()
    if not binary.is_relative_to(directory):
        raise ScopeError("CUA executable escaped its bundle")
    with binary.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def qualified_capabilities(root, scope):
    """Resolve a reviewed build and independently grant only its verified capabilities."""
    try:
        catalog = json.loads((root / QUALIFIED_INPUT).read_text(encoding="utf-8"))
        if catalog["driver"] != "0.73.7":
            return READ_CAPABILITIES
        matches = [entry for entry in catalog["targets"] if entry["bundle_id"] == scope["bundle_id"]
                   and entry["state_id"] == scope["state_id"] and entry["app"] == scope["app"]]
        if not matches:
            return READ_CAPABILITIES
        if len(matches) != 1 or executable_digest(scope) != matches[0]["executable_sha256"]:
            return frozenset()
        return frozenset(
            name for name, result in matches[0]["capabilities"].items()
            if name in CAPABILITIES and result["status"] == "qualified"
            and isinstance(result.get("evidence"), list) and result["evidence"]
            and all(isinstance(path, str) and path for path in result["evidence"])
        )
    except FileNotFoundError:
        return READ_CAPABILITIES
    except (OSError, ValueError, KeyError, TypeError, AttributeError, plistlib.InvalidFileException):
        return frozenset()


def scoped_trial_capabilities(task, scope):
    """Temporarily admit the named operations of one witnessed LAB assignment."""
    try:
        path = task.root / INPUT_TRIAL
        if path.is_symlink():
            return frozenset()
        trials = json.loads(path.read_text(encoding="utf-8"))["trials"]
        trial = trials.get(task.task_id, {})
        task_digest = hashlib.sha256(json.dumps(task.data, sort_keys=True).encode()).hexdigest()
        now = time.time()
        if (trial["task"] != task.task_id or trial["attempt"] != task.attempt
                or trial["packet_sha256"] != task_digest or not now < trial["expires"] <= now + 420):
            return frozenset()
        monitor = (task.root / trial["witness"]).resolve()
        if not monitor.is_relative_to(task.task_dir) or not 0 <= now - monitor.stat().st_mtime <= 1:
            return frozenset()
        names = trial["capabilities"]
        if (not isinstance(names, list) or any(name not in CAPABILITIES for name in names)
                or executable_digest(scope) != trial["executable_sha256"]):
            return frozenset()
        return frozenset(names)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, plistlib.InvalidFileException):
        return frozenset()


def verify_reservation(task, scope):
    state = json.loads((task.root / "tasks/runtime/admission.json").read_text(encoding="utf-8"))
    row = state["tasks"].get(task.task_id, {})
    digest = hashlib.sha256(json.dumps(task.data, sort_keys=True).encode()).hexdigest()
    if row.get("packet_sha256") != digest:
        raise ScopeError("CUA task packet changed after registration")
    if not any(
        entry.get("state") == "launched" and entry.get("task_id") == task.task_id
        and entry.get("project_id") == task.project_id and entry.get("attempt") == task.attempt
        and all(entry.get("resource_claims", {}).get(key) == value for key, value in scope["claims"].items())
        for entry in state["reservations"].values()
    ):
        raise ScopeError("CUA requires a live reservation for this attempt")


def verify_window(probe, scope):
    proc = subprocess.run(
        [str(probe), "verify", str(scope["pid"]), str(scope["window_id"]), scope["app"], scope["launch_id"]],
        capture_output=True, timeout=5, check=False,
    )
    if proc.returncode != 0:
        raise ScopeError("CUA target closed, changed, became foreground or left the active display")


TOOLS = {
    "observe": ("Read the assigned window's accessibility tree.", {}),
    "capture": ("Save a PNG of the assigned window to task evidence.", {}),
    "click": ("Press an AX element from the latest observe result.", {
        "element_token": {"type": "string"},
    }),
    "type_text": ("Insert plain single-line text into an observed AX element.", {
        "element_token": {"type": "string"}, "text": {"type": "string", "maxLength": 2000},
    }),
    "scroll": ("Scroll an observed AX element by a bounded number of lines.", {
        "element_token": {"type": "string"},
        "direction": {"enum": ["up", "down", "left", "right"]},
        "amount": {"type": "integer", "minimum": 1, "maximum": 12},
    }),
}


def tool_capability(name):
    return "type" if name == "type_text" else name


def mcp_tools(image_input, allowed):
    tools = {name: value for name, value in TOOLS.items() if tool_capability(name) in allowed}
    if image_input and "preview" in allowed:
        tools["preview"] = ("Return a screenshot of the assigned synthetic LAB window.", {})
    return [
        {"name": name, "description": description, "inputSchema": {
            "type": "object", "properties": properties, "required": list(properties),
            "additionalProperties": False,
        }}
        for name, (description, properties) in tools.items()
    ]



def error_result(message):
    return {"isError": True, "content": [{"type": "text", "text": message}]}


def text_result(message):
    return {"content": [{"type": "text", "text": message}]}


class ScopedTools:
    def __init__(self, scope, call, guard, image_input, allowed_capabilities):
        self.scope = scope
        self.call = call
        self.guard = guard
        self.image_input = image_input
        self.allowed_capabilities = allowed_capabilities
        self.tokens = set()

    def invoke(self, name, arguments):
        if not isinstance(name, str) or (name not in TOOLS and not (self.image_input and name == "preview")):
            raise ScopeError("Tool unavailable in this CUA assignment")
        if tool_capability(name) not in self.allowed_capabilities():
            raise ScopeError("This CUA capability is unavailable for the assigned build. Use its qualified fallback.")
        properties = TOOLS.get(name, ("", {}))[1]
        if not isinstance(arguments, dict) or set(arguments) != set(properties):
            raise ScopeError("Invalid CUA arguments")
        if "element_token" in arguments and (
            not isinstance(arguments["element_token"], str) or arguments["element_token"] not in self.tokens
        ):
            raise ScopeError("Read the assigned window and use an element token from that observation")
        if name == "type_text" and (
            not isinstance(arguments["text"], str) or not 0 < len(arguments["text"]) <= 2000
            or not arguments["text"].isprintable()
        ):
            raise ScopeError("CUA typing accepts plain, single-line text only")
        if name == "scroll" and (
            arguments["direction"] not in ("up", "down", "left", "right")
            or type(arguments["amount"]) is not int or not 1 <= arguments["amount"] <= 12
        ):
            raise ScopeError("Invalid CUA scroll")
        self.guard()
        target = {key: self.scope[key] for key in ("pid", "window_id")}
        if name == "capture":
            return self.capture(target)
        if name == "preview":
            result = self.call("get_window_state", {
                **target, "include_screenshot": True, "include_accessibility_tree": False, "max_dimension": 1280,
            })
            images = [block for block in result.get("content", []) if block.get("type") == "image"]
            if result.get("isError") or not images:
                return error_result("CUA did not return a screenshot for this window")
            return {"content": images[:1]}
        if name == "observe":
            result = self.call("get_window_state", {
                **target, "include_screenshot": False, "include_accessibility_tree": True,
                "max_elements": 250, "tree_format": "elements",
            })
            state = result.get("structuredContent", {})
            elements = state.get("elements", []) if isinstance(state, dict) else []
            if result.get("isError") or not elements:
                self.tokens.clear()
                return error_result("CUA returned no accessible controls for the assigned window. Check permission or use the approved fallback.")
            self.tokens = {row["element_token"] for row in elements if isinstance(row, dict)
                           and isinstance(row.get("element_token"), str) and TOKEN.fullmatch(row["element_token"])}
            controls = [
                {key: row[key] for key in ("element_token", "role", "label", "value", "actions", "frame") if key in row}
                for row in elements if isinstance(row, dict)
            ]
            return text_result(json.dumps(controls, ensure_ascii=False)[:36000])
        self.tokens.clear()
        result = self.call(name, {**arguments, **target, "delivery_mode": "background", "scope": "window"})
        self.guard()
        structured = result.get("structuredContent", {})
        outcome = {
            key: structured[key] for key in ("status", "effect", "code", "delivery", "route", "path")
            if isinstance(structured, dict) and isinstance(structured.get(key), str)
        }
        return (error_result if result.get("isError") else text_result)(
            json.dumps(outcome, ensure_ascii=False) + " Re-read the window and verify app-owned state."
        )

    def capture(self, target):
        directory = Path(self.scope["evidence_dir"])
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if directory.resolve() != directory:
            raise ScopeError("CUA evidence path changed")
        with tempfile.NamedTemporaryFile(dir=directory, suffix=".png", delete=False) as file:
            path = Path(file.name)
        try:
            result = self.call("get_window_state", {
                **target, "include_screenshot": False, "include_accessibility_tree": False,
                "screenshot_out_file": str(path),
            })
            with path.open("rb") as image:
                verified = image.read(len(PNG_HEADER)) == PNG_HEADER
            if result.get("isError") or not verified:
                raise ScopeError("Window PNG unavailable. Check Screen Recording permission.")
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        return text_result(str(path))


def send(stream, message):
    stream.write(json.dumps(message, ensure_ascii=False) + "\n")
    stream.flush()


class Driver:
    def __init__(self, task, scope, text_only, allowed_capabilities):
        self.task = task
        self.scope = scope
        self.text_only = text_only
        self.allowed_capabilities = allowed_capabilities
        self.process = None
        self.daemon = None
        self.policy = None
        self.socket = None
        self.request_id = 0
        self.started_capabilities = frozenset()

    def start(self):
        evidence = Path(self.scope["evidence_dir"])
        evidence.mkdir(parents=True, exist_ok=True, mode=0o700)
        if evidence.resolve() != evidence:
            raise ScopeError("CUA evidence path changed")
        # The attempt archive copies evidence directories. Keep the transient
        # service socket at task level, where the archive skips special files.
        cwd = self.task.task_dir
        with tempfile.NamedTemporaryFile(dir=cwd, prefix=".cua-", suffix=".rego", delete=False) as policy:
            self.policy = Path(policy.name)
        self.socket = self.policy.with_suffix(".sock")
        driver = str(self.task.root / DRIVER)
        env = {key: value for key, value in os.environ.items()
               if key in ("HOME", "USER", "LOGNAME", "PATH", "TMPDIR", "LANG")}
        target = {key: f'input.arguments.{key} == {self.scope[key]}' for key in ("pid", "window_id")}
        conditions = "\n".join(target.values())
        evidence_prefix = json.dumps(str(evidence) + "/")
        read_fields = '{"pid", "window_id", "include_screenshot", "include_accessibility_tree", "max_elements", "tree_format", "max_dimension", "screenshot_out_file"}'
        allowed = self.allowed_capabilities()
        self.started_capabilities = allowed
        native = []
        if "observe" in allowed:
            native.append(f'allow if {{ input.tool == "get_window_state"\n{conditions}\n'
                          f'count(object.keys(input.arguments) - {read_fields}) == 0\n'
                          'input.arguments.include_accessibility_tree == true\n'
                          'input.arguments.include_screenshot == false\n'
                          'not "screenshot_out_file" in object.keys(input.arguments)\n}')
        if "capture" in allowed:
            native.append(f'allow if {{ input.tool == "get_window_state"\n{conditions}\n'
                          f'count(object.keys(input.arguments) - {read_fields}) == 0\n'
                          'input.arguments.include_accessibility_tree == false\n'
                          'input.arguments.include_screenshot == false\n'
                          f'startswith(input.arguments.screenshot_out_file, {evidence_prefix})\n'
                          f'regex.match("^tmp[a-z0-9_]+[.]png$", trim_prefix(input.arguments.screenshot_out_file, {evidence_prefix}))\n}}')
        if "preview" in allowed and not self.text_only:
            native.append(f'allow if {{ input.tool == "get_window_state"\n{conditions}\n'
                          f'count(object.keys(input.arguments) - {read_fields}) == 0\n'
                          'input.arguments.include_accessibility_tree == false\n'
                          'input.arguments.include_screenshot == true\n'
                          'not "screenshot_out_file" in object.keys(input.arguments)\n}')
        base_fields = {"pid", "window_id", "scope", "delivery_mode", "element_token"}
        for name in ("click", "type_text", "scroll"):
            if tool_capability(name) not in allowed:
                continue
            keys = "{" + ", ".join(json.dumps(key) for key in sorted(base_fields | TOOLS[name][1].keys())) + "}"
            native.append(f'allow if {{ input.tool == "{name}"\n{conditions}\n'
                          'input.arguments.delivery_mode == "background"\n'
                          'input.arguments.scope == "window"\n'
                          'is_string(input.arguments.element_token)\n'
                          f'object.keys(input.arguments) == {keys}\n}}')
        # The service policy independently constrains the native socket. The
        # proxy additionally validates every argument and owns evidence paths.
        self.policy.write_text("package cua.policy\ndefault allow = false\n" + "\n".join(native), encoding="utf-8")
        env.update(CUA_DRIVER_POLICY_FILE=str(self.policy), CUA_DRIVER_RS_TELEMETRY_ENABLED="0",
                   CUA_DRIVER_RS_UPDATE_CHECK="false")
        socket_name = self.socket.name
        # A relative socket name keeps the macOS sockaddr below its byte limit.
        with (evidence / "driver.stderr.log").open("ab") as log:
            self.daemon = subprocess.Popen(
                [driver, "serve", "--socket", socket_name, "--no-automation-prompts", "--no-overlay"],
                cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True,
            )
            deadline = time.monotonic() + 10
            while not (cwd / socket_name).is_socket():
                if self.daemon.poll() is not None or time.monotonic() >= deadline:
                    raise ScopeError("Scoped CUA service did not start. See task-local driver stderr.")
                time.sleep(0.05)
            command = [driver, "mcp", "--socket", socket_name]
            if self.text_only:
                command.append("--text-only")
            self.process = subprocess.Popen(command, cwd=cwd, env=env, text=True, encoding="utf-8",
                                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log)
        self.rpc("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                "clientInfo": {"name": "devroom-cua", "version": "1"}})
        send(self.process.stdin, {"jsonrpc": "2.0", "method": "notifications/initialized"})

    def rpc(self, method, params):
        self.request_id += 1
        send(self.process.stdin, {"jsonrpc": "2.0", "id": self.request_id, "method": method, "params": params})
        with selectors.DefaultSelector() as ready:
            ready.register(self.process.stdout, selectors.EVENT_READ)
            if not ready.select(40):
                raise ScopeError("Scoped CUA Driver request timed out")
            line = self.process.stdout.readline()
        if not line:
            raise ScopeError("Scoped CUA Driver exited")
        message = json.loads(line)
        if message.get("id") != self.request_id or "result" not in message:
            raise ScopeError("Scoped CUA Driver refused the request")
        return message["result"]

    def call(self, name, arguments):
        try:
            if self.process is not None and self.started_capabilities != self.allowed_capabilities():
                self.close()
                self.process = self.daemon = self.policy = self.socket = None
                if tool_capability(name) in INPUT_CAPABILITIES:
                    raise ScopeError("CUA capability policy changed. Take a new observation before input.")
            if self.process is None:
                self.start()
            return self.rpc("tools/call", {"name": name, "arguments": arguments})
        except (OSError, ValueError, subprocess.SubprocessError):
            self.close()
            self.process = self.daemon = self.policy = self.socket = None
            raise

    def close(self):
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        if self.daemon is not None and self.daemon.poll() is None:
            try:
                os.killpg(self.daemon.pid, signal.SIGTERM)
                self.daemon.wait(timeout=5)
            except ProcessLookupError:
                pass
            except subprocess.TimeoutExpired:
                os.killpg(self.daemon.pid, signal.SIGKILL)
                self.daemon.wait()
        if self.socket is not None:
            self.socket.unlink(missing_ok=True)
        if self.policy is not None:
            self.policy.unlink(missing_ok=True)


def serve(lines, output, scoped):
    for line in lines:
        request = json.loads(line)
        if "id" not in request:
            continue
        method = request.get("method")
        params = request.get("params") or {}
        if method == "initialize":
            result = {
                "protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                "serverInfo": {"name": MCP_ID, "version": "1"},
            }
        elif method == "tools/list":
            result = {"tools": mcp_tools(scoped.image_input, scoped.allowed_capabilities())}
        elif method == "tools/call":
            try:
                result = scoped.invoke(params.get("name"), params.get("arguments", {}))
            except (ScopeError, OSError, ValueError, subprocess.SubprocessError) as exc:
                message = str(exc) if isinstance(exc, ScopeError) else "Scoped CUA request failed. See task-local evidence."
                result = error_result(message)
        else:
            send(output, {"jsonrpc": "2.0", "id": request["id"],
                          "error": {"code": -32601, "message": "Method unavailable"}})
            continue
        send(output, {"jsonrpc": "2.0", "id": request["id"], "result": result})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("packet")
    parser.add_argument("--attempt", type=int, required=True)
    parser.add_argument("--text-only", action="store_true")
    args = parser.parse_args()
    # The controller imports this file for validation and config rendering.
    import devroom

    try:
        task = devroom.load_task(args.packet, registered=True)
        scope = task_scope(task)
        profile = task.root / "config/codex/workers" / task.worker_id
        calling_profile = os.environ.get("CODEX_HOME")
        if (scope is None or args.attempt != task.attempt or not calling_profile
                or Path(calling_profile).resolve() != profile or args.text_only == scope["model_images"]):
            raise ScopeError("CUA is available only in the assigned QA Worker profile and modality")
        if not all((task.root / path).is_file() for path in (DRIVER, PROBE)):
            raise ScopeError("Room CUA package or window probe is missing")

        def guard():
            verify_reservation(task, scope)
            verify_window(task.root / PROBE, scope)

        def allowed_capabilities():
            granted = qualified_capabilities(task.root, scope) | scoped_trial_capabilities(task, scope)
            if args.text_only:
                granted = granted - {"preview"}
            return granted & scope["capabilities"]

        driver = Driver(task, scope, args.text_only, allowed_capabilities)
        trace = Path(scope["evidence_dir"]) / "cua-boundaries.jsonl"

        def call_with_evidence(name, arguments):
            def record(phase, **fields):
                with trace.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps({"tool": name, "phase": phase,
                                             "time_ns": time.monotonic_ns(), **fields}) + "\n")

            record("before")
            try:
                result = driver.call(name, arguments)
            except BaseException:
                record("after", error=True)
                raise
            outcome = result.get("structuredContent")
            outcome = outcome if isinstance(outcome, dict) else {}
            status = {key: value[:160] for key, value in outcome.items()
                      if key in {"status", "effect", "code", "delivery", "route", "path"} and isinstance(value, str)}
            record("after", error=bool(result.get("isError")), **status)
            return result

        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        try:
            serve(sys.stdin, sys.stdout, ScopedTools(scope, call_with_evidence, guard, not args.text_only, allowed_capabilities))
        finally:
            driver.close()
    except (ScopeError, devroom.RoomError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
