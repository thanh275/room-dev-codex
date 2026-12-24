#!/usr/bin/env python3
"""OFFLINE Guest-only one-shot qualification helper for the prebuilt GuestLAB fixture.

Adapter contract:
  argv[1] workspace directory
  argv[2] prebuilt, ad-hoc signed workspace/Build/Debug/GuestLAB.app
  argv[3] workspace/oracle.json
Optional flags after argv[3], e.g. --capture-only.
"""
import hashlib
import json
import os
from pathlib import Path
import plistlib
import signal
import struct
import subprocess
import sys
import time

BUNDLE = "vn.phongdevcodex.vmguestlab"
TITLE = "PDX Guest CUA LAB"
DRIVER_BUNDLE = "com.trycua.driver"
DRIVER_SHA256 = "95adb77a094b5bf58ef9b544945b91629b2b5b62809ae90266f1023659669b56"
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


class CommandResult:
    def __init__(self, returncode, stdout, stderr):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def run(*parts, timeout=60):
    try:
        result = subprocess.run([str(x) for x in parts], capture_output=True, timeout=timeout, check=False)
        return CommandResult(result.returncode, result.stdout, result.stderr)
    except subprocess.TimeoutExpired as exc:
        return CommandResult(124, b"", str(exc).encode("utf-8", "replace"))
    except OSError as exc:
        return CommandResult(127, b"", str(exc).encode("utf-8", "replace"))


def wait_for(read, timeout=10):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            result = read()
        except (OSError, ValueError, KeyError, TypeError):
            result = None
        if result:
            return result
        time.sleep(0.25)
    return None


def read_json(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}


def write_json(path, payload):
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, sort_keys=True) + "\n")
    tmp.replace(path)


def sha256_file(path):
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def plist_bundle_id(app_path):
    info = Path(app_path) / "Contents" / "Info.plist"
    try:
        with info.open("rb") as handle:
            return plistlib.load(handle).get("CFBundleIdentifier")
    except (OSError, ValueError, plistlib.InvalidFileException):
        return None


def process_matches(pid, executable):
    if pid is None:
        return False
    result = run("/bin/ps", "-p", str(pid), "-o", "command=")
    if result.returncode != 0:
        return False
    command_line = result.stdout.decode("utf-8", "replace").strip()
    return command_line.startswith(str(executable) + " ")


def safe_token(value):
    if not isinstance(value, str):
        return None
    token = value.strip()
    if 0 < len(token) < 80 and token.replace("_", "").replace("-", "").isalnum():
        return token
    return None


def png_dimensions(data):
    if len(data) < 26 or data[:8] != PNG_MAGIC or data[12:16] != b"IHDR":
        return None
    width, height = struct.unpack(">II", data[16:24])
    if width < 1 or height < 1:
        return None
    return width, height


def valid_png(path):
    try:
        data = Path(path).read_bytes()
    except OSError:
        return None
    dims = png_dimensions(data)
    if dims is None:
        return None
    return data, dims


def bmp_pixels(data):
    if len(data) < 54 or data[:2] != b"BM":
        return None
    try:
        pixel_offset = struct.unpack_from("<I", data, 10)[0]
        dib_size = struct.unpack_from("<I", data, 14)[0]
        if dib_size < 40:
            return None
        width = struct.unpack_from("<i", data, 18)[0]
        height = struct.unpack_from("<i", data, 22)[0]
        bpp = struct.unpack_from("<H", data, 28)[0]
        compression = struct.unpack_from("<I", data, 30)[0]
    except struct.error:
        return None
    if width <= 0 or height == 0 or bpp not in (24, 32):
        return None
    if compression == 3 and bpp == 32 and pixel_offset >= 66:
        if struct.unpack_from("<3I", data, 54) != (0x00FF0000, 0x0000FF00, 0x000000FF):
            return None
    elif compression != 0:
        return None
    abs_height = abs(height)
    bytes_per_pixel = bpp // 8
    row_size = ((width * bytes_per_pixel + 3) // 4) * 4
    if pixel_offset + abs_height * row_size > len(data):
        return None
    rows = []
    for row_index in range(abs_height):
        start = pixel_offset + row_index * row_size
        rows.append(data[start:start + width * bytes_per_pixel])
    if height > 0:
        rows.reverse()
    return width, abs_height, bytes_per_pixel, rows


def marker_check(png_path):
    bmp_path = Path(png_path).with_suffix(".bmp")
    run("/usr/bin/sips", "-s", "format", "bmp", str(png_path), "--out", str(bmp_path), timeout=30)
    try:
        data = bmp_path.read_bytes()
    except OSError:
        data = b""
    parsed = bmp_pixels(data)
    counts = {"red_left": 0, "blue_left": 0, "red_right": 0, "blue_right": 0}
    if parsed is None:
        return {"status": "BLOCKED_MARKER_DECODE", **counts}
    width, height, bytes_per_pixel, rows = parsed

    def pixel(x, y):
        offset = x * bytes_per_pixel
        row = rows[y]
        return row[offset + 2], row[offset + 1], row[offset]

    def is_red(p):
        red, green, blue = p
        return red >= 160 and red >= green * 2 and red >= blue * 2

    def is_blue(p):
        red, green, blue = p
        return blue >= 160 and blue >= red * 2 and blue >= green * 1.4

    y_start = int(height * 0.28)
    y_end = int(height * 0.56)
    left_x0 = int(width * 0.02)
    left_x1 = int(width * 0.29)
    right_x0 = int(width * 0.30)
    right_x1 = int(width * 0.59)
    for y in range(y_start, y_end):
        for x in range(left_x0, left_x1):
            current = pixel(x, y)
            if is_red(current):
                counts["red_left"] += 1
            if is_blue(current):
                counts["blue_left"] += 1
        for x in range(right_x0, right_x1):
            current = pixel(x, y)
            if is_red(current):
                counts["red_right"] += 1
            if is_blue(current):
                counts["blue_right"] += 1
    min_left = max(16, (y_end - y_start) * (left_x1 - left_x0) // 10)
    min_right = max(16, (y_end - y_start) * (right_x1 - right_x0) // 10)
    matches = (counts["red_left"] >= min_left and counts["blue_right"] >= min_right
               and counts["red_left"] > 4 * counts["blue_left"]
               and counts["blue_right"] > 4 * counts["red_right"])
    status = "PASS" if matches else "BLOCKED_MARKER_ORACLE"
    return {"status": status, **counts}


def collect_screenshot_diagnostics(summary, response):
    if not isinstance(response, dict):
        return
    found = summary.setdefault("diagnostics", [])

    def add(value):
        token = safe_token(value)
        if token and token not in found:
            found.append(token)

    screenshot_error = response.get("screenshot_error")
    if isinstance(screenshot_error, dict):
        add(screenshot_error.get("code"))
        add(screenshot_error.get("status"))
    direct_capture = response.get("direct_capture")
    if isinstance(direct_capture, dict):
        add(direct_capture.get("status"))
    elif isinstance(direct_capture, str):
        add(direct_capture)
    if not any(key in response for key in ("screenshot_error", "direct_capture")):
        add(response.get("direct_capture_status"))


def mark_unset_capabilities(summary, token):
    for key in ("accessibility", "screen_recording", "observe", "type", "click", "shortcut"):
        if summary.get(key) == "NOT_RUN":
            summary[key] = token


def driver_call(driver, socket, tool, values, screenshot=None):
    args = ["call", tool, json.dumps(values), "--socket", str(socket)]
    if screenshot:
        args.extend(["--screenshot-out-file", str(screenshot)])
    result = run(str(driver), *args, timeout=30)
    payload = {}
    if result.stdout:
        try:
            payload = json.loads(result.stdout.decode("utf-8", "replace"))
        except ValueError:
            payload = {}
    payload["_rc"] = result.returncode
    if result.returncode != 0:
        payload["_error"] = "DRIVER_NONZERO"
        token = safe_token(result.stderr.decode("utf-8", "replace"))
        if token:
            payload["_stderr_token"] = token
    return payload


def capture_window(summary, target, driver, socket, capture_png):
    summary["capture"] = {"status": "FAIL_NO_DRIVER_PNG"}
    response = driver_call(
        driver,
        socket,
        "get_window_state",
        {
            **target,
            "include_accessibility_tree": False,
            "include_screenshot": True,
            "screenshot_out_file": str(capture_png),
        },
    )
    collect_screenshot_diagnostics(summary, response)
    image_result = valid_png(capture_png)
    if image_result:
        payload, dims = image_result
        marker = marker_check(capture_png)
        summary["capture"] = {
            "status": "PASS" if marker.get("status") == "PASS" else "FAIL_MARKER_ORACLE",
            "method": "get_window_state",
            "bytes": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "width": dims[0],
            "height": dims[1],
            "marker_oracle": marker,
        }
        return

    native_preflight = run(
        "/usr/bin/xcrun", "swift", "-e",
        "import CoreGraphics; import Darwin; exit(CGPreflightScreenCaptureAccess() ? 0 : 1)",
        timeout=30,
    )
    if native_preflight.returncode != 0:
        summary["capture"]["native_fallback"] = "BLOCKED_NATIVE_CAPTURE_CONSENT"
        return
    fallback = run("/usr/sbin/screencapture", "-x", "-l", str(target["window_id"]), str(capture_png), timeout=30)
    if fallback.returncode == 0:
        image_result = valid_png(capture_png)
        if image_result:
            payload, dims = image_result
            marker = marker_check(capture_png)
            summary["capture"] = {
                "status": "PASS" if marker.get("status") == "PASS" else "FAIL_MARKER_ORACLE",
                "method": "screencapture_window",
                "bytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "width": dims[0],
                "height": dims[1],
                "marker_oracle": marker,
            }
        else:
            summary["capture"]["status"] = "FAIL_INVALID_PNG"
    else:
        summary["capture"]["status"] = "BLOCKED_SCREEN_CAPTURE"


def cleanup(fixture, fixture_opened, driver_pid, driver_opened, driver, socket, pid_file):
    fixture_status = "PASS"
    driver_status = "PASS"
    if fixture_opened:
        if fixture and process_matches(fixture["pid"], fixture["executable"]):
            try:
                os.kill(fixture["pid"], signal.SIGTERM)
            except OSError:
                pass
            wait_for(lambda: not process_matches(fixture["pid"], fixture["executable"]), 5)
            fixture_status = "PASS" if not process_matches(fixture["pid"], fixture["executable"]) else "PENDING"
        elif fixture and not process_matches(fixture["pid"], fixture["executable"]):
            fixture_status = "PASS"
        else:
            fixture_status = "PENDING"

    if driver_opened:
        if driver_pid is not None and process_matches(driver_pid, driver):
            run(str(driver), "stop", "--socket", str(socket), "--expected-pid", str(driver_pid), timeout=15)
            wait_for(lambda: not process_matches(driver_pid, driver), 5)
            driver_status = "PASS" if not process_matches(driver_pid, driver) else "PENDING"
        elif driver_pid is not None and not process_matches(driver_pid, driver):
            driver_status = "PASS"
        else:
            driver_status = "PENDING"

    if driver_status == "PASS":
        for path in (pid_file, socket):
            try:
                if path.exists() or path.is_socket():
                    path.unlink()
            except OSError:
                pass
    return "PASS" if fixture_status == "PASS" and driver_status == "PASS" else "PENDING"


def main():
    if len(sys.argv) < 4:
        print("usage: devroom_vm_macos_gui.py WORKSPACE APP ORACLE [--capture-only]", file=sys.stderr)
        return 2
    try:
        root = Path(sys.argv[1]).resolve(strict=True)
        app = Path(sys.argv[2]).resolve(strict=True)
        oracle = Path(sys.argv[3]).resolve(strict=False)
    except OSError:
        print("BLOCKED_PATH", file=sys.stderr)
        return 2

    capture_only = "--capture-only" in sys.argv[4:]
    driver_app = Path("/Applications/CuaDriver.app")
    driver = driver_app / "Contents" / "MacOS" / "cua-driver"
    socket = root / "driver.sock"
    pid_file = root / "driver.pid"
    receipt = root / "gui-summary.json"
    capture_png = root / "capture.png"
    expected_app = (root / "Build" / "Debug" / "GuestLAB.app").resolve()
    expected_oracle = (root / "oracle.json").resolve()
    summary = {
        "accessibility": "NOT_RUN",
        "screen_recording": "NOT_RUN",
        "observe": "NOT_RUN",
        "type": "NOT_RUN",
        "click": "NOT_RUN",
        "shortcut": "NOT_RUN",
        "capture": {"status": "NOT_RUN"},
        "cleanup": "NOT_RUN",
    }
    fixture = None
    fixture_opened = False
    driver_opened = False
    driver_pid = None

    try:
        summary["workspace"] = str(root)
        summary["app_path"] = "PASS"
        summary["oracle_path"] = "PASS"
        if app != expected_app:
            summary["app_path"] = "BLOCKED_APP_PATH_MISMATCH"
            mark_unset_capabilities(summary, "BLOCKED_APP_PATH_MISMATCH")
            return
        if not app.is_dir():
            summary["app_path"] = "BLOCKED_APP_MISSING"
            mark_unset_capabilities(summary, "BLOCKED_APP_MISSING")
            return
        executable = app / "Contents" / "MacOS" / "GuestLAB"
        if not executable.is_file() or not os.access(executable, os.X_OK):
            summary["app_executable"] = "BLOCKED_APP_EXECUTABLE"
            mark_unset_capabilities(summary, "BLOCKED_APP_EXECUTABLE")
            return
        if plist_bundle_id(app) != BUNDLE:
            summary["app_bundle_id"] = "BLOCKED_APP_BUNDLE_ID"
            mark_unset_capabilities(summary, "BLOCKED_APP_BUNDLE_ID")
            return
        if run("/usr/bin/codesign", "--verify", "--strict", "--deep", app).returncode:
            summary["app_signature"] = "BLOCKED_FIXTURE_SIGNATURE"
            mark_unset_capabilities(summary, "BLOCKED_FIXTURE_SIGNATURE")
            return
        summary["app_signature"] = "PASS"
        if oracle != expected_oracle:
            summary["oracle_path"] = "BLOCKED_ORACLE_PATH_MISMATCH"
            mark_unset_capabilities(summary, "BLOCKED_ORACLE_PATH_MISMATCH")
            return

        summary["driver"] = {}
        driver_bundle = plist_bundle_id(driver_app)
        signed = run("/usr/bin/codesign", "--verify", "--strict", "--verbose=2", str(driver_app))
        gatekeeper = run("/usr/sbin/spctl", "--assess", "--type", "execute", "--verbose=2", str(driver_app))
        driver_sha = sha256_file(driver)
        summary["driver"]["present"] = "PASS" if driver_app.is_dir() and driver.is_file() else "BLOCKED_DRIVER_MISSING"
        summary["driver"]["bundle_id"] = "PASS" if driver_bundle == DRIVER_BUNDLE else "BLOCKED_DRIVER_BUNDLE"
        summary["driver"]["signed"] = "PASS" if signed.returncode == 0 else "BLOCKED_DRIVER_SIGNATURE"
        summary["driver"]["gatekeeper"] = "PASS" if gatekeeper.returncode == 0 else "BLOCKED_DRIVER_GATEKEEPER"
        summary["driver"]["sha256"] = "PASS" if driver_sha == DRIVER_SHA256 else "BLOCKED_DRIVER_SHA256"
        if any(
            summary["driver"][key] != "PASS"
            for key in ("present", "bundle_id", "signed", "gatekeeper", "sha256")
        ):
            mark_unset_capabilities(summary, "BLOCKED_DRIVER_IDENTITY")
            return

        fixture_launch = run("/usr/bin/open", "-n", "-g", str(app), "--args", str(oracle))
        if fixture_launch.returncode != 0:
            summary["launch"] = "BLOCKED_OPEN_FIXTURE"
            mark_unset_capabilities(summary, "BLOCKED_OPEN_FIXTURE")
            return
        fixture_opened = True
        state = wait_for(lambda: read_json(oracle))
        if (
            not state
            or not isinstance(state.get("pid"), int)
            or not isinstance(state.get("window_id"), int)
            or state.get("window_id", 0) < 1
        ):
            summary["launch"] = "BLOCKED_NO_FIXTURE_IDENTITY"
            mark_unset_capabilities(summary, "BLOCKED_NO_FIXTURE_IDENTITY")
            return
        fixture_pid = state["pid"]
        if not process_matches(fixture_pid, executable):
            summary["launch"] = "BLOCKED_FIXTURE_EXECUTABLE_MISMATCH"
            mark_unset_capabilities(summary, "BLOCKED_FIXTURE_EXECUTABLE_MISMATCH")
            return
        summary["launch"] = "PASS"
        summary["fixture_pid"] = fixture_pid
        summary["fixture_window_id"] = state["window_id"]
        fixture = {"pid": fixture_pid, "window_id": state["window_id"], "executable": executable}

        manifest = root / "scope.yaml"
        tools = "check_permissions, list_windows, get_window_state"
        if not capture_only:
            tools += ", click, type_text, press_key"
        manifest.write_text(
            f"""version: 3
expires_after: 15m
idle_timeout: 5m
allow:
  tools: [{tools}]
resources:
  apps:
    - bundle_id: {BUNDLE}
      windows: all
  files:
    write:
      - dir: {root}
        recursive: false
  desktop:
    display: false
"""
        )
        driver_launch = run(
            "/usr/bin/open", "-n", "-g", str(driver_app), "--args",
            "serve", "--socket", str(socket), "--pid-file", str(pid_file),
            "--permission-mode", "bounded", "--capability-manifest", str(manifest),
            "--approve-capability-manifest", "--no-overlay", "--no-automation-prompts",
        )
        if driver_launch.returncode != 0:
            summary["gui"] = "BLOCKED_DRIVER_OPEN"
            mark_unset_capabilities(summary, "BLOCKED_DRIVER_OPEN")
            return
        driver_opened = True
        if not wait_for(lambda: socket.is_socket()):
            summary["gui"] = "BLOCKED_BOUNDED_DRIVER_START"
            mark_unset_capabilities(summary, "BLOCKED_BOUNDED_DRIVER_START")
            return
        if pid_file.is_file() and pid_file.read_text().strip().isdigit():
            driver_pid = int(pid_file.read_text().strip())
        if driver_pid is None:
            summary["driver"]["daemon"] = "BLOCKED_NO_VALID_PID"
            mark_unset_capabilities(summary, "BLOCKED_NO_VALID_PID")
            return
        if not process_matches(driver_pid, driver):
            summary["driver"]["daemon"] = "BLOCKED_DAEMON_EXECUTABLE_MISMATCH"
            mark_unset_capabilities(summary, "BLOCKED_DAEMON_EXECUTABLE_MISMATCH")
            return
        summary["driver"]["daemon"] = "PASS"
        summary["driver_pid"] = driver_pid

        permissions = driver_call(driver, socket, "check_permissions", {"prompt": False})
        collect_screenshot_diagnostics(summary, permissions)
        source = permissions.get("source")
        if isinstance(source, dict):
            attribution = safe_token(source.get("attribution"))
            if attribution:
                summary["driver"]["tcc_attribution"] = attribution
            if attribution in {"caller", "host"}:
                mark_unset_capabilities(summary, "BLOCKED_TCC_ATTRIBUTION")
                return
        accessibility = permissions.get("accessibility") is True
        screen_recording = permissions.get("screen_recording") is True
        summary["accessibility"] = "PASS" if accessibility else "BLOCKED_ACCESSIBILITY"
        summary["screen_recording"] = "PASS" if screen_recording else "BLOCKED_SCREEN_RECORDING"

        scope = {"pid": fixture["pid"], "session": "pdx-vm-qualification"}
        windows = driver_call(driver, socket, "list_windows", scope).get("windows", [])
        matches = [
            item
            for item in windows
            if item.get("pid") == fixture["pid"]
            and item.get("window_id") == fixture["window_id"]
            and (item.get("title") == TITLE or (not screen_recording and not item.get("title")))
        ]
        if len(matches) != 1:
            summary["observe"] = "BLOCKED_EXACT_WINDOW"
            mark_unset_capabilities(summary, "BLOCKED_EXACT_WINDOW")
            return
        target = {**scope, "window_id": matches[0]["window_id"]}
        if screen_recording:
            capture_window(summary, target, driver, socket, capture_png)
        else:
            summary["capture"] = {"status": "BLOCKED_SCREEN_RECORDING"}
        if capture_only:
            summary["observe"] = "PASS"
            summary["type"] = "SKIPPED_CAPTURE_ONLY"
            summary["click"] = "SKIPPED_CAPTURE_ONLY"
            summary["shortcut"] = "SKIPPED_CAPTURE_ONLY"
            return

        if not accessibility:
            for capability in ("observe", "type", "click", "shortcut"):
                summary[capability] = "BLOCKED_ACCESSIBILITY"
            return

        def observe(label):
            response = driver_call(
                driver,
                socket,
                "get_window_state",
                {
                    **target,
                    "tree_format": "elements",
                    "include_screenshot": False,
                    "max_elements": 25,
                    "query": label,
                },
            )
            elements = response.get("elements", [])
            found = [
                item
                for item in elements
                if item.get("label") == label and isinstance(item.get("element_token"), str)
            ]
            return found[0]["element_token"] if len(found) == 1 else None

        text_token = observe("Synthetic QA text")
        summary["observe"] = "PASS" if text_token else "FAIL_AX_ORACLE"
        summary["type"] = "BLOCKED_AX_ELEMENT"
        if text_token:
            driver_call(
                driver,
                socket,
                "type_text",
                {**target, "element_token": text_token, "text": "PDX Guest QA", "delivery_mode": "background"},
            )
            summary["type"] = "PASS" if wait_for(lambda: read_json(oracle).get("text") == "PDX Guest QA", 3) else "FAIL_ORACLE"

        submit = observe("Submit QA")
        summary["click"] = "BLOCKED_AX_ELEMENT"
        if submit:
            driver_call(
                driver,
                socket,
                "click",
                {**target, "element_token": submit, "delivery_mode": "background"},
            )
            summary["click"] = "PASS" if wait_for(lambda: read_json(oracle).get("submissions") == 1, 3) else "FAIL_ORACLE"

        driver_call(
            driver,
            socket,
            "press_key",
            {**target, "key": "j", "modifiers": ["cmd", "shift"], "delivery_mode": "background"},
        )
        summary["shortcut"] = "PASS" if wait_for(lambda: read_json(oracle).get("shortcuts") == 1, 3) else "FAIL_ORACLE"
        final_state = read_json(oracle)
        summary["oracle"] = {
            key: final_state.get(key)
            for key in ("submissions", "text", "shortcuts", "activations")
        }
    finally:
        summary["cleanup"] = cleanup(fixture, fixture_opened, driver_pid, driver_opened, driver, socket, pid_file)
        write_json(receipt, summary)
    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
