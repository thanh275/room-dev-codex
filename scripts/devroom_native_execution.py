"""Controller-served, admission-scoped native probes with fixed recipes.

The BOSS starts one bounded serve exchange for an exact admitted task attempt.
The Worker can only publish the controller-issued grant as a request and wait
for the terminal public receipt. Privileged recipe execution happens in the
controller process, never in the Worker process.
"""

from __future__ import annotations

import binascii
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import pwd
import re
import secrets
import selectors
import signal
import stat
import subprocess
import threading
import time
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Callable, Mapping

import devroom_admission as admission
import devroom_mobile_fixture as mobile_fixture
import devroom_resources as resources
import devroom_vm_job as vm_job


PROTOCOL = "devroom-native-job-v1"
SCHEMA_VERSION = 1
MAX_TESTS = 4
GRANT_WAIT_SECONDS = 120
EXCHANGE_WAIT_SECONDS = 900
MAX_PUBLIC_REQUEST_BYTES = 128 * 1024
COMPONENT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
ALLOWED_PACKET_FIELDS = {
    "protocol",
    "recipe",
    "tests",
    "job_id",
    "expires_at",
    "tool_sha256",
    "fixture_sha256",
}
SAFE_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
GRANT_NAME = "grant.json"
REQUEST_NAME = "request.json"
RECEIPT_NAME = "receipt.json"
GRANT_PRIVATE = "grant-private.json"
REQUEST_PRIVATE = "request-private.json"
EXECUTION_PRIVATE = "execution.json"
TERMINAL_PRIVATE = "terminal-receipt.json"
JOURNAL_PRIVATE = "journal.json"
IOS_LIFECYCLE_JOURNAL = "ios-lifecycle-journal.json"
IOS_LIFECYCLE_PROOF = "ios-lifecycle-proof.json"
IOS_RELEASE_FENCE = "release-fence.json"
IOS_SIMULATOR_RECIPE = "macos-ios-simulator-lifecycle-v1"
IOS_UI_SMOKE_RECIPE = "macos-ios-simulator-ui-smoke-v1"
IOS_UI_SMOKE_ORACLE = "ios_simulator_ui_smoke"
IOS_XCUITEST_ORACLE = "ios_xcuitest_fixture"
IOS_XCUITEST_LIFECYCLE_RECIPES = tuple(mobile_fixture.IOS_XCUITEST_RECIPES)
IOS_NATIVE_LIFECYCLE_RECIPES = (
    IOS_SIMULATOR_RECIPE,
    IOS_UI_SMOKE_RECIPE,
    *IOS_XCUITEST_LIFECYCLE_RECIPES,
)
IOS_RUNTIME_IDENTIFIER = "com.apple.CoreSimulator.SimRuntime.iOS-26-5"
IOS_DEVICE_NAME = "iPhone 17 Pro Max"
IOS_DEVICE_UDID = "00000004-1234-4ABC-8000-000000000004"
IOS_LAB_ENVIRONMENT = (
    "ios-sim-00000004-1234-4abc-8000-000000000004"
)
IOS_SIMULATOR_CLAIM = f"lab:environment:{IOS_LAB_ENVIRONMENT}"
IOS_SHUTDOWN_PROBE_ATTEMPTS = 5
IOS_SHUTDOWN_PROBE_INTERVAL_SECONDS = 0.5
IOS_UI_SAMPLE_ORIGIN = "task-owned-generated"
IOS_UI_BUNDLE_ID = "com.phongdevcodex.nativeuismoke"
IOS_UI_EXECUTABLE_NAME = "DevRoomUISmoke"
IOS_UI_APP_NAME = "DevRoomUISmoke.app"
IOS_UI_SOURCE_NAME = "DevRoomUISmoke.swift"
IOS_UI_MARKER_TEXT = "DEVROOM_UI_SMOKE_PASS"
IOS_UI_MARKER_ACCESSIBILITY_ID = "DEVROOM_UI_SMOKE_MARKER"
IOS_UI_MARKER_FILE = "ui-smoke-marker.json"
IOS_UI_SCREENSHOT_NAME = "ui-smoke.png"
IOS_UI_TARGET = "arm64-apple-ios17.0-simulator"
IOS_UI_MINIMUM_VERSION = "17.0"
IOS_UI_MARKER_ATTEMPTS = 60
IOS_UI_MARKER_INTERVAL_SECONDS = 0.5
IOS_UI_MIN_SCREENSHOT_EDGE = 200
IOS_UI_MAX_SCREENSHOT_BYTES = 16 * 1024 * 1024
IOS_UI_MAX_SCREENSHOT_PIXELS = 20_000_000
IOS_UI_OPERATION_PROTOCOL = (
    "Admit one exact iOS simulator task with native_job.recipe "
    f"{IOS_UI_SMOKE_RECIPE!r} and the existing EXCLUSIVE "
    f"{IOS_SIMULATOR_CLAIM!r} claim; the BOSS serves "
    "'python scripts/devroom.py native-serve TASK_ID JOB_ID' once, and the "
    "admitted Worker submits the matching grant with "
    "'python scripts/devroom.py native-request TASK_ID JOB_ID'. Release the "
    "reservation only after native_job_release_allowed confirms clean app "
    "uninstall and simulator shutdown."
)


class NativeJobError(RuntimeError):
    """A native job was rejected before or during admission-scoped execution."""


@dataclass(frozen=True)
class Recipe:
    recipe_id: str
    executable: str
    arguments: tuple[str, ...]
    oracle: str
    timeout_seconds: float
    output_cap_bytes: int
    fixture_name: str | None = None
    fixture_bytes: bytes = b""
    discovery_argv: tuple[str, ...] = ()


SWIFT_FIXTURE = b"""struct Fixture {
    let value: Int

    func doubled() -> Int {
        value * 2
    }
}

let sample = Fixture(value: 21)
"""

IOS_UI_SOURCE = b"""import UIKit

private let markerText = "DEVROOM_UI_SMOKE_PASS"
private let markerAccessibilityIdentifier = "DEVROOM_UI_SMOKE_MARKER"

final class SmokeViewController: UIViewController {
    private let markerLabel = UILabel()

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = UIColor(red: 0.05, green: 0.24, blue: 0.55, alpha: 1.0)

        markerLabel.text = markerText
        markerLabel.textColor = .white
        markerLabel.font = .boldSystemFont(ofSize: 28)
        markerLabel.textAlignment = .center
        markerLabel.numberOfLines = 1
        markerLabel.accessibilityIdentifier = markerAccessibilityIdentifier
        markerLabel.isAccessibilityElement = true
        markerLabel.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(markerLabel)

        NSLayoutConstraint.activate([
            markerLabel.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            markerLabel.centerYAnchor.constraint(equalTo: view.centerYAnchor),
            markerLabel.leadingAnchor.constraint(greaterThanOrEqualTo: view.leadingAnchor, constant: 20),
            markerLabel.trailingAnchor.constraint(lessThanOrEqualTo: view.trailingAnchor, constant: -20)
        ])
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        guard let documents = FileManager.default.urls(
            for: .documentDirectory,
            in: .userDomainMask
        ).first else {
            return
        }
        let payload: [String: Any] = [
            "accessibility_identifier": markerAccessibilityIdentifier,
            "bundle_id": Bundle.main.bundleIdentifier ?? "",
            "marker": markerText,
            "ui_state": "visible"
        ]
        guard let data = try? JSONSerialization.data(
            withJSONObject: payload,
            options: [.sortedKeys]
        ) else {
            return
        }
        let markerURL = documents.appendingPathComponent("ui-smoke-marker.json")
        try? data.write(to: markerURL, options: [.atomic])
    }
}

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        let window = UIWindow(frame: UIScreen.main.bounds)
        window.rootViewController = SmokeViewController()
        self.window = window
        window.makeKeyAndVisible()
        return true
    }
}
"""


RECIPES: dict[str, Recipe] = {
    "macos-arch-v1": Recipe(
        recipe_id="macos-arch-v1",
        executable="/usr/bin/arch",
        arguments=(),
        oracle="arch_matches_running_python",
        timeout_seconds=5,
        output_cap_bytes=64 * 1024,
    ),
    "macos-sysctl-arm64-v1": Recipe(
        recipe_id="macos-sysctl-arm64-v1",
        executable="/usr/sbin/sysctl",
        arguments=("-n", "hw.optional.arm64"),
        oracle="sysctl_arm64_enabled",
        timeout_seconds=5,
        output_cap_bytes=64 * 1024,
    ),
    "macos-coresimulator-runtimes-v1": Recipe(
        recipe_id="macos-coresimulator-runtimes-v1",
        executable="/usr/bin/xcrun",
        arguments=("list", "runtimes", "--json"),
        oracle="coresimulator_runtime_inventory",
        timeout_seconds=20,
        output_cap_bytes=512 * 1024,
        discovery_argv=("/usr/bin/xcrun", "--find", "simctl"),
    ),
    "macos-sourcekit-lsp-v1": Recipe(
        recipe_id="macos-sourcekit-lsp-v1",
        executable="/usr/bin/xcrun",
        arguments=(),
        oracle="sourcekit_lsp_jsonrpc_fixture",
        timeout_seconds=30,
        output_cap_bytes=512 * 1024,
        fixture_name="Fixture.swift",
        fixture_bytes=SWIFT_FIXTURE,
        discovery_argv=("/usr/bin/xcrun", "--find", "sourcekit-lsp"),
    ),
    IOS_SIMULATOR_RECIPE: Recipe(
        recipe_id=IOS_SIMULATOR_RECIPE,
        executable="/usr/bin/xcrun",
        discovery_argv=("/usr/bin/xcrun", "--find", "simctl"),
        arguments=(),
        oracle="ios_simulator_lifecycle",
        timeout_seconds=240,
        output_cap_bytes=2 * 1024 * 1024,
    ),
    IOS_UI_SMOKE_RECIPE: Recipe(
        recipe_id=IOS_UI_SMOKE_RECIPE,
        executable="/usr/bin/xcrun",
        discovery_argv=("/usr/bin/xcrun", "--find", "simctl"),
        arguments=(),
        oracle=IOS_UI_SMOKE_ORACLE,
        timeout_seconds=240,
        output_cap_bytes=2 * 1024 * 1024,
        fixture_name=IOS_UI_SOURCE_NAME,
        fixture_bytes=IOS_UI_SOURCE,
    ),
    **{
        recipe_id: Recipe(
            recipe_id=recipe_id,
            executable="/usr/bin/xcrun",
            discovery_argv=("/usr/bin/xcrun", "--find", "xcodebuild"),
            arguments=(),
            oracle=IOS_XCUITEST_ORACLE,
            timeout_seconds=mobile_fixture.MAX_XCODEBUILD_SECONDS,
            output_cap_bytes=4 * 1024 * 1024,
        )
        for recipe_id in IOS_XCUITEST_LIFECYCLE_RECIPES
    },
}


def _packet_sha256(packet: Mapping[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(packet, sort_keys=True).encode("utf-8")
    ).hexdigest()


def _require_component(value: Any, label: str) -> str:
    if not isinstance(value, str) or not COMPONENT_RE.fullmatch(value):
        raise NativeJobError(f"{label} must be one safe path component")
    return value


def _require_string(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or "\0" in value:
        raise NativeJobError(f"{label} must be a non-empty string")
    return value.strip()


def _validate_expiry(value: Any) -> None:
    if value is None:
        return
    if not isinstance(value, str):
        raise NativeJobError("native_job.expires_at must be an ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise NativeJobError("native_job.expires_at is invalid") from error
    if parsed.tzinfo is None or parsed <= datetime.now(timezone.utc):
        raise NativeJobError("native_job has expired")


def _packet_specs(
    task: Any,
    job_id: str,
    recipes: Mapping[str, Recipe],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    data = getattr(task, "data", None)
    if not isinstance(data, Mapping):
        raise NativeJobError("task packet must be an object")
    raw = data.get("native_job")
    if not isinstance(raw, Mapping):
        raise NativeJobError("task packet has no native_job manifest")
    unknown = sorted(set(raw) - ALLOWED_PACKET_FIELDS)
    if unknown:
        raise NativeJobError(
            "native_job contains unsupported caller-controlled fields: "
            + ", ".join(unknown)
        )
    if raw.get("protocol") != PROTOCOL:
        raise NativeJobError("native_job protocol mismatch")
    declared_job_id = _require_component(raw.get("job_id"), "native_job.job_id")
    if declared_job_id != _require_component(job_id, "job_id"):
        raise NativeJobError("native job ID does not match the task packet")
    _validate_expiry(raw.get("expires_at"))
    for field in ("tool_sha256", "fixture_sha256"):
        value = raw.get(field)
        if value is not None and (
            not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)
        ):
            raise NativeJobError(f"native_job.{field} must be a lowercase SHA-256")
    if "recipe" in raw and "tests" in raw:
        raise NativeJobError("native_job must declare recipe or tests, not both")
    specifications: list[dict[str, Any]] = []
    if "tests" in raw:
        tests = raw["tests"]
        if (
            not isinstance(tests, list)
            or not 1 <= len(tests) <= MAX_TESTS
            or any(not isinstance(item, Mapping) for item in tests)
        ):
            raise NativeJobError("native_job.tests must contain 1 to 4 objects")
        for item in tests:
            unknown = sorted(set(item) - {"recipe", "tool_sha256", "fixture_sha256"})
            if unknown:
                raise NativeJobError(
                    "native_job test contains unsupported caller-controlled fields: "
                    + ", ".join(unknown)
                )
            specifications.append(dict(item))
    else:
        specifications.append(
            {
                "recipe": raw.get("recipe"),
                **(
                    {"tool_sha256": raw["tool_sha256"]}
                    if "tool_sha256" in raw
                    else {}
                ),
                **(
                    {"fixture_sha256": raw["fixture_sha256"]}
                    if "fixture_sha256" in raw
                    else {}
                ),
            }
        )
    seen: set[str] = set()
    for item in specifications:
        recipe_id = _require_string(item.get("recipe"), "native_job test recipe")
        if recipe_id in seen:
            raise NativeJobError("native_job test recipes must be unique")
        seen.add(recipe_id)
        if recipe_id not in recipes:
            raise NativeJobError(f"native job recipe is not registered: {recipe_id}")
        for field in ("tool_sha256", "fixture_sha256"):
            value = item.get(field)
            if value is not None and (
                not isinstance(value, str)
                or not re.fullmatch(r"[0-9a-f]{64}", value)
            ):
                raise NativeJobError(
                    f"native_job test {field} must be a lowercase SHA-256"
                )
        item["recipe"] = recipe_id
    return dict(raw), specifications


def _launched_reservation(task: Any, packet_digest: str) -> dict[str, Any]:
    queue = admission.AdmissionStore(task.root).read_queue()
    row = next(
        (
            item
            for item in queue.get("tasks", [])
            if item.get("task_id") == task.task_id
        ),
        None,
    )
    if not isinstance(row, dict):
        raise NativeJobError("task is not registered in admission")
    if (
        row.get("project_id") != task.project_id
        or row.get("attempt") != task.attempt
        or row.get("packet_sha256") != packet_digest
        or row.get("accepted") is True
        or row.get("status") != "active"
        or (
            task.data.get("lab_environment") is not None
            and row.get("lab_environment") != task.data.get("lab_environment")
        )
    ):
        raise NativeJobError("admission task record is not an active exact packet")
    matches = []
    for reservation_id, reservation in (
        queue.get("reservations") or {}
    ).items():
        if (
            isinstance(reservation, dict)
            and reservation.get("state") == "launched"
            and reservation.get("task_id") == task.task_id
            and reservation.get("project_id") == task.project_id
            and reservation.get("attempt") == task.attempt
        ):
            if reservation.get("reservation_id", reservation_id) != reservation_id:
                raise NativeJobError("admission reservation identity is inconsistent")
            matches.append({**reservation, "reservation_id": reservation_id})
    if len(matches) != 1:
        raise NativeJobError(
            "exactly one launched reservation is required for this task attempt"
        )
    return matches[0]


def _binding_digest(binding: Mapping[str, Any]) -> str:
    public = {
        key: binding.get(key)
        for key in (
            "boss_id",
            "project_id",
            "thread_id",
            "generation",
            "status",
            "workspace",
            "checkpoint",
        )
    }
    return hashlib.sha256(
        json.dumps(public, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _current_boss_binding(task: Any) -> dict[str, Any]:
    try:
        import devroom_boss
    except ImportError as error:
        raise NativeJobError("current BOSS binding is unavailable") from error
    thread_id = devroom_boss.thread_identity(task.root)
    if not isinstance(thread_id, str) or not thread_id:
        raise NativeJobError("current BOSS project thread is unavailable")
    registry = devroom_boss.BossRegistry(task.root)
    binding = registry.binding(thread_id)
    if not isinstance(binding, dict):
        raise NativeJobError("current project is not bound to this BOSS thread")
    project_id = binding.get("project_id")
    if not isinstance(project_id, str) or not project_id:
        raise NativeJobError("current BOSS project identity is unavailable")
    with registry.lock(f"project-{project_id}", exclusive=False):
        binding = registry.binding(thread_id)
        if (
            not isinstance(binding, dict)
            or binding.get("project_id") != task.project_id
            or binding.get("thread_id") != thread_id
            or binding.get("status") != "ACTIVE"
            or binding.get("checkpoint") != task.data.get("project_checkpoint")
        ):
            raise NativeJobError("BOSS project binding does not match this task")
    workspace = Path(str(binding.get("workspace") or "")).resolve(strict=False)
    if not workspace.is_dir() or not Path(task.cwd).resolve(strict=False).is_relative_to(
        workspace
    ):
        raise NativeJobError("task cwd is outside the current BOSS project")
    return dict(binding)


def _ios_target_profile(recipe_id: str) -> mobile_fixture.IOSSimulatorTarget:
    recipe = mobile_fixture.IOS_XCUITEST_RECIPES.get(recipe_id)
    if recipe is not None:
        return recipe.target
    return mobile_fixture.IOSSimulatorTarget(
        key="iphone",
        device_name=IOS_DEVICE_NAME,
        runtime_identifier=IOS_RUNTIME_IDENTIFIER,
        udid=IOS_DEVICE_UDID,
        lab_environment=IOS_LAB_ENVIRONMENT,
    )


def _ios_simulator_target(
    recipe_id: str,
    xcode: Mapping[str, str],
    simctl: Mapping[str, Any],
) -> dict[str, Any]:
    target = _ios_target_profile(recipe_id)
    return {
        "xcode_developer_dir": xcode["developer_dir"],
        "xcode_name": xcode["name"],
        "xcode_build": xcode["build"],
        "tool_path": simctl["path"],
        "tool_sha256": simctl["sha256"],
        "runtime_identifier": target.runtime_identifier,
        "device_name": target.device_name,
        "udid": target.udid,
        "lab_environment": target.lab_environment,
        "claim": target.claim,
    }


def _ios_simulator_environment(work_dir: Path, xcode: Mapping[str, str]) -> dict[str, str]:
    try:
        canonical_home = pwd.getpwuid(os.getuid()).pw_dir
    except KeyError as error:
        raise NativeJobError("canonical simulator home is unavailable") from error
    if not Path(canonical_home).is_absolute():
        raise NativeJobError("canonical simulator home is invalid")
    tmp = work_dir / "tmp"
    tmp.mkdir(mode=0o700, exist_ok=True)
    return {
        "PATH": SAFE_PATH,
        "HOME": canonical_home,
        "CFFIXED_USER_HOME": canonical_home,
        "TMPDIR": str(tmp),
        "XDG_CACHE_HOME": str(work_dir / "cache"),
        "LANG": "C",
        "LC_ALL": "C",
        "NO_COLOR": "1",
        "DEVELOPER_DIR": xcode["developer_dir"],
    }


def _assert_ios_simulator_gate(
    task: Any,
    job_id: str,
    scope: Mapping[str, Any],
    recipe_id: str,
) -> dict[str, Any]:
    if recipe_id in IOS_XCUITEST_LIFECYCLE_RECIPES:
        if task.data.get("role") != "qa":
            raise NativeJobError("XCUITest fixture recipe requires the exact QA role")
        if task.project_id != "room-demo-000000000001":
            raise NativeJobError("XCUITest fixture recipe is scoped to the Dev Room project")
    if _packet_sha256(task.data) != scope.get("packet_sha256"):
        raise NativeJobError("simulator packet changed before native execution")
    binding = _current_boss_binding(task)
    if _binding_digest(binding) != scope.get("boss_binding_sha256"):
        raise NativeJobError("simulator BOSS authorization changed")
    reservation = _launched_reservation(task, scope["packet_sha256"])
    if _canonical_sha256(reservation) != scope.get("admission_sha256"):
        raise NativeJobError("simulator admission gate changed")
    target = _ios_target_profile(recipe_id)
    declared_claims = task.data.get("resource_claims")
    if (
        task.data.get("lab_environment") != target.lab_environment
        or not isinstance(declared_claims, Mapping)
        or declared_claims.get(target.claim) != resources.EXCLUSIVE
    ):
        raise NativeJobError(
            "simulator task must declare the exact lab environment and "
            "approved EXCLUSIVE claim"
        )
    reservation_claims = resources.claims(reservation)
    if reservation_claims.get(target.claim) != resources.EXCLUSIVE:
        raise NativeJobError(
            "simulator reservation does not hold the approved EXCLUSIVE claim"
        )
    if reservation.get("lease_state") not in {"launched", "adopted_launched"}:
        raise NativeJobError("simulator reservation lease is not launched")
    return reservation


def _safe_environment(work_dir: Path) -> dict[str, str]:
    tmp = work_dir / "tmp"
    tmp.mkdir(mode=0o700, exist_ok=True)
    return {
        "PATH": SAFE_PATH,
        "HOME": str(work_dir),
        "TMPDIR": str(tmp),
        "XDG_CACHE_HOME": str(work_dir / "cache"),
        "LANG": "C",
        "LC_ALL": "C",
        "NO_COLOR": "1",
    }


def _resolve_executable(path: str, work_dir: Path) -> Path:
    candidate = Path(path)
    if not candidate.is_absolute():
        raise NativeJobError("recipe executable must be absolute")
    try:
        resolved = candidate.resolve(strict=True)
        info = resolved.stat()
    except OSError as error:
        raise NativeJobError(f"recipe executable is unavailable: {candidate}") from error
    if not stat.S_ISREG(info.st_mode) or not os.access(resolved, os.X_OK):
        raise NativeJobError(f"recipe executable is not executable: {candidate}")
    if resolved == work_dir or work_dir in resolved.parents:
        raise NativeJobError("recipe executable cannot come from task output")
    return resolved


def _file_sha256(path: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            digest.update(chunk)
    return total, digest.hexdigest()


def _tool_signature(executable: Path) -> dict[str, Any]:
    size, digest = _file_sha256(executable)
    return {
        "path": str(executable),
        "bytes": size,
        "sha256": digest,
    }


def _terminate(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (OSError, ProcessLookupError):
        try:
            process.kill()
        except OSError:
            pass


def _capture_process(
    command: tuple[str, ...],
    *,
    work_dir: Path,
    timeout_seconds: float,
    output_cap_bytes: int,
    stdin_payload: bytes = b"",
    environment: Mapping[str, str] | None = None,
    popen_factory: Callable[..., subprocess.Popen[bytes]] = subprocess.Popen,
) -> dict[str, Any]:
    if timeout_seconds <= 0 or output_cap_bytes <= 0:
        raise NativeJobError("recipe timeout and output cap must be positive")
    process_environment = (
        dict(environment)
        if environment is not None
        else _safe_environment(work_dir)
    )
    started = time.monotonic()
    process = popen_factory(
        list(command),
        stdin=subprocess.PIPE if stdin_payload else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=work_dir,
        env=process_environment,
        start_new_session=True,
        close_fds=True,
    )
    if process.stdin is not None:
        try:
            process.stdin.write(stdin_payload)
            process.stdin.flush()
        except (BrokenPipeError, OSError):
            pass
        finally:
            try:
                process.stdin.close()
            except OSError:
                pass

    lock = threading.Lock()
    stdout: list[bytes] = []
    stderr: list[bytes] = []
    total = 0
    over_limit = threading.Event()

    def drain(stream: Any, target: list[bytes]) -> None:
        nonlocal total
        try:
            while True:
                chunk = os.read(stream.fileno(), 64 * 1024)
                if not chunk:
                    return
                with lock:
                    remaining = output_cap_bytes - total
                    if remaining > 0:
                        target.append(chunk[:remaining])
                    total += len(chunk)
                    if total > output_cap_bytes:
                        over_limit.set()
        finally:
            try:
                stream.close()
            except OSError:
                pass

    readers = []
    for stream, target in ((process.stdout, stdout), (process.stderr, stderr)):
        if stream is None:
            continue
        thread = threading.Thread(target=drain, args=(stream, target), daemon=True)
        thread.start()
        readers.append(thread)

    timed_out = False
    deadline = started + timeout_seconds
    try:
        while process.poll() is None:
            if over_limit.is_set():
                _terminate(process)
                break
            if time.monotonic() >= deadline:
                timed_out = True
                _terminate(process)
                break
            time.sleep(0.01)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            _terminate(process)
            process.wait(timeout=5)
    except BaseException:
        _terminate(process)
        try:
            process.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass
        for thread in readers:
            thread.join(timeout=5)
        raise
    for thread in readers:
        thread.join(timeout=5)
    with lock:
        output_too_large = total > output_cap_bytes
    stdout_bytes = b"".join(stdout)
    stderr_bytes = b"".join(stderr)
    return {
        "returncode": process.returncode,
        "stdout": stdout_bytes,
        "stderr": stderr_bytes,
        "timed_out": timed_out,
        "output_limit_exceeded": output_too_large,
        "duration_ms": int((time.monotonic() - started) * 1000),
    }


def _lsp_frame(message: Mapping[str, Any]) -> bytes:
    body = json.dumps(message, separators=(",", ":")).encode("utf-8")
    return f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body


def _run_lsp_process(
    command: tuple[str, ...],
    *,
    recipe: Recipe,
    work_dir: Path,
    fixture_uri: str,
    fixture_text: str,
) -> dict[str, Any]:
    started = time.monotonic()
    process = subprocess.Popen(
        list(command),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=work_dir,
        env=_safe_environment(work_dir),
        start_new_session=True,
        close_fds=True,
        bufsize=0,
    )
    assert process.stdin is not None
    assert process.stdout is not None
    assert process.stderr is not None

    lock = threading.Lock()
    stdout = bytearray()
    stderr = bytearray()
    total = 0
    over_limit = threading.Event()

    def append(stream: Any, target: bytearray) -> None:
        nonlocal total
        try:
            while True:
                chunk = os.read(stream.fileno(), 64 * 1024)
                if not chunk:
                    return
                with lock:
                    remaining = recipe.output_cap_bytes - total
                    if remaining > 0:
                        target.extend(chunk[:remaining])
                    total += len(chunk)
                    if total > recipe.output_cap_bytes:
                        over_limit.set()
        finally:
            try:
                stream.close()
            except OSError:
                pass

    stderr_thread = threading.Thread(
        target=append,
        args=(process.stderr, stderr),
        daemon=True,
    )
    stderr_thread.start()
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ)
    wire = bytearray()
    pending: list[dict[str, Any]] = []
    timed_out = False
    deadline = started + recipe.timeout_seconds

    def send(message: Mapping[str, Any]) -> None:
        process.stdin.write(_lsp_frame(message))
        process.stdin.flush()

    def extract() -> str | None:
        while True:
            header_end = wire.find(b"\r\n\r\n")
            if header_end < 0:
                return None
            header = wire[:header_end].decode("ascii", "replace")
            length = None
            for line in header.split("\r\n"):
                name, separator, value = line.partition(":")
                if separator and name.lower() == "content-length":
                    try:
                        length = int(value.strip())
                    except ValueError:
                        return "invalid LSP Content-Length"
            if length is None or length < 0 or length > recipe.output_cap_bytes:
                return "missing or unsafe LSP Content-Length"
            body_start = header_end + 4
            body_end = body_start + length
            if body_end > len(wire):
                return None
            try:
                message = json.loads(wire[body_start:body_end])
            except (UnicodeDecodeError, json.JSONDecodeError):
                return "invalid LSP JSON"
            if not isinstance(message, dict):
                return "LSP message is not an object"
            pending.append(message)
            del wire[:body_end]

    def pump() -> bool:
        nonlocal total
        if over_limit.is_set() or time.monotonic() >= deadline:
            return False
        events = selector.select(timeout=min(0.1, max(0, deadline - time.monotonic())))
        for key, _mask in events:
            chunk = os.read(key.fileobj.fileno(), 64 * 1024)
            if not chunk:
                selector.unregister(process.stdout)
                continue
            with lock:
                remaining = recipe.output_cap_bytes - total
                if remaining > 0:
                    stdout.extend(chunk[:remaining])
                total += len(chunk)
                if total > recipe.output_cap_bytes:
                    over_limit.set()
            wire.extend(chunk)
            error = extract()
            if error:
                raise NativeJobError(error)
        return True

    def await_id(message_id: int) -> dict[str, Any] | None:
        while time.monotonic() < deadline:
            for index, message in enumerate(pending):
                if message.get("id") == message_id:
                    return pending.pop(index)
            if not pump():
                return None
            for index, message in enumerate(pending):
                if message.get("id") == message_id:
                    return pending.pop(index)
            if process.poll() is not None:
                return None
        return None

    try:
        send(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "processId": None,
                    "rootUri": None,
                    "capabilities": {},
                    "initializationOptions": {"backgroundIndexing": False},
                },
            }
        )
        if await_id(1) is None:
            timed_out = time.monotonic() >= deadline
        else:
            send({"jsonrpc": "2.0", "method": "initialized", "params": {}})
            send(
                {
                    "jsonrpc": "2.0",
                    "method": "textDocument/didOpen",
                    "params": {
                        "textDocument": {
                            "uri": fixture_uri,
                            "languageId": "swift",
                            "version": 1,
                            "text": fixture_text,
                        }
                    },
                }
            )
            send(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "textDocument/documentSymbol",
                    "params": {"textDocument": {"uri": fixture_uri}},
                }
            )
            if await_id(2) is None:
                timed_out = time.monotonic() >= deadline
            else:
                send(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "shutdown",
                        "params": None,
                    }
                )
                if await_id(3) is None:
                    timed_out = time.monotonic() >= deadline
                else:
                    try:
                        send(
                            {
                                "jsonrpc": "2.0",
                                "method": "exit",
                                "params": None,
                            }
                        )
                    except (BrokenPipeError, OSError):
                        pass
    except (BrokenPipeError, OSError, NativeJobError):
        pass
    finally:
        try:
            process.stdin.close()
        except OSError:
            pass
    if over_limit.is_set():
        _terminate(process)
    if process.poll() is None:
        if timed_out:
            _terminate(process)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            _terminate(process)
            process.wait(timeout=5)
    try:
        selector.unregister(process.stdout)
    except (KeyError, ValueError):
        pass
    selector.close()
    try:
        process.stdout.close()
    except OSError:
        pass
    stderr_thread.join(timeout=5)
    with lock:
        output_too_large = total > recipe.output_cap_bytes
    return {
        "returncode": process.returncode,
        "stdout": bytes(stdout),
        "stderr": bytes(stderr),
        "timed_out": timed_out,
        "output_limit_exceeded": output_too_large,
        "duration_ms": int((time.monotonic() - started) * 1000),
    }


def _discover_executable(
    recipe: Recipe, work_dir: Path, xcode: Mapping[str, str] | None = None,
) -> Path:
    if xcode is not None and recipe.discovery_argv[:2] == ("/usr/bin/xcrun", "--find"):
        return _xcode_path(recipe.discovery_argv[2], work_dir, xcode)
    if not recipe.discovery_argv:
        return _resolve_executable(recipe.executable, work_dir)
    result = _capture_process(
        recipe.discovery_argv,
        work_dir=work_dir,
        timeout_seconds=5,
        output_cap_bytes=64 * 1024,
    )
    if (
        result["returncode"] != 0
        or result["timed_out"]
        or result["output_limit_exceeded"]
    ):
        raise NativeJobError("registered tool discovery failed")
    output = result["stdout"].decode("utf-8", "strict").strip()
    if "\n" in output or not output:
        raise NativeJobError("registered tool discovery returned an invalid path")
    return _resolve_executable(output, work_dir)


def _ios_lifecycle_commands(
    simctl: str,
    target: mobile_fixture.IOSSimulatorTarget | None = None,
) -> dict[str, list[str]]:
    target = target or _ios_target_profile(IOS_UI_SMOKE_RECIPE)
    return {
        "probe": [simctl, "list", "devices", target.udid, "--json"],
        "boot": [simctl, "boot", target.udid],
        "ready": [simctl, "bootstatus", target.udid],
        "shutdown": [simctl, "shutdown", target.udid],
    }


def _ios_ui_app_path(work_dir: Path) -> Path:
    return work_dir / IOS_UI_APP_NAME


def _ios_ui_screenshot_path(work_dir: Path) -> Path:
    return work_dir / IOS_UI_SCREENSHOT_NAME


def _ios_ui_smoke_commands(
    simctl: str,
    work_dir: Path,
    target: mobile_fixture.IOSSimulatorTarget | None = None,
) -> dict[str, list[str]]:
    target = target or _ios_target_profile(IOS_UI_SMOKE_RECIPE)
    return {
        **_ios_lifecycle_commands(simctl, target),
        "app_container": [
            simctl,
            "get_app_container",
            target.udid,
            IOS_UI_BUNDLE_ID,
            "app",
        ],
        "data_container": [
            simctl,
            "get_app_container",
            target.udid,
            IOS_UI_BUNDLE_ID,
            "data",
        ],
        "install": [
            simctl,
            "install",
            target.udid,
            str(_ios_ui_app_path(work_dir)),
        ],
        "launch": [
            simctl,
            "launch",
            "--terminate-running-process",
            target.udid,
            IOS_UI_BUNDLE_ID,
        ],
        "screenshot": [
            simctl,
            "io",
            target.udid,
            "screenshot",
            "--type=png",
            str(_ios_ui_screenshot_path(work_dir)),
        ],
        "terminate": [
            simctl,
            "terminate",
            target.udid,
            IOS_UI_BUNDLE_ID,
        ],
        "uninstall": [
            simctl,
            "uninstall",
            target.udid,
            IOS_UI_BUNDLE_ID,
        ],
    }


def _ios_xcuitest_commands(
    simctl: str,
    work_dir: Path,
    recipe: mobile_fixture.XCTestRecipe,
    pin: mobile_fixture.ProductPin,
    *,
    xcodebuild: str,
    xcresulttool: str,
) -> dict[str, list[str] | dict[str, Any]]:
    commands: dict[str, list[str] | dict[str, Any]] = {
        **_ios_lifecycle_commands(simctl, recipe.target),
        "fixture_app_container": [
            simctl,
            "get_app_container",
            recipe.target.udid,
            pin.fixture_bundle_id,
            "app",
        ],
        "runner_app_container": [
            simctl,
            "get_app_container",
            recipe.target.udid,
            pin.runner_bundle_id,
            "app",
        ],
        "installed_apps": [simctl, "listapps", recipe.target.udid],
        "installed_apps_plist": ["/usr/bin/plutil", "-convert", "xml1", "-o", "-", "--", "-"],
        "fixture_terminate": [
            simctl,
            "terminate",
            recipe.target.udid,
            pin.fixture_bundle_id,
        ],
        "runner_terminate": [
            simctl,
            "terminate",
            recipe.target.udid,
            pin.runner_bundle_id,
        ],
        "fixture_uninstall": [
            simctl,
            "uninstall",
            recipe.target.udid,
            pin.fixture_bundle_id,
        ],
        "runner_uninstall": [
            simctl,
            "uninstall",
            recipe.target.udid,
            pin.runner_bundle_id,
        ],
    }
    result_bundle = _ios_xcuitest_result_path(work_dir)
    attachment_dir = _ios_xcuitest_attachment_dir(work_dir)
    commands["xcodebuild"] = list(
        mobile_fixture.xcodebuild_argv(
            recipe,
            pin,
            result_bundle,
            executable=xcodebuild,
        )
    )
    commands["xcresult_tests"] = list(
        mobile_fixture.xcresult_tests_argv(result_bundle, executable=xcresulttool)
    )
    commands["xcresult_attachments"] = list(
        mobile_fixture.xcresult_attachments_argv(
            result_bundle,
            attachment_dir,
            executable=xcresulttool,
        )
    )
    return commands


def _ios_xcuitest_result_path(work_dir: Path) -> Path:
    return work_dir / "xcuitest-result.xcresult"


def _ios_xcuitest_attachment_dir(work_dir: Path) -> Path:
    return work_dir / "xcuitest-attachments"


def _ios_ui_sample_contract(work_dir: Path) -> dict[str, Any]:
    return {
        "sample_origin": IOS_UI_SAMPLE_ORIGIN,
        "source_name": IOS_UI_SOURCE_NAME,
        "source_sha256": hashlib.sha256(IOS_UI_SOURCE).hexdigest(),
        "bundle_id": IOS_UI_BUNDLE_ID,
        "app_name": IOS_UI_APP_NAME,
        "app_path": str(_ios_ui_app_path(work_dir)),
        "executable_name": IOS_UI_EXECUTABLE_NAME,
        "minimum_version": IOS_UI_MINIMUM_VERSION,
        "build_target": IOS_UI_TARGET,
        "marker_text": IOS_UI_MARKER_TEXT,
        "marker_accessibility_identifier": IOS_UI_MARKER_ACCESSIBILITY_ID,
        "marker_file": IOS_UI_MARKER_FILE,
        "screenshot_file": str(_ios_ui_screenshot_path(work_dir)),
        "ui_test_kind": "visible-callback-marker-plus-simctl-screenshot",
        "xctest": False,
    }


def _ios_simulator_data_container_root(target: mobile_fixture.IOSSimulatorTarget) -> Path:
    try:
        canonical_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    except KeyError as error:
        raise NativeJobError("canonical simulator home is unavailable") from error
    return (
        canonical_home
        / "Library"
        / "Developer"
        / "CoreSimulator"
        / "Devices"
        / target.udid
        / "data"
        / "Containers"
        / "Data"
        / "Application"
    ).resolve(strict=False)


def _manifest(
    recipe: Recipe, work_dir: Path, *, xcode: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    if recipe.executable == "/usr/bin/xcrun" and xcode is None:
        xcode = _xcode_identity(work_dir)
    executable = _discover_executable(recipe, work_dir, xcode)
    fixture = None
    if recipe.fixture_name is not None:
        fixture = {
            "name": _require_component(recipe.fixture_name, "fixture name"),
            "bytes": len(recipe.fixture_bytes),
            "sha256": hashlib.sha256(recipe.fixture_bytes).hexdigest(),
        }
    manifest = {
        "recipe": recipe.recipe_id,
        "oracle": recipe.oracle,
        "command_argv": [str(executable), *recipe.arguments],
        "timeout_seconds": recipe.timeout_seconds,
        "output_cap_bytes": recipe.output_cap_bytes,
        "environment_policy": "fixed-no-inherit",
        "tool": _tool_signature(executable),
        "fixture": fixture,
    }
    if xcode is not None:
        manifest["xcode"] = dict(xcode)
    if recipe.oracle in {"ios_simulator_lifecycle", IOS_UI_SMOKE_ORACLE}:
        if xcode is None:
            raise NativeJobError("simulator requires the selected Xcode")
        environment = _ios_simulator_environment(work_dir, xcode)
        commands = (
            _ios_ui_smoke_commands(str(executable), work_dir)
            if recipe.oracle == IOS_UI_SMOKE_ORACLE
            else _ios_lifecycle_commands(str(executable))
        )
        manifest.update(
            {
                "command_argv": commands["probe"],
                "environment_policy": "fixed-ios-simulator-no-inherit",
                "environment": environment,
                "ios_simulator": _ios_simulator_target(recipe.recipe_id, xcode, manifest["tool"]),
                "lifecycle_commands": commands,
                **(
                    {"ui_smoke": _ios_ui_sample_contract(work_dir)}
                    if recipe.oracle == IOS_UI_SMOKE_ORACLE
                    else {}
                ),
            }
        )
    elif recipe.oracle == IOS_XCUITEST_ORACLE:
        if xcode is None:
            raise NativeJobError("XCUITest requires the selected Xcode")
        xctest_recipe = mobile_fixture.IOS_XCUITEST_RECIPES[recipe.recipe_id]
        pin = mobile_fixture.load_product_pin(recipe=xctest_recipe)
        product_proof = mobile_fixture.verify_product_tree(pin)
        simctl_tool = _tool_signature(_xcode_path("simctl", work_dir, xcode))
        xcresult_tool = _tool_signature(_xcode_path("xcresulttool", work_dir, xcode))
        commands = _ios_xcuitest_commands(
            simctl_tool["path"],
            work_dir,
            xctest_recipe,
            pin,
            xcodebuild=str(executable),
            xcresulttool=xcresult_tool["path"],
        )
        manifest.update(
            {
                "command_argv": commands["probe"],
                "environment_policy": "fixed-ios-xcuitest-no-inherit",
                "environment": _ios_simulator_environment(work_dir, xcode),
                "ios_simulator": _ios_simulator_target(recipe.recipe_id, xcode, simctl_tool),
                "lifecycle_commands": commands,
                "fixture": {
                    "kind": "pinned-ios-xctest-products",
                    "sha256": product_proof["tree_sha256"],
                    "tree_sha256": product_proof["tree_sha256"],
                    "manifest_sha256": product_proof["file_manifest_sha256"],
                    "file_count": product_proof["file_count"],
                    "bytes": product_proof["bytes"],
                },
                "xctest_fixture": {
                    **product_proof,
                    "target_key": xctest_recipe.target.key,
                    "target_udid": xctest_recipe.target.udid,
                    "device_name": xctest_recipe.target.device_name,
                    "runtime_identifier": (
                        xctest_recipe.target.runtime_identifier
                    ),
                    "case": xctest_recipe.case,
                    "case_identifier": xctest_recipe.case_identifier,
                    "result_bundle": str(
                        _ios_xcuitest_result_path(work_dir)
                    ),
                    "attachment_dir": str(
                        _ios_xcuitest_attachment_dir(work_dir)
                    ),
                    "simctl": simctl_tool,
                    "xcresulttool": xcresult_tool,
                },
            }
        )
    return manifest


def _xcode_probe(
    command: tuple[str, ...], work_dir: Path, environment: Mapping[str, str],
) -> str:
    result = _capture_process(
        command,
        work_dir=work_dir,
        timeout_seconds=10,
        output_cap_bytes=64 * 1024,
        environment=environment,
    )
    if result["returncode"] or result["timed_out"] or result["output_limit_exceeded"]:
        raise NativeJobError(f"selected Xcode cannot provide {command[-1]}")
    try:
        output = result["stdout"].decode("utf-8", "strict").strip()
    except UnicodeDecodeError as error:
        raise NativeJobError("invalid Xcode discovery output") from error
    if not output or "\x00" in output:
        raise NativeJobError("empty or invalid Xcode discovery output")
    return output


def _developer_directory(value: str, work_dir: Path) -> str:
    path = Path(value)
    if not path.is_absolute() or len(value.splitlines()) != 1:
        raise NativeJobError("invalid Xcode developer directory")
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise NativeJobError("selected Xcode directory is unavailable") from error
    if not resolved.is_dir() or resolved.is_relative_to(work_dir.resolve()):
        raise NativeJobError("invalid Xcode directory or selection from task output")
    return str(resolved)


def _xcode_identity(work_dir: Path) -> dict[str, str]:
    # Only the controller may choose Xcode. Task packets cannot supply an executable.
    environment = _safe_environment(work_dir)
    override = os.environ.get("DEVELOPER_DIR")
    if override:
        environment["DEVELOPER_DIR"] = _developer_directory(override, work_dir)
    selected = _xcode_probe(("/usr/bin/xcode-select", "-p"), work_dir, environment)
    directory = _developer_directory(selected, work_dir)
    if override and directory not in {
        environment["DEVELOPER_DIR"],
        str(Path(environment["DEVELOPER_DIR"]) / "Contents/Developer"),
    }:
        raise NativeJobError("selected Xcode differs from the controller selection")
    environment["DEVELOPER_DIR"] = directory
    lines = _xcode_probe(
        ("/usr/bin/xcodebuild", "-version"), work_dir, environment
    ).splitlines()
    if (len(lines) < 2 or not lines[0].startswith("Xcode ")
            or not lines[0][6:].strip() or not lines[1].startswith("Build version ")
            or not lines[1][14:].strip()):
        raise NativeJobError("xcodebuild returned an invalid version identity")
    return {
        "name": lines[0].strip(),
        "build": lines[1].removeprefix("Build version ").strip(),
        "developer_dir": directory,
    }


def _xcode_path(name: str, work_dir: Path, xcode: Mapping[str, str]) -> Path:
    directory = xcode["developer_dir"]
    path = _xcode_probe(
        ("/usr/bin/xcrun", "--find", name), work_dir,
        {**_safe_environment(work_dir), "DEVELOPER_DIR": directory},
    )
    if len(path.splitlines()) != 1 or Path(path).name != name:
        raise NativeJobError(f"unexpected tool returned by xcrun for {name}")
    executable = _resolve_executable(path, work_dir)
    if not executable.is_relative_to(directory):
        raise NativeJobError(f"{name} is outside the selected Xcode")
    return executable


def _current_ios_target(recipe_id: str, work_dir: Path) -> dict[str, Any]:
    xcode = _xcode_identity(work_dir)
    simctl = _tool_signature(_xcode_path("simctl", work_dir, xcode))
    return _ios_simulator_target(recipe_id, xcode, simctl)


def _build_manifests(
    specifications: list[dict[str, Any]],
    recipes: Mapping[str, Recipe],
    work_dir: Path,
) -> list[dict[str, Any]]:
    xcode = None
    manifests = []
    for index, specification in enumerate(specifications, start=1):
        recipe = recipes[specification["recipe"]]
        needs_xcode = recipe.executable == "/usr/bin/xcrun"
        if needs_xcode and xcode is None:
            xcode = _xcode_identity(work_dir)
        manifest = {
            "test_id": f"test-{index}",
            **_manifest(recipe, work_dir, xcode=xcode if needs_xcode else None),
        }
        declared = specification.get("tool_sha256")
        if declared not in (None, manifest["tool"]["sha256"]):
            raise NativeJobError(
                f"native_job test {recipe.recipe_id} tool hash does not match"
            )
        fixture_sha256 = (
            manifest["fixture"]["sha256"]
            if manifest.get("fixture") is not None
            else None
        )
        if specification.get("fixture_sha256") not in (None, fixture_sha256):
            raise NativeJobError(
                f"native_job test {recipe.recipe_id} fixture hash does not match"
            )
        manifests.append(manifest)
    return manifests


def _verify_manifests(
    specifications: list[dict[str, Any]],
    manifests: list[dict[str, Any]],
    recipes: Mapping[str, Recipe],
    work_dir: Path,
) -> None:
    current = _build_manifests(specifications, recipes, work_dir)
    if current != manifests:
        raise NativeJobError("effective native tool or fixture identity changed")


def _lsp_messages(payload: bytes) -> tuple[list[dict[str, Any]], str | None]:
    messages: list[dict[str, Any]] = []
    offset = 0
    while offset < len(payload):
        header_end = payload.find(b"\r\n\r\n", offset)
        if header_end < 0:
            return messages, "missing LSP header terminator"
        header = payload[offset:header_end].decode("ascii", "replace")
        length = None
        for line in header.split("\r\n"):
            name, separator, value = line.partition(":")
            if separator and name.lower() == "content-length":
                try:
                    length = int(value.strip())
                except ValueError:
                    return messages, "invalid LSP Content-Length"
        if length is None or length < 0 or length > 512 * 1024:
            return messages, "missing or unsafe LSP Content-Length"
        body_start = header_end + 4
        body_end = body_start + length
        if body_end > len(payload):
            return messages, "truncated LSP body"
        try:
            message = json.loads(payload[body_start:body_end])
        except (UnicodeDecodeError, json.JSONDecodeError):
            return messages, "invalid LSP JSON"
        if not isinstance(message, dict):
            return messages, "LSP message is not an object"
        messages.append(message)
        offset = body_end
    return messages, None


def _oracle(
    recipe: Recipe,
    result: Mapping[str, Any],
    *,
    fixture_path: Path | None,
) -> dict[str, Any]:
    stdout = bytes(result["stdout"])
    stderr = bytes(result["stderr"])
    if recipe.oracle == "arch_matches_running_python":
        observed = stdout.decode("utf-8", "replace").strip()
        expected = platform.machine()
        return {
            "name": recipe.oracle,
            "status": "PASS" if observed == expected else "FAIL",
            "expected": expected,
            "observed": observed,
        }
    if recipe.oracle == "sysctl_arm64_enabled":
        observed = stdout.decode("utf-8", "replace").strip()
        return {
            "name": recipe.oracle,
            "status": "PASS" if observed == "1" else "FAIL",
            "expected": "1",
            "observed": observed,
        }
    if recipe.oracle == "coresimulator_runtime_inventory":
        try:
            document = json.loads(stdout)
        except (UnicodeDecodeError, json.JSONDecodeError):
            document = None
        runtimes = document.get("runtimes") if isinstance(document, dict) else None
        passed = isinstance(runtimes, list)
        return {
            "name": recipe.oracle,
            "status": "PASS" if passed else "FAIL",
            "runtime_count": len(runtimes) if passed else None,
            "runtime_identifiers": [
                str(item.get("identifier"))
                for item in (runtimes or [])
                if isinstance(item, dict) and item.get("identifier")
            ][:16],
        }
    if recipe.oracle == "sourcekit_lsp_jsonrpc_fixture":
        messages, parse_error = _lsp_messages(stdout)
        by_id = {
            message.get("id"): message
            for message in messages
            if "id" in message and isinstance(message.get("id"), int)
        }
        initialize = by_id.get(1, {})
        symbols = by_id.get(2, {})
        shutdown = by_id.get(3, {})
        initialize_ok = isinstance(
            initialize.get("result", {}).get("capabilities"), dict
        )
        symbol_result = symbols.get("result")
        fixture_symbol = isinstance(symbol_result, list) and any(
            isinstance(item, dict) and item.get("name") == "Fixture"
            for item in symbol_result
        )
        shutdown_ok = "result" in shutdown and "error" not in shutdown
        passed = (
            parse_error is None
            and initialize_ok
            and fixture_symbol
            and shutdown_ok
            and fixture_path is not None
            and fixture_path.is_file()
        )
        return {
            "name": recipe.oracle,
            "status": "PASS" if passed else "FAIL",
            "fixture_sha256": (
                _file_sha256(fixture_path)[1] if fixture_path is not None else None
            ),
            "parse_error": parse_error,
            "initialize": initialize_ok,
            "document_symbol_fixture": fixture_symbol,
            "shutdown": shutdown_ok,
            "stderr_excerpt": stderr.decode("utf-8", "replace")[-2000:],
        }
    raise NativeJobError("registered recipe has no supported oracle")


def _ios_target_state(
    payload: bytes,
    target: mobile_fixture.IOSSimulatorTarget,
) -> str:
    try:
        document = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise NativeJobError("simulator state probe returned invalid JSON") from error
    devices = document.get("devices") if isinstance(document, dict) else None
    if not isinstance(devices, dict):
        raise NativeJobError("simulator state probe has no device inventory")
    matches = []
    for runtime_id, rows in devices.items():
        if not isinstance(rows, list):
            raise NativeJobError("simulator state probe returned invalid runtime rows")
        if runtime_id != target.runtime_identifier and rows:
            raise NativeJobError("simulator state probe returned a different runtime")
        if runtime_id == target.runtime_identifier and len(rows) != 1:
            raise NativeJobError(
                "simulator state probe did not return exactly one target device"
            )
        for device in rows:
            if (
                isinstance(device, dict)
                and str(device.get("udid", "")).casefold()
                == target.udid.casefold()
            ):
                matches.append((runtime_id, device))
    if len(matches) != 1:
        raise NativeJobError("simulator state probe did not return exactly one device")
    runtime_id, device = matches[0]
    if (
        runtime_id != target.runtime_identifier
        or str(device.get("udid", "")).casefold() != target.udid.casefold()
        or (
            target.device_name is not None
            and device.get("name") != target.device_name
        )
        or device.get("isAvailable") is not True
        or not isinstance(device.get("state"), str)
        or not device["state"]
    ):
        raise NativeJobError("simulator state probe does not match the approved target")
    return device["state"]


def _ios_process_failure(result: Mapping[str, Any]) -> str | None:
    if result.get("interrupted"):
        return "IOS_SIMULATOR_INTERRUPTED"
    if result.get("timed_out"):
        return "IOS_SIMULATOR_STEP_TIMEOUT"
    if result.get("output_limit_exceeded"):
        return "IOS_SIMULATOR_OUTPUT_LIMIT"
    if result.get("returncode") != 0:
        return "IOS_SIMULATOR_COMMAND_FAILED"
    return None


def _ios_ui_build_app(
    *,
    work_dir: Path,
    fixture_path: Path,
    environment: Mapping[str, str],
    popen_factory: Callable[..., subprocess.Popen[bytes]],
    capture_argv: Callable[[str, tuple[str, ...], float], dict[str, Any]],
) -> dict[str, Any]:
    app_path = _ios_ui_app_path(work_dir)
    try:
        app_path.lstat()
    except FileNotFoundError:
        pass
    else:
        raise NativeJobError("task-owned iOS UI sample app path already exists")
    if (
        fixture_path.name != f"test-1-{IOS_UI_SOURCE_NAME}"
        or fixture_path.read_bytes() != IOS_UI_SOURCE
    ):
        raise NativeJobError("fixed iOS UI sample source changed")

    sdk_result = capture_argv(
        "ui-build-sdk",
        ("/usr/bin/xcrun", "--sdk", "iphonesimulator", "--show-sdk-path"),
        10,
    )
    failure = _ios_process_failure(sdk_result)
    if failure is not None:
        raise NativeJobError(f"{failure}: iOS simulator SDK discovery failed")
    try:
        sdk_path = Path(
            sdk_result["stdout"].decode("utf-8", "strict").strip()
        ).resolve(strict=True)
    except (UnicodeDecodeError, OSError) as error:
        raise NativeJobError("iOS simulator SDK path is invalid") from error
    developer_dir = Path(environment["DEVELOPER_DIR"]).resolve(strict=True)
    if (
        not sdk_path.is_dir()
        or not sdk_path.is_relative_to(developer_dir)
        or not re.fullmatch(r"iPhoneSimulator(?:\d+(?:\.\d+)*)?\.sdk", sdk_path.name)
    ):
        raise NativeJobError("iOS simulator SDK is outside the approved Xcode")

    app_path.mkdir(mode=0o700)
    executable_path = app_path / IOS_UI_EXECUTABLE_NAME
    info = {
        "CFBundleDevelopmentRegion": "en",
        "CFBundleDisplayName": IOS_UI_EXECUTABLE_NAME,
        "CFBundleExecutable": IOS_UI_EXECUTABLE_NAME,
        "CFBundleIdentifier": IOS_UI_BUNDLE_ID,
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": IOS_UI_EXECUTABLE_NAME,
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": "1.0",
        "CFBundleSupportedPlatforms": ["iPhoneSimulator"],
        "CFBundleVersion": "1",
        "LSRequiresIPhoneOS": True,
        "MinimumOSVersion": IOS_UI_MINIMUM_VERSION,
        "UIDeviceFamily": [1],
        "UILaunchScreen": {},
    }
    info_bytes = plistlib.dumps(info, fmt=plistlib.FMT_BINARY, sort_keys=True)
    (app_path / "Info.plist").write_bytes(info_bytes)

    build_argv = (
        "/usr/bin/xcrun",
        "--sdk",
        "iphonesimulator",
        "swiftc",
        "-parse-as-library",
        "-sdk",
        str(sdk_path),
        "-target",
        IOS_UI_TARGET,
        "-module-name",
        IOS_UI_EXECUTABLE_NAME,
        "-framework",
        "UIKit",
        str(fixture_path),
        "-o",
        str(executable_path),
    )
    build_result = capture_argv("ui-build-app", build_argv, 120)
    failure = _ios_process_failure(build_result)
    if failure is not None:
        raise NativeJobError(f"{failure}: fixed iOS UI sample build failed")
    if (
        not executable_path.is_file()
        or executable_path.is_symlink()
        or not os.access(executable_path, os.X_OK)
    ):
        raise NativeJobError("fixed iOS UI sample executable is invalid")
    loaded = plistlib.loads((app_path / "Info.plist").read_bytes())
    if (
        loaded.get("CFBundleIdentifier") != IOS_UI_BUNDLE_ID
        or loaded.get("CFBundleExecutable") != IOS_UI_EXECUTABLE_NAME
        or loaded.get("MinimumOSVersion") != IOS_UI_MINIMUM_VERSION
    ):
        raise NativeJobError("fixed iOS UI sample bundle identity changed")
    executable_bytes, executable_sha256 = _file_sha256(executable_path)
    package_sha256 = hashlib.sha256(
        IOS_UI_SOURCE + info_bytes + executable_path.read_bytes()
    ).hexdigest()
    return {
        "app_path": str(app_path),
        "executable_path": str(executable_path),
        "executable_bytes": executable_bytes,
        "executable_sha256": executable_sha256,
        "info_plist_sha256": hashlib.sha256(info_bytes).hexdigest(),
        "package_sha256": package_sha256,
        "source_sha256": hashlib.sha256(IOS_UI_SOURCE).hexdigest(),
        "build_argv": list(build_argv),
        "sdk_path": str(sdk_path),
    }


def _ios_ui_container_path(
    result: Mapping[str, Any],
    *,
    kind: str,
    require_exists: bool,
    target: mobile_fixture.IOSSimulatorTarget | None = None,
) -> Path | None:
    if result.get("timed_out"):
        raise NativeJobError("IOS_SIMULATOR_STEP_TIMEOUT: app container probe failed")
    if result.get("output_limit_exceeded"):
        raise NativeJobError("IOS_SIMULATOR_OUTPUT_LIMIT: app container probe failed")
    if result.get("interrupted"):
        raise NativeJobError("IOS_SIMULATOR_INTERRUPTED: app container probe failed")
    returncode = result.get("returncode")
    if returncode != 0:
        stderr = bytes(result.get("stderr", b"")).decode("utf-8", "replace").casefold()
        absence_proven = any(
            marker in stderr
            for marker in (
                "no such file",
                "not found",
                "found nothing",
                "does not exist",
            )
        )
        if "unable to lookup in current state" in stderr:
            raise NativeJobError(
                "IOS_UI_CONTAINER_STATE_UNKNOWN: app container lookup ran in "
                "an unexpected simulator state"
            )
        if any(
            marker in stderr
            for marker in (
                "coresimulator service",
                "service unavailable",
                "connection",
                "daemon",
            )
        ):
            raise NativeJobError(
                "IOS_UI_CONTAINER_SERVICE_UNKNOWN: CoreSimulator service "
                "did not prove app container presence"
            )
        if not require_exists and absence_proven:
            return None
        if require_exists and absence_proven:
            raise NativeJobError("fixed iOS UI sample container is unavailable")
        raise NativeJobError(
            "IOS_UI_CONTAINER_QUERY_UNKNOWN: fixed iOS UI sample absence "
            "is not proven"
        )
    try:
        value = result["stdout"].decode("utf-8", "strict").strip()
    except UnicodeDecodeError as error:
        raise NativeJobError("fixed iOS UI sample container path is invalid") from error
    if not value or "\n" in value:
        raise NativeJobError("fixed iOS UI sample container path is invalid")
    candidate = Path(value)
    if not candidate.is_absolute() or candidate.is_symlink():
        raise NativeJobError("fixed iOS UI sample container path is unsafe")
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as error:
        raise NativeJobError("fixed iOS UI sample container is unavailable") from error
    if not resolved.is_dir():
        raise NativeJobError("fixed iOS UI sample container is not a directory")
    if kind == "data" and not resolved.is_relative_to(
        _ios_simulator_data_container_root(
            target or _ios_target_profile(IOS_UI_SMOKE_RECIPE)
        )
    ):
        raise NativeJobError("fixed iOS UI sample data escaped the exact simulator")
    return resolved


def _ios_ui_wait_marker(data_container: Path) -> dict[str, Any]:
    marker_path = data_container / "Documents" / IOS_UI_MARKER_FILE
    deadline = (
        time.monotonic()
        + IOS_UI_MARKER_ATTEMPTS * IOS_UI_MARKER_INTERVAL_SECONDS
    )
    observed = None
    while time.monotonic() < deadline:
        try:
            info = marker_path.lstat()
        except FileNotFoundError:
            pass
        else:
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                raise NativeJobError("fixed iOS UI sample marker is not a regular file")
            if info.st_size < 1 or info.st_size > 4096:
                raise NativeJobError("fixed iOS UI sample marker size is invalid")
            payload = marker_path.read_bytes()
            try:
                observed = json.loads(payload)
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                raise NativeJobError("fixed iOS UI sample marker is invalid JSON") from error
            break
        time.sleep(IOS_UI_MARKER_INTERVAL_SECONDS)
    else:
        raise NativeJobError("IOS_UI_MARKER_TIMEOUT: visible callback did not arrive")
    expected = {
        "accessibility_identifier": IOS_UI_MARKER_ACCESSIBILITY_ID,
        "bundle_id": IOS_UI_BUNDLE_ID,
        "marker": IOS_UI_MARKER_TEXT,
        "ui_state": "visible",
    }
    if observed != expected:
        raise NativeJobError("fixed iOS UI sample visible marker changed")
    return {
        **expected,
        "path": str(marker_path),
        "bytes": marker_path.stat().st_size,
        "sha256": hashlib.sha256(marker_path.read_bytes()).hexdigest(),
        "oracle": "viewDidAppear callback with exact bundle and accessibility marker",
    }


def _ios_ui_validate_png(path: Path) -> dict[str, Any]:
    try:
        stat_result = path.lstat()
    except FileNotFoundError as error:
        raise NativeJobError("fixed iOS UI screenshot is missing") from error
    if (
        stat.S_ISLNK(stat_result.st_mode)
        or not stat.S_ISREG(stat_result.st_mode)
        or stat_result.st_size < 1
        or stat_result.st_size > IOS_UI_MAX_SCREENSHOT_BYTES
    ):
        raise NativeJobError("fixed iOS UI screenshot file is invalid")
    payload = path.read_bytes()
    if not payload.startswith(b"\x89PNG\r\n\x1a\n"):
        raise NativeJobError("fixed iOS UI screenshot is not PNG")

    offset = 8
    width = None
    height = None
    bit_depth = None
    color_type = None
    interlace = None
    compressed = bytearray()
    saw_idat = False
    saw_iend = False
    while offset < len(payload):
        if offset + 12 > len(payload):
            raise NativeJobError("fixed iOS UI screenshot has a truncated PNG chunk")
        length = int.from_bytes(payload[offset:offset + 4], "big")
        chunk_type = payload[offset + 4:offset + 8]
        data_start = offset + 8
        data_end = data_start + length
        crc_end = data_end + 4
        if length > IOS_UI_MAX_SCREENSHOT_BYTES or crc_end > len(payload):
            raise NativeJobError("fixed iOS UI screenshot has an unsafe PNG chunk")
        data = payload[data_start:data_end]
        expected_crc = int.from_bytes(payload[data_end:crc_end], "big")
        if binascii.crc32(chunk_type + data) & 0xFFFFFFFF != expected_crc:
            raise NativeJobError("fixed iOS UI screenshot PNG CRC failed")
        if chunk_type == b"IHDR":
            if width is not None or length != 13:
                raise NativeJobError("fixed iOS UI screenshot has invalid IHDR")
            (
                width,
                height,
                bit_depth,
                color_type,
                compression,
                filter_method,
                interlace,
            ) = (
                int.from_bytes(data[0:4], "big"),
                int.from_bytes(data[4:8], "big"),
                data[8],
                data[9],
                data[10],
                data[11],
                data[12],
            )
            if (
                width < IOS_UI_MIN_SCREENSHOT_EDGE
                or height < IOS_UI_MIN_SCREENSHOT_EDGE
                or width * height > IOS_UI_MAX_SCREENSHOT_PIXELS
                or bit_depth != 8
                or color_type not in {2, 6}
                or compression != 0
                or filter_method != 0
                or interlace != 0
            ):
                raise NativeJobError("fixed iOS UI screenshot PNG format is unsupported")
        elif chunk_type == b"IDAT":
            saw_idat = True
            compressed.extend(data)
        elif chunk_type == b"IEND":
            saw_iend = True
            break
        offset = crc_end
    if (
        width is None
        or height is None
        or not saw_idat
        or not saw_iend
        or offset + 12 != len(payload)
    ):
        raise NativeJobError("fixed iOS UI screenshot PNG structure is incomplete")

    channels = 4 if color_type == 6 else 3
    row_bytes = width * channels
    expected_bytes = (row_bytes + 1) * height
    try:
        decoder = zlib.decompressobj()
        raw = decoder.decompress(bytes(compressed), expected_bytes + 1)
        raw += decoder.flush()
    except zlib.error as error:
        raise NativeJobError("fixed iOS UI screenshot pixel data is invalid") from error
    if (
        not decoder.eof
        or decoder.unused_data
        or len(raw) != expected_bytes
    ):
        raise NativeJobError("fixed iOS UI screenshot pixel size is invalid")

    previous = bytearray(row_bytes)
    unique_colors: set[tuple[int, int, int]] = set()
    luminance_min = 255
    luminance_max = 0
    sample_step = max(1, (width * height) // 12_000)
    source_offset = 0
    for y in range(height):
        filter_type = raw[source_offset]
        source_offset += 1
        row = bytearray(raw[source_offset:source_offset + row_bytes])
        source_offset += row_bytes
        for index in range(row_bytes):
            left = row[index - channels] if index >= channels else 0
            up = previous[index]
            upper_left = previous[index - channels] if index >= channels else 0
            if filter_type == 0:
                continue
            if filter_type == 1:
                row[index] = (row[index] + left) & 0xFF
            elif filter_type == 2:
                row[index] = (row[index] + up) & 0xFF
            elif filter_type == 3:
                row[index] = (row[index] + ((left + up) // 2)) & 0xFF
            elif filter_type == 4:
                predictor = left + up - upper_left
                pa = abs(predictor - left)
                pb = abs(predictor - up)
                pc = abs(predictor - upper_left)
                paeth = left if pa <= pb and pa <= pc else up if pb <= pc else upper_left
                row[index] = (row[index] + paeth) & 0xFF
            else:
                raise NativeJobError("fixed iOS UI screenshot PNG filter is invalid")
        pixel_number = y * width
        for x in range(width):
            if pixel_number % sample_step == 0:
                base = x * channels
                red, green, blue = row[base:base + 3]
                unique_colors.add((red, green, blue))
                luminance = (299 * red + 587 * green + 114 * blue) // 1000
                luminance_min = min(luminance_min, luminance)
                luminance_max = max(luminance_max, luminance)
            pixel_number += 1
        previous = row
    if len(unique_colors) < 2 or luminance_max - luminance_min < 16:
        raise NativeJobError("fixed iOS UI screenshot is visually blank")
    return {
        "path": str(path),
        "bytes": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
        "width": width,
        "height": height,
        "sampled_unique_colors": len(unique_colors),
        "sampled_luminance_range": luminance_max - luminance_min,
    }


def _tree_proof(root: Path) -> dict[str, Any]:
    try:
        info = root.lstat()
    except OSError as error:
        raise NativeJobError("XCUITest result tree is unavailable") from error
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise NativeJobError("XCUITest result tree is not a directory")
    entries = []
    total = 0
    for current, directories, files in os.walk(root, followlinks=False):
        current_path = Path(current)
        for name in tuple(directories):
            path = current_path / name
            if path.is_symlink():
                target = os.readlink(path)
                resolved = (path.parent / target).resolve(strict=True)
                if not resolved.is_relative_to(root.resolve(strict=True)):
                    raise NativeJobError("XCUITest result symlink escapes the tree")
                entries.append(
                    {
                        "path": path.relative_to(root).as_posix(),
                        "kind": "symlink",
                        "target": target,
                    }
                )
        for name in files:
            path = current_path / name
            file_info = path.lstat()
            if stat.S_ISLNK(file_info.st_mode):
                target = os.readlink(path)
                resolved = (path.parent / target).resolve(strict=True)
                if not resolved.is_relative_to(root.resolve(strict=True)):
                    raise NativeJobError("XCUITest result symlink escapes the tree")
                entries.append(
                    {
                        "path": path.relative_to(root).as_posix(),
                        "kind": "symlink",
                        "target": target,
                    }
                )
                continue
            if not stat.S_ISREG(file_info.st_mode):
                raise NativeJobError("XCUITest result tree contains a non-regular file")
            relative = path.relative_to(root).as_posix()
            size, digest = _file_sha256(path)
            entries.append(
                {
                    "path": relative,
                    "kind": "file",
                    "bytes": size,
                    "sha256": digest,
                }
            )
            total += size
    entries.sort(key=lambda item: item["path"])
    return {
        "kind": "directory",
        "name": root.name,
        "file_count": len(entries),
        "bytes": total,
        "sha256": _canonical_sha256(entries),
    }


def _xcresult_test_oracle(
    payload: bytes,
    recipe: mobile_fixture.XCTestRecipe,
) -> dict[str, Any]:
    try:
        document = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise NativeJobError("XCUITest test-results output is invalid JSON") from error
    if not isinstance(document, dict) or not isinstance(
        document.get("testNodes"),
        list,
    ):
        raise NativeJobError("XCUITest test-results output is incomplete")
    devices = document.get("devices")
    if (
        not isinstance(devices, list)
        or len(devices) != 1
        or not isinstance(devices[0], dict)
        or str(devices[0].get("deviceId", "")).casefold()
        != recipe.target.udid.casefold()
    ):
        raise NativeJobError("XCUITest ran on a different simulator")

    cases = []

    def walk(nodes: list[Any]) -> None:
        for node in nodes:
            if not isinstance(node, dict):
                raise NativeJobError("XCUITest result node is invalid")
            if node.get("nodeType") == "Test Case":
                cases.append(node)
            children = node.get("children", [])
            if not isinstance(children, list):
                raise NativeJobError("XCUITest child nodes are invalid")
            walk(children)

    walk(document["testNodes"])
    if len(cases) != 1:
        raise NativeJobError("XCUITest result must contain exactly one test case")
    case = cases[0]
    if (
        case.get("name") not in (recipe.case, f"{recipe.case}()")
        or not recipe.matches_result_identifier(case.get("nodeIdentifier"))
        or case.get("result") != "Passed"
    ):
        raise NativeJobError("exact XCUITest case did not pass")
    return {
        "status": "PASS",
        "case": recipe.case,
        "case_identifier": recipe.case_identifier,
        "result": case["result"],
        "device_id": recipe.target.udid,
        "node_identifier": case.get("nodeIdentifier"),
    }


def _xcresult_screenshot_oracle(
    attachment_dir: Path,
    recipe: mobile_fixture.XCTestRecipe,
) -> dict[str, Any]:
    manifest_path = attachment_dir / "manifest.json"
    try:
        info = manifest_path.lstat()
        payload = manifest_path.read_bytes()
    except OSError as error:
        raise NativeJobError("XCUITest attachment manifest is unavailable") from error
    if (
        stat.S_ISLNK(info.st_mode)
        or not stat.S_ISREG(info.st_mode)
        or len(payload) > 4 * 1024 * 1024
    ):
        raise NativeJobError("XCUITest attachment manifest is invalid")
    try:
        details = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise NativeJobError("XCUITest attachment manifest is not JSON") from error
    if not isinstance(details, list):
        raise NativeJobError("XCUITest attachment manifest must be a list")
    screenshots = []
    for detail in details:
        if (
            not isinstance(detail, dict)
            or not isinstance(detail.get("attachments"), list)
            or not recipe.matches_result_identifier(detail.get("testIdentifier"))
        ):
            continue
        for attachment in detail["attachments"]:
            if not isinstance(attachment, dict):
                raise NativeJobError("XCUITest attachment entry is invalid")
            name = attachment.get("exportedFileName")
            if (
                str(attachment.get("deviceId", "")).casefold()
                != recipe.target.udid.casefold()
                or not isinstance(name, str)
                or not name
                or Path(name).name != name
                or "\0" in name
            ):
                raise NativeJobError("XCUITest attachment identity is invalid")
            path = attachment_dir / name
            try:
                file_info = path.lstat()
            except OSError as error:
                raise NativeJobError(
                    "XCUITest exported attachment is unavailable"
                ) from error
            if stat.S_ISLNK(file_info.st_mode) or not stat.S_ISREG(file_info.st_mode):
                raise NativeJobError("XCUITest exported attachment is unsafe")
            if path.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"):
                screenshots.append(_ios_ui_validate_png(path))
    if not screenshots:
        raise NativeJobError("XCUITest result has no PNG screenshot attachment")
    if len(screenshots) != 1:
        raise NativeJobError("XCUITest result must have exactly one screenshot")
    return {
        "status": "PASS",
        "case": recipe.case,
        "device_id": recipe.target.udid,
        **screenshots[0],
    }


def _execute_ios_simulator_lifecycle(
    *,
    task: Any,
    job_id: str,
    scope: Mapping[str, Any],
    recipe: Recipe,
    manifest: Mapping[str, Any],
    fixture_path: Path | None,
    private: int,
    work_dir: Path,
    popen_factory: Callable[..., subprocess.Popen[bytes]],
    authorize_gate: Callable[[str], None],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    started_monotonic = time.monotonic()
    started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    target = manifest.get("ios_simulator")
    commands = manifest.get("lifecycle_commands")
    environment = manifest.get("environment")
    ui_contract = manifest.get("ui_smoke")
    xctest_contract = manifest.get("xctest_fixture")
    ui_mode = recipe.oracle == IOS_UI_SMOKE_ORACLE
    xctest_recipe = mobile_fixture.IOS_XCUITEST_RECIPES.get(recipe.recipe_id)
    xctest_mode = recipe.oracle == IOS_XCUITEST_ORACLE
    if xctest_mode != (xctest_recipe is not None):
        raise NativeJobError("XCUITest recipe identity is inconsistent")
    target_profile = _ios_target_profile(recipe.recipe_id)
    if ui_mode:
        expected_command_keys = {
            "probe",
            "boot",
            "ready",
            "shutdown",
            "app_container",
            "data_container",
            "install",
            "launch",
            "screenshot",
            "terminate",
            "uninstall",
        }
    elif xctest_mode:
        expected_command_keys = {
            "probe",
            "boot",
            "ready",
            "shutdown",
            "fixture_app_container",
            "runner_app_container",
            "installed_apps",
            "installed_apps_plist",
            "fixture_terminate",
            "runner_terminate",
            "fixture_uninstall",
            "runner_uninstall",
            "xcodebuild",
            "xcresult_tests",
            "xcresult_attachments",
        }
    else:
        expected_command_keys = {"probe", "boot", "ready", "shutdown"}
    pin = mobile_fixture.load_product_pin(recipe=xctest_recipe) if xctest_mode else None
    if (
        target != _current_ios_target(recipe.recipe_id, work_dir)
        or environment != _ios_simulator_environment(work_dir, manifest["xcode"])
        or not isinstance(commands, dict)
        or set(commands) != expected_command_keys
        or not isinstance(environment, dict)
        or (
            ui_mode
            and ui_contract != _ios_ui_sample_contract(work_dir)
        )
        or (not ui_mode and ui_contract is not None)
        or (
            xctest_mode
            and (
                pin is None
                or not isinstance(xctest_contract, dict)
                or xctest_contract.get("tree_sha256") != pin.tree_sha256
                or xctest_contract.get("target_udid") != target_profile.udid
                or xctest_contract.get("case") != xctest_recipe.case
            )
        )
        or (not xctest_mode and xctest_contract is not None)
    ):
        raise NativeJobError("simulator lifecycle manifest is incomplete")
    if ui_mode:
        expected_commands = _ios_ui_smoke_commands(
            str(manifest["tool"]["path"]),
            work_dir,
        )
    elif xctest_mode:
        assert pin is not None
        expected_commands = _ios_xcuitest_commands(
            xctest_contract["simctl"]["path"],
            work_dir,
            xctest_recipe,
            pin,
            xcodebuild=manifest["tool"]["path"],
            xcresulttool=xctest_contract["xcresulttool"]["path"],
        )
    else:
        expected_commands = _ios_lifecycle_commands(str(manifest["tool"]["path"]))
    if commands != expected_commands:
        raise NativeJobError("simulator lifecycle commands changed")

    stdout = bytearray()
    stderr = bytearray()
    output_limit_exceeded = False
    steps: list[dict[str, Any]] = []
    authorization_phases: list[str] = []
    journal: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "kind": "devroom-native-ios-lifecycle-journal",
        "scope": dict(scope),
        "recipe": recipe.recipe_id,
        "target": dict(target),
        "commands": commands,
        "environment": dict(environment),
        "phase": "PREFLIGHT",
        "started_at": started_at,
        "updated_at": started_at,
        "preexisting_state": None,
        "boot_issued": False,
        "boot_effect": "NONE",
        "readiness_proven": False,
        "cleanup_requested": False,
        "cleanup_pending": False,
        "safe_shutdown_proven": False,
        "steps": steps,
    }
    if ui_mode:
        journal["ui_smoke"] = {
            **ui_contract,
            "app_preflight": None,
            "app_install_issued": False,
            "app_install_effect": "NONE",
            "app_newly_installed": False,
            "launch_issued": False,
            "launch_effect": "NONE",
            "visible_marker_proven": False,
            "screenshot_proven": False,
            "app_terminate_issued": False,
            "app_uninstall_issued": False,
            "app_uninstall_proven": False,
            "app_cleanup_pending": False,
            "build": None,
            "marker": None,
            "screenshot": None,
        }
    elif xctest_mode:
        journal["xcuitest"] = {
            **xctest_contract,
            "fixture_bundle_preflight": None,
            "runner_bundle_preflight": None,
            "xcodebuild_issued": False,
            "xcodebuild_effect": "NONE",
            "result_bundle_proof": None,
            "test_case": None,
            "screenshot": None,
            "fixture_cleanup_pending": False,
            "runner_cleanup_pending": False,
            "fixture_uninstall_proven": False,
            "runner_uninstall_proven": False,
        }

    def write_journal(phase: str) -> None:
        journal["phase"] = phase
        journal["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        vm_job.write_at(
            private,
            IOS_LIFECYCLE_JOURNAL,
            _json_bytes(journal),
        )

    def append_output(result: Mapping[str, Any]) -> None:
        nonlocal output_limit_exceeded
        remaining = recipe.output_cap_bytes - len(stdout) - len(stderr)
        for name in ("stdout", "stderr"):
            payload = bytes(result.get(name, b""))
            if len(payload) > max(0, remaining):
                output_limit_exceeded = True
                payload = payload[: max(0, remaining)]
            remaining -= len(payload)
            (stdout if name == "stdout" else stderr).extend(payload)

    def capture_argv(
        name: str,
        argv_values: tuple[str, ...],
        timeout_seconds: float,
        *,
        allow_interrupt: bool = False,
        log_output: bool = True,
        stdin_payload: bytes = b"",
    ) -> dict[str, Any]:
        argv = tuple(argv_values)
        step_started = time.monotonic()
        interrupted = False
        error_text = None
        try:
            result = _capture_process(
                argv,
                work_dir=work_dir,
                timeout_seconds=timeout_seconds,
                output_cap_bytes=recipe.output_cap_bytes,
                stdin_payload=stdin_payload,
                environment=environment,
                popen_factory=popen_factory,
            )
        except KeyboardInterrupt:
            if not allow_interrupt:
                raise
            interrupted = True
            error_text = "KeyboardInterrupt"
            result = {
                "returncode": None,
                "stdout": b"",
                "stderr": b"",
                "timed_out": False,
                "output_limit_exceeded": False,
                "duration_ms": int((time.monotonic() - step_started) * 1000),
            }
        except (OSError, subprocess.SubprocessError) as error:
            error_text = f"{type(error).__name__}: {str(error)[:300]}"
            result = {
                "returncode": None,
                "stdout": b"",
                "stderr": b"",
                "timed_out": False,
                "output_limit_exceeded": False,
                "duration_ms": int((time.monotonic() - step_started) * 1000),
            }
        if log_output:
            append_output(result)
        returncode = result.get("returncode")
        exit_code = returncode if isinstance(returncode, int) and returncode >= 0 else None
        signal_name = None
        if isinstance(returncode, int) and returncode < 0:
            try:
                signal_name = signal.Signals(-returncode).name
            except ValueError:
                signal_name = str(-returncode)
        step = {
            "name": name,
            "argv": list(argv),
            "exit_code": exit_code,
            "signal": signal_name,
            "timed_out": bool(result.get("timed_out")),
            "output_limit_exceeded": bool(result.get("output_limit_exceeded")),
            "duration_ms": result.get("duration_ms"),
            "stdout_sha256": hashlib.sha256(bytes(result.get("stdout", b""))).hexdigest(),
            "stderr_sha256": hashlib.sha256(bytes(result.get("stderr", b""))).hexdigest(),
            "interrupted": interrupted,
            **({"error": error_text} if error_text else {}),
        }
        steps.append(step)
        result["interrupted"] = interrupted
        result["error"] = error_text
        return result

    def capture(
        name: str,
        command_key: str,
        timeout_seconds: float,
        *,
        allow_interrupt: bool = False,
    ) -> dict[str, Any]:
        return capture_argv(
            name,
            tuple(commands[command_key]),
            timeout_seconds,
            allow_interrupt=allow_interrupt,
        )

    def probe(name: str, *, allow_interrupt: bool = False) -> str:
        result = capture(
            name,
            "probe",
            20,
            allow_interrupt=allow_interrupt,
        )
        failure = _ios_process_failure(result)
        if failure is not None:
            raise NativeJobError(f"{failure}: simulator state probe failed")
        return _ios_target_state(bytes(result["stdout"]), target_profile)

    def probe_app_container(
        name: str,
        command_key: str,
        *,
        allow_interrupt: bool = False,
    ) -> Path | None:
        result = capture(
            name,
            command_key,
            20,
            allow_interrupt=allow_interrupt,
        )
        try:
            return _ios_ui_container_path(
                result, kind="app", require_exists=False, target=target_profile
            )
        except NativeJobError as error:
            if (
                not xctest_mode
                or pin is None
                or str(error) != "fixed iOS UI sample container is unavailable"
                or result.get("returncode") != 0
            ):
                raise
            value = bytes(result["stdout"]).decode("utf-8", "strict").strip()
            path = Path(value)
            expected_root = (
                _ios_simulator_data_container_root(target_profile).parents[1]
                / "Bundle" / "Application"
            )
            if (
                not path.is_absolute()
                or path.exists()
                or not path.resolve().is_relative_to(expected_root.resolve())
            ):
                raise
            app_list = capture_argv(
                f"{name}-installed-apps", tuple(commands["installed_apps"]), 10,
                allow_interrupt=allow_interrupt, log_output=False,
            )
            if _ios_process_failure(app_list) is not None:
                raise error
            payload = bytes(app_list["stdout"])
            if not payload or len(payload) > 256 * 1024:
                raise error
            converted = capture_argv(
                f"{name}-installed-apps-plist", tuple(commands["installed_apps_plist"]), 10,
                allow_interrupt=allow_interrupt, log_output=False, stdin_payload=payload,
            )
            if _ios_process_failure(converted) is not None:
                raise error
            try:
                apps = plistlib.loads(bytes(converted["stdout"]))
            except (plistlib.InvalidFileException, ValueError) as invalid:
                raise NativeJobError("Installed app inventory is invalid") from invalid
            bundle_id = (
                pin.fixture_bundle_id
                if command_key == "fixture_app_container"
                else pin.runner_bundle_id
            )
            if not isinstance(apps, dict) or bundle_id in apps:
                raise error
            return None

    preexisting_state = None
    boot_result = None
    boot_effect = "NONE"
    readiness_proven = False
    failure: str | None = None
    shutdown_attempted = False
    safe_shutdown_proven = False
    final_state = None
    app_container = None
    data_container = None
    visible_marker = None
    screenshot_proof = None
    app_uninstall_proven = False
    xctest_bundle_preflight = {"fixture": None, "runner": None}
    xctest_oracles = None
    try:
        authorize_gate("preflight")
        authorization_phases.append("preflight")
        try:
            preexisting_state = probe("preflight-state")
        except NativeJobError as error:
            failure = str(error)
        if failure is None and preexisting_state != "Shutdown":
            failure = "IOS_PREEXISTING_BOOTED_SESSION"
        journal["preexisting_state"] = preexisting_state
        write_journal("PRECHECKED")

        if failure is None:
            authorize_gate("before_boot")
            authorization_phases.append("before_boot")
            journal.update(
                {
                    "boot_issued": True,
                    "boot_effect": "UNKNOWN",
                    "cleanup_pending": True,
                }
            )
            write_journal("BOOT_INTENT")
            boot_result = capture(
                "boot",
                "boot",
                30,
                allow_interrupt=True,
            )
            write_journal("BOOT_ISSUED")

            try:
                observed_after_boot = probe("post-boot-state")
            except NativeJobError as error:
                failure = str(error)
                boot_effect = "UNKNOWN"
                observed_after_boot = None
            if observed_after_boot in {"Booted", "Booting"}:
                boot_effect = "CONFIRMED"
            elif observed_after_boot == "Shutdown":
                boot_effect = "NONE"
            else:
                boot_effect = "UNKNOWN"
            journal["boot_effect"] = boot_effect
            write_journal("BOOT_RECONCILED")

            if boot_result.get("interrupted"):
                failure = "IOS_SIMULATOR_INTERRUPTED"
            elif failure is None and boot_effect == "NONE":
                failure = _ios_process_failure(boot_result) or "IOS_BOOT_NO_EFFECT"
            elif failure is None and boot_effect == "UNKNOWN":
                failure = "IOS_BOOT_EFFECT_UNKNOWN"

            if failure is None and boot_effect == "CONFIRMED":
                authorize_gate("before_ready")
                authorization_phases.append("before_ready")
                ready_result = capture(
                    "ready",
                    "ready",
                    min(180, recipe.timeout_seconds),
                    allow_interrupt=True,
                )
                ready_failure = _ios_process_failure(ready_result)
                if ready_result.get("interrupted"):
                    failure = "IOS_SIMULATOR_INTERRUPTED"
                elif ready_failure is not None:
                    failure = ready_failure
                else:
                    try:
                        ready_state = probe("ready-state")
                    except NativeJobError as error:
                        ready_state = None
                        failure = str(error)
                    if failure is None and ready_state == "Booted":
                        readiness_proven = True
                    elif failure is None:
                        failure = (
                            "IOS_SIMULATOR_READY_STATE_MISMATCH:"
                            f"{ready_state}"
                        )

            if xctest_mode and failure is None and readiness_proven:
                assert pin is not None
                assert xctest_recipe is not None
                product_proof = mobile_fixture.verify_product_tree(pin)
                current = _xcode_identity(work_dir)
                simctl_tool = _tool_signature(_xcode_path("simctl", work_dir, current))
                xcresult_tool = _tool_signature(_xcode_path("xcresulttool", work_dir, current))
                if (
                    xctest_contract.get("tree_sha256")
                    != product_proof["tree_sha256"]
                    or current != manifest["xcode"]
                    or _tool_signature(_xcode_path("xcodebuild", work_dir, current)) != manifest["tool"]
                    or xctest_contract.get("simctl") != simctl_tool
                    or xctest_contract.get("xcresulttool") != xcresult_tool
                ):
                    failure = "IOS_XCUITEST_TOOL_OR_FIXTURE_CHANGED"
                for key, command_key in (
                    ("fixture", "fixture_app_container"),
                    ("runner", "runner_app_container"),
                ):
                    if failure is not None:
                        break
                    observed = probe_app_container(
                        f"xctest-{key}-preflight",
                        command_key,
                    )
                    xctest_bundle_preflight[key] = (
                        "PRESENT" if observed is not None else "ABSENT"
                    )
                    journal["xcuitest"][f"{key}_bundle_preflight"] = (
                        xctest_bundle_preflight[key]
                    )
                    if observed is not None:
                        failure = f"IOS_XCUITEST_{key.upper()}_BUNDLE_PREEXISTING"
                write_journal(
                    "XCTEST_PRECHECKED" if failure is None else "PRECHECKED"
                )

            if xctest_mode and failure is None and readiness_proven:
                assert xctest_recipe is not None
                result_bundle = _ios_xcuitest_result_path(work_dir)
                attachment_dir = _ios_xcuitest_attachment_dir(work_dir)
                if result_bundle.exists() or attachment_dir.exists():
                    failure = "IOS_XCUITEST_TASK_OUTPUT_PATH_EXISTS"
                else:
                    authorize_gate("before_xctest_run")
                    authorization_phases.append("before_xctest_run")
                    journal["xcuitest"].update(
                        {
                            "xcodebuild_issued": True,
                            "xcodebuild_effect": "UNKNOWN",
                        }
                    )
                    write_journal("XCTEST_RUN_INTENT")
                    xcodebuild_result = capture(
                        "xctest-run",
                        "xcodebuild",
                        min(
                            mobile_fixture.MAX_XCODEBUILD_SECONDS,
                            recipe.timeout_seconds,
                        ),
                        allow_interrupt=True,
                    )
                    if result_bundle.is_dir() and not result_bundle.is_symlink():
                        result_bundle_proof = _tree_proof(result_bundle)
                        journal["xcuitest"]["xcodebuild_effect"] = "CONFIRMED"
                        journal["xcuitest"]["result_bundle_proof"] = result_bundle_proof
                    else:
                        journal["xcuitest"]["xcodebuild_effect"] = "NONE"
                    write_journal("XCTEST_RUN_RECONCILED")
                    process_failure = _ios_process_failure(xcodebuild_result)
                    if xcodebuild_result.get("interrupted"):
                        failure = "IOS_SIMULATOR_INTERRUPTED"
                    elif process_failure is not None:
                        failure = process_failure
                    elif journal["xcuitest"]["xcodebuild_effect"] != "CONFIRMED":
                        failure = "IOS_XCUITEST_RESULT_BUNDLE_MISSING"

                if failure is None:
                    tests_result = capture(
                        "xcresult-tests",
                        "xcresult_tests",
                        mobile_fixture.MAX_XCRESULT_SECONDS,
                        allow_interrupt=True,
                    )
                    test_failure = _ios_process_failure(tests_result)
                    if test_failure is not None:
                        failure = test_failure
                    else:
                        test_oracle = _xcresult_test_oracle(
                            bytes(tests_result["stdout"]),
                            xctest_recipe,
                        )
                if failure is None:
                    authorize_gate("before_xctest_attachments")
                    authorization_phases.append("before_xctest_attachments")
                    attachments_result = capture(
                        "xcresult-attachments",
                        "xcresult_attachments",
                        mobile_fixture.MAX_XCRESULT_SECONDS,
                        allow_interrupt=True,
                    )
                    attachment_failure = _ios_process_failure(attachments_result)
                    if attachment_failure is not None:
                        failure = attachment_failure
                    else:
                        screenshot_oracle = _xcresult_screenshot_oracle(
                            _ios_xcuitest_attachment_dir(work_dir),
                            xctest_recipe,
                        )
                        screenshot_name = (
                            f"xcuitest-{xctest_recipe.target.key}-"
                            f"{xctest_recipe.label}.png"
                        )
                        vm_job.write_at(
                            private,
                            screenshot_name,
                            Path(screenshot_oracle["path"]).read_bytes(),
                        )
                        xctest_oracles = {
                            "result_bundle": {
                                "status": "PASS",
                                **journal["xcuitest"]["result_bundle_proof"],
                            },
                            "test_case": test_oracle,
                            "screenshot": {
                                **screenshot_oracle,
                                "file": screenshot_name,
                            },
                        }
                        journal["xcuitest"].update(
                            {
                                "test_case": test_oracle,
                                "screenshot": xctest_oracles["screenshot"],
                            }
                        )
                        write_journal("XCTEST_ORACLES_PROVEN")

            if ui_mode and failure is None and readiness_proven:
                app_probe = capture("ui-app-preflight", "app_container", 20)
                app_container = _ios_ui_container_path(
                    app_probe,
                    kind="app",
                    require_exists=False,
                    target=target_profile,
                )
                journal["ui_smoke"]["app_preflight"] = (
                    "PRESENT" if app_container is not None else "ABSENT"
                )
                if app_container is not None:
                    failure = "IOS_UI_SAMPLE_ALREADY_INSTALLED"
                else:
                    build = _ios_ui_build_app(
                        work_dir=work_dir,
                        fixture_path=fixture_path,
                        environment=environment,
                        popen_factory=popen_factory,
                        capture_argv=capture_argv,
                    )
                    journal["ui_smoke"]["build"] = build
                write_journal(
                    "UI_PRECHECKED" if failure is None else "PRECHECKED"
                )

            if ui_mode and failure is None and readiness_proven:
                authorize_gate("before_ui_install")
                authorization_phases.append("before_ui_install")
                journal["ui_smoke"].update(
                    {
                        "app_install_issued": True,
                        "app_install_effect": "UNKNOWN",
                    }
                )
                write_journal("UI_INSTALL_INTENT")
                install_result = capture(
                    "ui-install",
                    "install",
                    60,
                    allow_interrupt=True,
                )
                post_install_result = capture(
                    "ui-app-post-install",
                    "app_container",
                    20,
                )
                app_container = _ios_ui_container_path(
                    post_install_result,
                    kind="app",
                    require_exists=False,
                    target=target_profile,
                )
                if app_container is not None:
                    journal["ui_smoke"].update(
                        {
                            "app_install_effect": "CONFIRMED",
                            "app_newly_installed": True,
                        }
                    )
                else:
                    journal["ui_smoke"]["app_install_effect"] = "NONE"
                write_journal("UI_INSTALL_RECONCILED")
                if install_result.get("interrupted"):
                    failure = "IOS_SIMULATOR_INTERRUPTED"
                elif app_container is None:
                    failure = (
                        _ios_process_failure(install_result)
                        or "IOS_UI_INSTALL_NO_EFFECT"
                    )

            if (
                ui_mode
                and failure is None
                and journal["ui_smoke"]["app_install_effect"] == "CONFIRMED"
            ):
                authorize_gate("before_ui_launch")
                authorization_phases.append("before_ui_launch")
                journal["ui_smoke"].update(
                    {
                        "launch_issued": True,
                        "launch_effect": "UNKNOWN",
                    }
                )
                write_journal("UI_LAUNCH_INTENT")
                launch_result = capture(
                    "ui-launch",
                    "launch",
                    30,
                    allow_interrupt=True,
                )
                data_result = capture(
                    "ui-data-container",
                    "data_container",
                    20,
                )
                data_container = _ios_ui_container_path(
                    data_result,
                    kind="data",
                    require_exists=True,
                    target=target_profile,
                )
                visible_marker = _ios_ui_wait_marker(data_container)
                journal["ui_smoke"].update(
                    {
                        "launch_effect": "CONFIRMED",
                        "visible_marker_proven": True,
                        "marker": visible_marker,
                    }
                )
                write_journal("UI_LAUNCH_RECONCILED")
                authorize_gate("before_ui_screenshot")
                authorization_phases.append("before_ui_screenshot")
                screenshot_result = capture(
                    "ui-screenshot",
                    "screenshot",
                    30,
                    allow_interrupt=True,
                )
                screenshot_proof = _ios_ui_validate_png(
                    _ios_ui_screenshot_path(work_dir)
                )
                vm_job.write_at(
                    private,
                    IOS_UI_SCREENSHOT_NAME,
                    _ios_ui_screenshot_path(work_dir).read_bytes(),
                )
                journal["ui_smoke"].update(
                    {
                        "screenshot_proven": True,
                        "screenshot": screenshot_proof,
                    }
                )
                write_journal("UI_ORACLE_PROVEN")
                if launch_result.get("interrupted") or screenshot_result.get("interrupted"):
                    failure = "IOS_SIMULATOR_INTERRUPTED"
                elif _ios_process_failure(screenshot_result) is not None:
                    failure = _ios_process_failure(screenshot_result)
    except KeyboardInterrupt:
        failure = "IOS_SIMULATOR_INTERRUPTED"
    except NativeJobError as error:
        failure = str(error)
    finally:
        journal["readiness_proven"] = readiness_proven
        if ui_mode and journal["ui_smoke"]["app_install_issued"]:
            cleanup_app_unknown = False
            try:
                cleanup_app_probe = capture(
                    "ui-app-before-cleanup",
                    "app_container",
                    20,
                    allow_interrupt=True,
                )
                cleanup_app = _ios_ui_container_path(
                    cleanup_app_probe,
                    kind="app",
                    require_exists=False,
                    target=target_profile,
                )
            except NativeJobError as error:
                cleanup_app = None
                cleanup_app_unknown = True
                failure = failure or str(error)
            install_effect = journal["ui_smoke"]["app_install_effect"]
            if cleanup_app is not None:
                journal["ui_smoke"]["app_newly_installed"] = True
                if install_effect == "UNKNOWN":
                    journal["ui_smoke"]["app_install_effect"] = "CLEANED_UNKNOWN_EFFECT"
            if (
                install_effect in {"CONFIRMED", "UNKNOWN", "CLEANED_UNKNOWN_EFFECT"}
                and (cleanup_app is not None or cleanup_app_unknown)
            ):
                journal["ui_smoke"]["app_newly_installed"] = True
                if install_effect == "UNKNOWN":
                    journal["ui_smoke"]["app_install_effect"] = "CLEANED_UNKNOWN_EFFECT"
                journal["ui_smoke"]["app_cleanup_pending"] = True
                write_journal("UI_CLEANUP_INTENT")
                journal["ui_smoke"]["app_terminate_issued"] = True
                capture(
                    "ui-terminate",
                    "terminate",
                    20,
                    allow_interrupt=True,
                )
                journal["ui_smoke"]["app_uninstall_issued"] = True
                capture(
                    "ui-uninstall",
                    "uninstall",
                    30,
                    allow_interrupt=True,
                )
                for attempt in range(IOS_SHUTDOWN_PROBE_ATTEMPTS):
                    if attempt:
                        time.sleep(IOS_SHUTDOWN_PROBE_INTERVAL_SECONDS)
                    removed_probe_valid = True
                    try:
                        removed_probe = capture(
                            f"ui-app-removed-{attempt + 1}",
                            "app_container",
                            20,
                            allow_interrupt=True,
                        )
                        removed_path = _ios_ui_container_path(
                            removed_probe,
                            kind="app",
                            require_exists=False,
                            target=target_profile,
                        )
                    except NativeJobError as error:
                        removed_path = None
                        removed_probe_valid = False
                        failure = failure or str(error)
                    if removed_probe_valid and removed_path is None:
                        app_uninstall_proven = True
                        break
            elif cleanup_app is None:
                if install_effect == "UNKNOWN":
                    journal["ui_smoke"]["app_install_effect"] = "NONE"
                app_uninstall_proven = bool(
                    journal["ui_smoke"]["app_newly_installed"]
                )
            elif not journal["ui_smoke"]["app_newly_installed"]:
                failure = failure or "IOS_UI_PREEXISTING_APP_MUST_BE_PRESERVED"
            journal["ui_smoke"].update(
                {
                    "app_uninstall_proven": app_uninstall_proven,
                    "app_cleanup_pending": bool(
                        journal["ui_smoke"]["app_newly_installed"]
                        and not app_uninstall_proven
                    ),
                }
            )
            if journal["ui_smoke"]["app_cleanup_pending"]:
                failure = failure or "IOS_UI_APP_CLEANUP_NOT_PROVEN"
            write_journal(
                "UI_CLEANUP_PROVEN"
                if not journal["ui_smoke"]["app_cleanup_pending"]
                else "UI_CLEANUP_PENDING"
            )
        if xctest_mode and journal["xcuitest"]["xcodebuild_issued"]:
            for key in ("fixture", "runner"):
                if xctest_bundle_preflight[key] != "ABSENT":
                    journal["xcuitest"][f"{key}_cleanup_pending"] = True
                    continue
                try:
                    cleanup_path = probe_app_container(
                        f"xctest-{key}-before-cleanup",
                        f"{key}_app_container",
                        allow_interrupt=True,
                    )
                except NativeJobError as error:
                    cleanup_path = None
                    failure = failure or str(error)
                if cleanup_path is not None:
                    journal["xcuitest"][f"{key}_cleanup_pending"] = True
                    write_journal("XCTEST_CLEANUP_INTENT")
                    capture(
                        f"xctest-{key}-terminate",
                        f"{key}_terminate",
                        20,
                        allow_interrupt=True,
                    )
                    capture(
                        f"xctest-{key}-uninstall",
                        f"{key}_uninstall",
                        30,
                        allow_interrupt=True,
                    )
                for attempt in range(IOS_SHUTDOWN_PROBE_ATTEMPTS):
                    if attempt:
                        time.sleep(IOS_SHUTDOWN_PROBE_INTERVAL_SECONDS)
                    attempt_unknown = False
                    try:
                        removed = probe_app_container(
                            f"xctest-{key}-removed-{attempt + 1}",
                            f"{key}_app_container",
                            allow_interrupt=True,
                        )
                    except NativeJobError as error:
                        removed = None
                        attempt_unknown = True
                        failure = failure or str(error)
                    if not attempt_unknown and removed is None:
                        journal["xcuitest"][
                            f"{key}_uninstall_proven"
                        ] = True
                        journal["xcuitest"][
                            f"{key}_cleanup_pending"
                        ] = False
                        break
                if not journal["xcuitest"][f"{key}_uninstall_proven"]:
                    journal["xcuitest"][f"{key}_cleanup_pending"] = True
                    failure = failure or "IOS_XCUITEST_BUNDLE_CLEANUP_NOT_PROVEN"
            write_journal(
                "XCTEST_CLEANUP_PROVEN"
                if not (
                    journal["xcuitest"]["fixture_cleanup_pending"]
                    or journal["xcuitest"]["runner_cleanup_pending"]
                )
                else "XCTEST_CLEANUP_PENDING"
            )
        if journal["boot_issued"]:
            try:
                final_state = probe(
                    "pre-shutdown-state",
                    allow_interrupt=True,
                )
            except NativeJobError:
                final_state = None
            if final_state != "Shutdown":
                journal.update(
                    {
                        "cleanup_requested": True,
                        "cleanup_pending": True,
                    }
                )
                write_journal("CLEANUP_INTENT")
                shutdown_attempted = True
                shutdown_result = capture(
                    "shutdown",
                    "shutdown",
                    30,
                    allow_interrupt=True,
                )
                if shutdown_result.get("interrupted") and failure is None:
                    failure = "IOS_SIMULATOR_INTERRUPTED"
                for attempt in range(IOS_SHUTDOWN_PROBE_ATTEMPTS):
                    if attempt:
                        time.sleep(IOS_SHUTDOWN_PROBE_INTERVAL_SECONDS)
                    try:
                        final_state = probe(
                            f"shutdown-state-{attempt + 1}",
                            allow_interrupt=True,
                        )
                    except NativeJobError as error:
                        final_state = None
                        if failure is None:
                            failure = str(error)
                    if final_state == "Shutdown":
                        safe_shutdown_proven = True
                        break
            else:
                safe_shutdown_proven = True
        else:
            final_state = preexisting_state
            safe_shutdown_proven = preexisting_state == "Shutdown"
        journal.update(
            {
                "final_state": final_state,
                "cleanup_requested": shutdown_attempted,
                "safe_shutdown_proven": safe_shutdown_proven,
                "cleanup_pending": bool(
                    journal["boot_issued"] and not safe_shutdown_proven
                ),
                "failure": failure,
            }
        )
        if journal["boot_issued"] and not safe_shutdown_proven:
            failure = failure or "IOS_SAFE_SHUTDOWN_NOT_PROVEN"
            journal["failure"] = failure
        write_journal("COMPLETE" if not failure else "FAILED")

    readiness_ok = readiness_proven
    cleanup_ok = safe_shutdown_proven
    if not cleanup_ok and journal.get("cleanup_pending"):
        failure = failure or "IOS_SAFE_SHUTDOWN_NOT_PROVEN"
    ui_oracle_ok = True
    xctest_oracle_ok = True
    if ui_mode:
        ui_smoke = journal["ui_smoke"]
        app_cleanup_ok = bool(
            ui_smoke["app_install_effect"] == "CONFIRMED"
            and ui_smoke["app_newly_installed"]
            and ui_smoke["app_uninstall_proven"]
            and not ui_smoke["app_cleanup_pending"]
        )
        ui_oracle_ok = bool(
            app_cleanup_ok
            and ui_smoke["launch_effect"] == "CONFIRMED"
            and ui_smoke["visible_marker_proven"]
            and ui_smoke["screenshot_proven"]
        )
        if not ui_oracle_ok and failure is None:
            failure = "IOS_UI_SMOKE_ORACLE_NOT_PROVEN"
            journal["failure"] = failure
            write_journal("FAILED")
    if xctest_mode:
        xctest = journal["xcuitest"]
        bundle_cleanup_ok = bool(
            xctest["fixture_uninstall_proven"]
            and xctest["runner_uninstall_proven"]
            and not xctest["fixture_cleanup_pending"]
            and not xctest["runner_cleanup_pending"]
        )
        xctest_oracle_ok = bool(
            bundle_cleanup_ok
            and xctest["xcodebuild_effect"] == "CONFIRMED"
            and xctest_oracles is not None
        )
        if not xctest_oracle_ok and failure is None:
            failure = "IOS_XCUITEST_ORACLE_NOT_PROVEN"
            journal["failure"] = failure
            write_journal("FAILED")
    oracle = {
        "name": (
            IOS_XCUITEST_ORACLE
            if xctest_mode
            else "ios_simulator_lifecycle"
            if not ui_mode
            else IOS_UI_SMOKE_ORACLE
        ),
        "status": (
            "PASS"
            if readiness_ok
            and cleanup_ok
            and ui_oracle_ok
            and xctest_oracle_ok
            and not output_limit_exceeded
            and failure is None
            else "FAIL"
        ),
        "target": dict(target),
        "preexisting_state": preexisting_state,
        "boot_effect": boot_effect,
        "readiness_proven": readiness_ok,
        "final_state": final_state,
        "cleanup_requested": shutdown_attempted,
        "safe_shutdown_proven": cleanup_ok,
        "cleanup_pending": bool(journal.get("cleanup_pending")),
        "authorization_phases": authorization_phases,
        "steps": steps,
        **({"error": failure} if failure else {}),
    }
    if ui_mode:
        oracle.update(
            {
                "ui_test_kind": "visible-callback-marker-plus-simctl-screenshot",
                "xctest": False,
                "ui_smoke": dict(ui_smoke),
                "app_newly_installed": ui_smoke["app_newly_installed"],
                "visible_marker_proven": ui_smoke["visible_marker_proven"],
                "screenshot_proven": ui_smoke["screenshot_proven"],
                "app_uninstall_proven": ui_smoke["app_uninstall_proven"],
                "app_cleanup_pending": ui_smoke["app_cleanup_pending"],
                "operation_protocol": IOS_UI_OPERATION_PROTOCOL,
            }
        )
    if xctest_mode:
        public_oracles = None
        if xctest_oracles is not None:
            public_oracles = {
                "result_bundle": dict(xctest_oracles["result_bundle"]),
                "test_case": dict(xctest_oracles["test_case"]),
                "screenshot": {
                    key: value
                    for key, value in xctest_oracles["screenshot"].items()
                    if key != "path"
                },
            }
        oracle.update(
            {
                "ui_test_kind": "pinned-xcuitest-fixture",
                "xctest": True,
                "xctest_fixture": {
                    "tree_sha256": xctest["tree_sha256"],
                    "manifest_sha256": xctest["file_manifest_sha256"],
                    "file_count": xctest["file_count"],
                    "case": xctest["case"],
                    "case_identifier": xctest["case_identifier"],
                    "target_udid": xctest["target_udid"],
                },
                "oracles": public_oracles,
                "fixture_uninstall_proven": xctest["fixture_uninstall_proven"],
                "runner_uninstall_proven": xctest["runner_uninstall_proven"],
                "bundle_cleanup_pending": bool(
                    xctest["fixture_cleanup_pending"]
                    or xctest["runner_cleanup_pending"]
                ),
            }
        )
    proof = {
        **journal,
        "oracle": oracle,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    proof_bytes = _json_bytes(proof)
    vm_job.write_at(private, IOS_LIFECYCLE_PROOF, proof_bytes, exclusive=True)
    artifact = {
        "name": IOS_LIFECYCLE_PROOF,
        "file": IOS_LIFECYCLE_PROOF,
        "bytes": len(proof_bytes),
        "sha256": hashlib.sha256(proof_bytes).hexdigest(),
    }
    result = {
        "returncode": 0 if oracle["status"] == "PASS" else 1,
        "stdout": bytes(stdout),
        "stderr": bytes(stderr),
        "timed_out": bool(failure) and any(
            step["timed_out"] for step in steps
        ),
        "output_limit_exceeded": output_limit_exceeded
        or (
            bool(failure)
            and any(step["output_limit_exceeded"] for step in steps)
        ),
        "duration_ms": int((time.monotonic() - started_monotonic) * 1000),
    }
    return result, oracle, artifact


def _safe_excerpt(payload: bytes, limit: int = 1200) -> str:
    text = payload.decode("utf-8", "replace").replace("\0", "")
    text = re.sub(
        r"(?i)\b(api[_-]?key|access[_-]?token|authorization|secret|token)\b"
        r"(\s*[:=]\s*|\s+)[^\s,;]+",
        r"\1\2[REDACTED]",
        text,
    )
    return text[:limit]


def _json_bytes(value: Any) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _canonical_sha256(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _public_parts(task: Any, job_id: str) -> tuple[str, str, str]:
    return ("native-job", f"attempt-{task.attempt}", _require_component(job_id, "job_id"))


def _private_parts(task: Any, job_id: str) -> tuple[str, ...]:
    return (
        "tasks",
        "runtime",
        "native-jobs",
        _require_component(task.task_id, "task_id"),
        f"attempt-{task.attempt}",
        _require_component(job_id, "job_id"),
    )


def _assert_public_output(task: Any, job_id: str) -> Path:
    path = Path(task.task_dir).joinpath(*_public_parts(task, job_id))
    outputs = [Path(item).resolve(strict=False) for item in task.output_dirs]
    candidate = path.resolve(strict=False)
    if not any(candidate.is_relative_to(output) for output in outputs):
        raise NativeJobError("native public job path is outside approved task output")
    return path


def _open_public(task: Any, job_id: str, *, create: bool):
    _assert_public_output(task, job_id)
    try:
        return vm_job.open_dir(
            Path(task.task_dir),
            _public_parts(task, job_id),
            create=create,
        )
    except vm_job.JobError as error:
        raise NativeJobError(str(error)) from error


def _public_directory_state(task: Any, job_id: str) -> str:
    _assert_public_output(task, job_id)
    current = Path(task.task_dir)
    for part in _public_parts(task, job_id):
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            return "missing"
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise NativeJobError("native public job path is not a regular directory")
    return "ready"


def _open_private(task: Any, job_id: str, *, create: bool):
    return vm_job.open_dir(Path(task.root), _private_parts(task, job_id), create=create)


@contextlib.contextmanager
def _private_lock(task: Any, job_id: str):
    with _open_private(task, job_id, create=True) as directory:
        fd = os.open(
            "job.lock",
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
            0o600,
            dir_fd=directory,
        )
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield directory
        finally:
            os.close(fd)


def _private_work_dir(task: Any, job_id: str) -> Path:
    parts = (*_private_parts(task, job_id), "work")
    with vm_job.open_dir(Path(task.root), parts, create=True):
        pass
    return Path(task.root).joinpath(*parts)


def _read_document_at(directory: int, name: str) -> dict[str, Any]:
    try:
        result = json.loads(vm_job.read_at(directory, name, limit=MAX_PUBLIC_REQUEST_BYTES))
    except FileNotFoundError:
        raise
    except (OSError, json.JSONDecodeError, vm_job.JobError) as error:
        raise NativeJobError(f"invalid native job document: {name}") from error
    if not isinstance(result, dict):
        raise NativeJobError(f"native job document must be an object: {name}")
    return result


def _write_json_at(directory: int, name: str, value: Any, *, exclusive: bool) -> None:
    try:
        vm_job.write_at(directory, name, _json_bytes(value), exclusive=exclusive)
    except (OSError, vm_job.JobError) as error:
        raise NativeJobError(f"unable to write native job document: {name}") from error


def _job_scope(
    task: Any,
    packet_sha256: str,
    job_id: str,
    reservation_id: str,
    admission_sha256: str,
    binding_sha256: str,
) -> dict[str, Any]:
    return {
        "task_id": task.task_id,
        "project_id": task.project_id,
        "attempt": task.attempt,
        "job_id": job_id,
        "packet_sha256": packet_sha256,
        "reservation_id": reservation_id,
        "admission_sha256": admission_sha256,
        "boss_binding_sha256": binding_sha256,
    }


def _job_receipt(
    *,
    scope: Mapping[str, Any],
    grant_sha256: str,
    request_sha256: str,
    manifests: list[dict[str, Any]],
    tests: list[dict[str, Any]],
    started_at: str,
    finished_at: str,
    error: str | None = None,
) -> dict[str, Any]:
    if error:
        status = "BLOCKED"
    elif tests and all(item.get("status") == "PASS" for item in tests):
        status = "PASS"
    else:
        status = "FAIL"
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "devroom-native-job-receipt",
        "protocol": PROTOCOL,
        "status": status,
        "scope": dict(scope),
        "grant_sha256": grant_sha256,
        "request_sha256": request_sha256,
        "manifest_sha256": _canonical_sha256(manifests),
        "manifests": manifests,
        "started_at": started_at,
        "finished_at": finished_at,
        "tests": tests,
        **({"error": error} if error else {}),
    }


def _blocked_job_receipt(
    scope: Mapping[str, Any],
    manifests: list[dict[str, Any]],
    error: str,
    *,
    grant_sha256: str = "",
    request_sha256: str = "",
) -> dict[str, Any]:
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return _job_receipt(
        scope=scope,
        grant_sha256=grant_sha256,
        request_sha256=request_sha256,
        manifests=manifests,
        tests=[],
        started_at=now,
        finished_at=now,
        error=error,
    )


def _publish_receipt(task: Any, job_id: str, receipt: Mapping[str, Any]) -> None:
    with _open_public(task, job_id, create=True) as public:
        _write_json_at(public, RECEIPT_NAME, receipt, exclusive=False)


def _receipt_log_integrity(
    private: int,
    receipt: Mapping[str, Any],
) -> None:
    tests = receipt.get("tests")
    if not isinstance(tests, list):
        raise NativeJobError("native receipt tests are invalid")
    for test in tests:
        logs = test.get("logs")
        if not isinstance(logs, dict):
            raise NativeJobError("native receipt test logs are invalid")
        for name in ("stdout", "stderr"):
            item = logs.get(name)
            if not isinstance(item, dict) or not isinstance(item.get("file"), str):
                raise NativeJobError("native receipt log metadata is invalid")
            payload = vm_job.read_at(private, item["file"], limit=16 * 1024 * 1024)
            if (
                len(payload) != item.get("bytes")
                or hashlib.sha256(payload).hexdigest() != item.get("sha256")
            ):
                raise NativeJobError("native receipt private log integrity failed")
        artifact = test.get("artifact")
        if artifact is not None:
            if (
                not isinstance(artifact, dict)
                or not isinstance(artifact.get("file"), str)
            ):
                raise NativeJobError("native receipt artifact metadata is invalid")
            payload = vm_job.read_at(
                private,
                artifact["file"],
                limit=4 * 1024 * 1024,
            )
            if (
                len(payload) != artifact.get("bytes")
                or hashlib.sha256(payload).hexdigest() != artifact.get("sha256")
            ):
                raise NativeJobError("native receipt private artifact integrity failed")
        oracle = test.get("oracle")
        ui_smoke = oracle.get("ui_smoke") if isinstance(oracle, Mapping) else None
        if isinstance(ui_smoke, Mapping) and ui_smoke.get("screenshot_proven") is True:
            screenshot = ui_smoke.get("screenshot")
            if not isinstance(screenshot, Mapping):
                raise NativeJobError("native receipt UI screenshot metadata is invalid")
            payload = vm_job.read_at(
                private,
                IOS_UI_SCREENSHOT_NAME,
                limit=IOS_UI_MAX_SCREENSHOT_BYTES,
            )
            if (
                len(payload) != screenshot.get("bytes")
                or hashlib.sha256(payload).hexdigest() != screenshot.get("sha256")
            ):
                raise NativeJobError(
                    "native receipt UI screenshot integrity failed"
                )
        separate_oracles = (
            oracle.get("oracles") if isinstance(oracle, Mapping) else None
        )
        if isinstance(separate_oracles, Mapping):
            screenshot = separate_oracles.get("screenshot")
            if (
                not isinstance(screenshot, Mapping)
                or not isinstance(screenshot.get("file"), str)
            ):
                raise NativeJobError("native receipt XCUITest screenshot is invalid")
            payload = vm_job.read_at(
                private,
                screenshot["file"],
                limit=IOS_UI_MAX_SCREENSHOT_BYTES,
            )
            if (
                len(payload) != screenshot.get("bytes")
                or hashlib.sha256(payload).hexdigest()
                != screenshot.get("sha256")
            ):
                raise NativeJobError(
                    "native receipt XCUITest screenshot integrity failed"
                )


def _verify_terminal_scope(
    receipt: Mapping[str, Any],
    expected_scope: Mapping[str, Any],
) -> None:
    if receipt.get("scope") != expected_scope:
        raise NativeJobError(
            "terminal native receipt scope does not match the fresh authorization"
        )


def _optional_document_at(directory: int, name: str) -> dict[str, Any] | None:
    try:
        return _read_document_at(directory, name)
    except FileNotFoundError:
        return None


def _native_attempt_task(task: Any, reservation_attempt: Any) -> Any:
    if type(reservation_attempt) is not int or reservation_attempt < 1:
        raise NativeJobError("reservation attempt is invalid")
    if reservation_attempt == task.attempt:
        return task
    with vm_job.open_dir(
        Path(task.task_dir),
        ("attempts", str(reservation_attempt)),
    ) as archive:
        data = _read_document_at(archive, "task.json")
    if (
        data.get("task_id") != task.task_id
        or data.get("project_id") != task.project_id
        or data.get("attempt") != reservation_attempt
    ):
        raise NativeJobError("archived native attempt identity does not match")
    values = {
        name: getattr(task, name)
        for name in (
            "root",
            "task_id",
            "project_id",
            "attempt",
            "cwd",
            "task_dir",
            "output_dirs",
            "dependencies",
        )
        if hasattr(task, name)
    }
    values.update(
        {
            "data": data,
            "project_id": data["project_id"],
            "attempt": reservation_attempt,
        }
    )
    return SimpleNamespace(**values)


def _native_job_id_for_release(task: Any) -> tuple[str, str]:
    raw = task.data.get("native_job")
    if not isinstance(raw, Mapping):
        raise NativeJobError("native job manifest is unavailable for release")
    job_id = _require_component(raw.get("job_id"), "native_job.job_id")
    if "recipe" in raw:
        recipes = [raw.get("recipe")]
    else:
        tests = raw.get("tests")
        recipes = [
            item.get("recipe")
            for item in tests
            if isinstance(item, Mapping)
        ] if isinstance(tests, list) else []
    lifecycle_recipes = set(IOS_NATIVE_LIFECYCLE_RECIPES)
    matches = [
        recipe_id
        for recipe_id in lifecycle_recipes
        if recipes.count(recipe_id) == 1
    ]
    if len(matches) != 1 or len(
        [item for item in recipes if item in lifecycle_recipes]
    ) != 1:
        raise NativeJobError("native job does not contain exactly one simulator route")
    return job_id, matches[0]


def _validate_ios_grant_manifest(
    grant: Mapping[str, Any],
    expected_scope: Mapping[str, Any],
    work_dir: Path,
    recipe_id: str,
) -> None:
    if (
        grant.get("schema_version") != SCHEMA_VERSION
        or grant.get("kind") != "devroom-native-job-grant"
        or grant.get("protocol") != PROTOCOL
        or grant.get("scope") != expected_scope
        or not isinstance(grant.get("manifests"), list)
    ):
        raise NativeJobError("private native grant scope is invalid")
    matches = [
        manifest
        for manifest in grant["manifests"]
        if isinstance(manifest, Mapping)
        and manifest.get("recipe") == recipe_id
    ]
    if len(matches) != 1:
        raise NativeJobError("private native grant simulator manifest is invalid")
    manifest = matches[0]
    expected = {
        "test_id": manifest.get("test_id"),
        **_manifest(RECIPES[recipe_id], work_dir),
    }
    if manifest == expected:
        return
    if recipe_id in mobile_fixture.IOS_XCUITEST_RECIPES:
        # An earlier journal format omitted the two installed-app probes.
        commands = {
            key: value for key, value in expected["lifecycle_commands"].items()
            if key not in {"installed_apps", "installed_apps_plist"}
        }
        if manifest == {**expected, "lifecycle_commands": commands}:
            return
    raise NativeJobError("private native grant target identity changed")


def _validate_ios_lifecycle_document(
    document: Mapping[str, Any],
    expected_scope: Mapping[str, Any],
    *,
    kind: str,
    target: Mapping[str, Any],
) -> None:
    if (
        document.get("kind") != kind
        or document.get("scope") != expected_scope
        or document.get("target") != target
    ):
        raise NativeJobError("private simulator lifecycle scope is invalid")


def _ios_release_observed_state(
    expected_target: Mapping[str, Any],
    work_dir: Path,
    recipe_id: str,
) -> str:
    xcode = _xcode_identity(work_dir)
    simctl = _tool_signature(_xcode_path("simctl", work_dir, xcode))
    if _ios_simulator_target(recipe_id, xcode, simctl) != expected_target:
        raise NativeJobError("simulator release identity changed")
    command = _ios_lifecycle_commands(
        simctl["path"],
        _ios_target_profile(recipe_id),
    )["probe"]
    result = _capture_process(
        tuple(command),
        work_dir=work_dir,
        timeout_seconds=20,
        output_cap_bytes=512 * 1024,
        environment=_ios_simulator_environment(work_dir, xcode),
        popen_factory=subprocess.Popen,
    )
    if _ios_process_failure(result) is not None:
        raise NativeJobError("simulator release state probe failed")
    return _ios_target_state(
        bytes(result["stdout"]),
        _ios_target_profile(recipe_id),
    )


def _ios_release_basis(
    *,
    private: int,
    expected_scope: Mapping[str, Any],
    work_dir: Path,
    recipe_id: str,
    target: Mapping[str, Any],
) -> str:
    grant = _optional_document_at(private, GRANT_PRIVATE)
    request = _optional_document_at(private, REQUEST_PRIVATE)
    execution = _optional_document_at(private, EXECUTION_PRIVATE)
    terminal = _optional_document_at(private, TERMINAL_PRIVATE)
    journal = _optional_document_at(private, IOS_LIFECYCLE_JOURNAL)
    proof = _optional_document_at(private, IOS_LIFECYCLE_PROOF)

    grant_bytes = None
    if grant is not None:
        _validate_ios_grant_manifest(
            grant,
            expected_scope,
            work_dir,
            recipe_id,
        )
        grant_bytes = _json_bytes(grant)
    if request is not None:
        if grant_bytes is None or _json_bytes(request) != grant_bytes:
            raise NativeJobError("private native request does not match its grant")
    if execution is not None:
        if (
            request is None
            or execution.get("scope") != expected_scope
            or execution.get("request_sha256")
            != hashlib.sha256(_json_bytes(request)).hexdigest()
        ):
            raise NativeJobError("private native execution scope is invalid")
    if terminal is not None:
        _verify_terminal_scope(terminal, expected_scope)
        _receipt_log_integrity(private, terminal)
    if journal is not None:
        _validate_ios_lifecycle_document(
            journal,
            expected_scope,
            kind="devroom-native-ios-lifecycle-journal",
            target=target,
        )
    if proof is not None:
        _validate_ios_lifecycle_document(
            proof,
            expected_scope,
            kind="devroom-native-ios-lifecycle-journal",
            target=target,
        )
    if journal is not None:
        if journal.get("recipe") != recipe_id:
            raise NativeJobError("simulator journal recipe does not match admission")
        if recipe_id == IOS_UI_SMOKE_RECIPE:
            ui_smoke = journal.get("ui_smoke")
            if not isinstance(ui_smoke, Mapping):
                raise NativeJobError("simulator UI smoke journal is missing")
            expected_contract = _ios_ui_sample_contract(work_dir)
            if any(
                ui_smoke.get(key) != value
                for key, value in expected_contract.items()
            ):
                raise NativeJobError("simulator UI smoke journal contract changed")
            if ui_smoke.get("app_cleanup_pending") is True:
                raise NativeJobError("simulator UI sample cleanup is pending")
            if ui_smoke.get("app_install_issued") is True:
                if (
                    ui_smoke.get("app_install_effect")
                    in {"CONFIRMED", "UNKNOWN", "CLEANED_UNKNOWN_EFFECT"}
                    and (
                        ui_smoke.get("app_newly_installed") is not True
                        or ui_smoke.get("app_uninstall_proven") is not True
                    )
                ):
                    raise NativeJobError(
                        "simulator UI sample uninstall is not proven"
                    )
                if ui_smoke.get("app_install_effect") not in {
                    "CONFIRMED",
                    "NONE",
                    "UNKNOWN",
                    "CLEANED_UNKNOWN_EFFECT",
                }:
                    raise NativeJobError(
                        "simulator UI sample install effect is invalid"
                    )
            elif (
                ui_smoke.get("app_newly_installed") is True
                or ui_smoke.get("app_uninstall_issued") is True
            ):
                raise NativeJobError(
                    "simulator UI sample cleanup has no install basis"
                )
        elif "ui_smoke" in journal:
            raise NativeJobError("legacy simulator journal contains UI smoke state")
        if recipe_id in mobile_fixture.IOS_XCUITEST_RECIPES:
            xctest = journal.get("xcuitest")
            expected_contract = _manifest(
                RECIPES[recipe_id],
                work_dir,
            )["xctest_fixture"]
            if (
                not isinstance(xctest, Mapping)
                or any(
                    xctest.get(key) != value
                    for key, value in expected_contract.items()
                    if key != "result_bundle"
                )
            ):
                raise NativeJobError("XCUITest journal fixture contract changed")
            bundle_path = expected_contract["result_bundle"]
            recorded_bundle = xctest.get("result_bundle")
            if recorded_bundle != bundle_path:
                # The initial pilot used this key for the observed result bundle.
                # The private grant still pins the path used for that attempt.
                if (
                    not isinstance(recorded_bundle, Mapping)
                    or recorded_bundle.get("kind") != "directory"
                    or recorded_bundle.get("name") != Path(bundle_path).name
                ):
                    raise NativeJobError("XCUITest result bundle identity changed")
            if xctest.get("xcodebuild_issued") is True:
                if (
                    xctest.get("fixture_bundle_preflight") != "ABSENT"
                    or xctest.get("runner_bundle_preflight") != "ABSENT"
                    or xctest.get("fixture_uninstall_proven") is not True
                    or xctest.get("runner_uninstall_proven") is not True
                    or xctest.get("fixture_cleanup_pending") is not False
                    or xctest.get("runner_cleanup_pending") is not False
                ):
                    raise NativeJobError("XCUITest bundle cleanup is not proven")
            elif (
                xctest.get("fixture_cleanup_pending") is True
                or xctest.get("runner_cleanup_pending") is True
                or xctest.get("fixture_uninstall_proven") is True
                or xctest.get("runner_uninstall_proven") is True
            ):
                raise NativeJobError("XCUITest cleanup has no execution basis")
            if terminal is not None and terminal.get("status") == "PASS":
                tests = terminal.get("tests")
                oracle = (
                    tests[0].get("oracle")
                    if isinstance(tests, list)
                    and len(tests) == 1
                    and isinstance(tests[0], Mapping)
                    else None
                )
                separate = (
                    oracle.get("oracles")
                    if isinstance(oracle, Mapping)
                    else None
                )
                if (
                    xctest.get("xcodebuild_effect") != "CONFIRMED"
                    or not isinstance(separate, Mapping)
                    or any(
                        not isinstance(separate.get(name), Mapping)
                        or separate[name].get("status") != "PASS"
                        for name in (
                            "result_bundle",
                            "test_case",
                            "screenshot",
                        )
                    )
                ):
                    raise NativeJobError("XCUITest success oracles are incomplete")
        elif "xcuitest" in journal:
            raise NativeJobError("legacy simulator journal contains XCUITest state")
    if terminal is not None and terminal.get("status") == "PASS" and journal is None:
        raise NativeJobError("successful receipt has no durable power journal")

    if journal is None:
        if execution is not None:
            raise NativeJobError("execution exists without a durable power journal")
        return "FENCED_UNEXECUTED"

    steps = journal.get("steps")
    if not isinstance(steps, list) or any(
        not isinstance(step, Mapping) for step in steps
    ):
        raise NativeJobError("simulator lifecycle journal steps are invalid")
    boot_steps = [step for step in steps if step.get("name") == "boot"]
    shutdown_steps = [step for step in steps if step.get("name") == "shutdown"]
    if journal.get("boot_issued") is False:
        if (
            boot_steps
            or shutdown_steps
            or journal.get("cleanup_pending") is True
        ):
            raise NativeJobError("NO_POWER journal contains a power action")
        return "NO_POWER_PROVEN"
    if journal.get("boot_issued") is not True:
        raise NativeJobError("simulator boot intent is unknown")
    if (
        journal.get("boot_effect") != "CONFIRMED"
        or journal.get("safe_shutdown_proven") is not True
        or journal.get("cleanup_pending") is not False
        or journal.get("final_state") != "Shutdown"
        or len(boot_steps) != 1
        or len(shutdown_steps) != 1
    ):
        raise NativeJobError("simulator power cleanup is not proven")
    return "CLEAN_SHUTDOWN_PROVEN"


def native_job_release_allowed(
    task: Any,
    reservation_id: str,
    reservation_attempt: Any,
) -> bool:
    """Fence a native attempt under its authoritative private latch for release."""

    try:
        attempt_task = _native_attempt_task(task, reservation_attempt)
        job_id, recipe_id = _native_job_id_for_release(attempt_task)
        with _private_lock(attempt_task, job_id) as private:
            packet_digest = _packet_sha256(attempt_task.data)
            reservation = _launched_reservation(attempt_task, packet_digest)
            expected_scope = _job_scope(
                attempt_task,
                packet_digest,
                job_id,
                reservation_id,
                _canonical_sha256(reservation),
                _binding_digest(_current_boss_binding(attempt_task)),
            )
            _assert_ios_simulator_gate(
                attempt_task,
                job_id,
                expected_scope,
                recipe_id,
            )
            if (
                reservation.get("reservation_id") != reservation_id
                or reservation.get("attempt") != reservation_attempt
            ):
                return False
            work_dir = _private_work_dir(attempt_task, job_id)
            target = _current_ios_target(recipe_id, work_dir)
            basis = _ios_release_basis(
                target=target,
                private=private,
                expected_scope=expected_scope,
                work_dir=work_dir,
                recipe_id=recipe_id,
            )
            observed_state = _ios_release_observed_state(
                target,
                work_dir,
                recipe_id,
            )
            xctest_mode = recipe_id in IOS_XCUITEST_LIFECYCLE_RECIPES
            if not _ios_release_state_allowed(
                basis, observed_state, require_unexecuted_shutdown=xctest_mode
            ):
                return False
            _assert_ios_simulator_gate(
                attempt_task,
                job_id,
                expected_scope,
                recipe_id,
            )
            fence = _optional_document_at(private, IOS_RELEASE_FENCE)
            if fence is None:
                fence = {
                    "schema_version": SCHEMA_VERSION,
                    "kind": "devroom-native-ios-release-fence",
                    "scope": expected_scope,
                    "task_id": attempt_task.task_id,
                    "project_id": attempt_task.project_id,
                    "job_id": job_id,
                    "reservation_id": reservation_id,
                    "reservation_attempt": reservation_attempt,
                    "basis": basis,
                    "observed_state": observed_state,
                    "created_at": time.strftime(
                        "%Y-%m-%dT%H:%M:%SZ",
                        time.gmtime(),
                    ),
                }
                try:
                    vm_job.write_at(
                        private,
                        IOS_RELEASE_FENCE,
                        _json_bytes(fence),
                        exclusive=True,
                    )
                except FileExistsError:
                    fence = _read_document_at(private, IOS_RELEASE_FENCE)
            if (
                fence.get("kind") != "devroom-native-ios-release-fence"
                or fence.get("scope") != expected_scope
                or fence.get("reservation_id") != reservation_id
                or fence.get("reservation_attempt") != reservation_attempt
                or fence.get("basis") != basis
            ):
                return False
            if xctest_mode:
                observed_after_fence = _ios_release_observed_state(
                    target,
                    work_dir,
                    recipe_id,
                )
                if observed_after_fence != observed_state:
                    return False
            return True
    except (
        OSError,
        TypeError,
        ValueError,
        KeyError,
        AttributeError,
        vm_job.JobError,
        admission.AdmissionError,
        NativeJobError,
    ):
        return False


def _ios_release_state_allowed(
    basis: str, observed_state: str, *, require_unexecuted_shutdown: bool = True
) -> bool:
    if basis == "CLEAN_SHUTDOWN_PROVEN":
        return observed_state == "Shutdown"
    if basis == "FENCED_UNEXECUTED":
        if require_unexecuted_shutdown:
            return observed_state == "Shutdown"
        return observed_state in {"Shutdown", "Booted"}
    if basis == "NO_POWER_PROVEN":
        return observed_state in {"Shutdown", "Booted"}
    return False


def verify_public_receipt(task: Any, job_id: str) -> dict[str, Any]:
    with _private_lock(task, job_id) as private:
        terminal = _read_document_at(private, TERMINAL_PRIVATE)
        with _open_public(task, job_id, create=False) as public:
            published = _read_document_at(public, RECEIPT_NAME)
        if _canonical_sha256(terminal) != _canonical_sha256(published):
            raise NativeJobError("public native receipt does not match private journal")
        if terminal.get("scope", {}).get("task_id") != task.task_id:
            raise NativeJobError("native receipt tenant mismatch")
        _receipt_log_integrity(private, terminal)
        return terminal


def _terminal_receipt(
    *,
    scope: Mapping[str, Any],
    request_sha256: str,
    manifest: Mapping[str, Any],
    result: Mapping[str, Any],
    oracle: Mapping[str, Any],
    artifact: Mapping[str, Any] | None,
    started_at: str,
    finished_at: str,
) -> dict[str, Any]:
    returncode = result.get("returncode")
    signal_name = None
    exit_code = None
    if isinstance(returncode, int):
        if returncode < 0:
            try:
                signal_name = signal.Signals(-returncode).name
            except ValueError:
                signal_name = str(-returncode)
        else:
            exit_code = returncode
    status = (
        "PASS"
        if (
            exit_code == 0
            and signal_name is None
            and result.get("timed_out") is not True
            and result.get("output_limit_exceeded") is not True
            and oracle.get("status") == "PASS"
        )
        else "FAIL"
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "devroom-native-job-receipt",
        "protocol": PROTOCOL,
        "scope": dict(scope),
        "request_sha256": request_sha256,
        "manifest": dict(manifest),
        "status": status,
        "started_at": started_at,
        "finished_at": finished_at,
        "duration_ms": result.get("duration_ms"),
        "exit_code": exit_code,
        "signal": signal_name,
        "timed_out": bool(result.get("timed_out")),
        "output_limit_exceeded": bool(result.get("output_limit_exceeded")),
        "oracle": dict(oracle),
        "logs": {},
        "artifact": dict(artifact) if artifact else None,
    }


def _execute_manifests(
    *,
    task: Any,
    job_id: str,
    scope: Mapping[str, Any],
    specifications: list[dict[str, Any]],
    manifests: list[dict[str, Any]],
    recipes: Mapping[str, Recipe],
    private: int,
    work_dir: Path,
    request_sha256: str,
    popen_factory: Callable[..., subprocess.Popen[bytes]],
    authorize_gate: Callable[[str], None],
) -> list[dict[str, Any]]:
    tests: list[dict[str, Any]] = []
    for index, (specification, manifest) in enumerate(
        zip(specifications, manifests, strict=True),
        start=1,
    ):
        recipe = recipes[specification["recipe"]]
        stdout_name = f"test-{index}.stdout.log"
        stderr_name = f"test-{index}.stderr.log"
        fixture_artifact = None
        lifecycle_artifact = None
        started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        try:
            _verify_manifests(
                specifications,
                manifests,
                recipes,
                work_dir,
            )
            stdin_payload = b""
            fixture_path = None
            if recipe.fixture_name is not None:
                fixture_name = f"test-{index}-{recipe.fixture_name}"
                fixture_path = work_dir / fixture_name
                vm_job.write_at(private, fixture_name, recipe.fixture_bytes)
                with vm_job.open_dir(
                    Path(task.root),
                    (*_private_parts(task, job_id), "work"),
                    create=True,
                ) as work_fd:
                    vm_job.write_at(work_fd, fixture_name, recipe.fixture_bytes)
                fixture_artifact = {
                    "name": recipe.fixture_name,
                    "file": fixture_name,
                    "bytes": len(recipe.fixture_bytes),
                    "sha256": hashlib.sha256(recipe.fixture_bytes).hexdigest(),
                }
            if recipe.oracle in {
                "ios_simulator_lifecycle",
                IOS_UI_SMOKE_ORACLE,
                IOS_XCUITEST_ORACLE,
            }:
                result, oracle, lifecycle_artifact = (
                    _execute_ios_simulator_lifecycle(
                        task=task,
                        job_id=job_id,
                        scope=scope,
                        recipe=recipe,
                        manifest=manifest,
                        fixture_path=fixture_path,
                        private=private,
                        work_dir=work_dir,
                        popen_factory=popen_factory,
                        authorize_gate=authorize_gate,
                    )
                )
            elif recipe.oracle == "sourcekit_lsp_jsonrpc_fixture":
                assert fixture_path is not None
                result = _run_lsp_process(
                    tuple(manifest["command_argv"]),
                    recipe=recipe,
                    work_dir=work_dir,
                    fixture_uri=fixture_path.resolve().as_uri(),
                    fixture_text=recipe.fixture_bytes.decode("utf-8"),
                )
            else:
                result = _capture_process(
                    tuple(manifest["command_argv"]),
                    work_dir=work_dir,
                    timeout_seconds=recipe.timeout_seconds,
                    output_cap_bytes=recipe.output_cap_bytes,
                    stdin_payload=stdin_payload,
                    popen_factory=popen_factory,
                )
            if recipe.oracle not in {
                "ios_simulator_lifecycle",
                IOS_UI_SMOKE_ORACLE,
                IOS_XCUITEST_ORACLE,
            }:
                oracle = _oracle(recipe, result, fixture_path=fixture_path)
            stdout = bytes(result["stdout"])
            stderr = bytes(result["stderr"])
            vm_job.write_at(private, stdout_name, stdout)
            vm_job.write_at(private, stderr_name, stderr)
            terminal = _terminal_receipt(
                scope=scope,
                request_sha256=request_sha256,
                manifest=manifest,
                result=result,
                oracle=oracle,
                artifact=lifecycle_artifact or fixture_artifact,
                started_at=started_at,
                finished_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            )
            test = {
                key: terminal[key]
                for key in (
                    "status",
                    "started_at",
                    "finished_at",
                    "duration_ms",
                    "exit_code",
                    "signal",
                    "timed_out",
                    "output_limit_exceeded",
                    "oracle",
                    "artifact",
                )
            }
        except (
            KeyError,
            OSError,
            TypeError,
            ValueError,
            subprocess.SubprocessError,
            vm_job.JobError,
            NativeJobError,
        ) as error:
            vm_job.write_at(private, stdout_name, b"")
            vm_job.write_at(private, stderr_name, b"")
            test = {
                "status": "FAIL",
                "started_at": started_at,
                "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "duration_ms": None,
                "exit_code": None,
                "signal": None,
                "timed_out": False,
                "output_limit_exceeded": False,
                "oracle": {"name": recipe.oracle, "status": "NOT_RUN"},
                "artifact": lifecycle_artifact or fixture_artifact,
                "error": f"{type(error).__name__}: {str(error)[:400]}",
            }
            stdout = b""
            stderr = b""
        test.update(
            {
                "test_id": manifest["test_id"],
                "recipe": recipe.recipe_id,
                "manifest": manifest,
                "logs": {
                    "stdout": {
                        "file": stdout_name,
                        "bytes": len(stdout),
                        "sha256": hashlib.sha256(stdout).hexdigest(),
                        "excerpt": _safe_excerpt(stdout),
                    },
                    "stderr": {
                        "file": stderr_name,
                        "bytes": len(stderr),
                        "sha256": hashlib.sha256(stderr).hexdigest(),
                        "excerpt": _safe_excerpt(stderr),
                    },
                },
                "log_authority": "private-controller",
            }
        )
        tests.append(test)
    return tests


def _store_terminal_receipt(
    task: Any,
    job_id: str,
    private: int,
    receipt: dict[str, Any],
    expected_scope: Mapping[str, Any],
) -> dict[str, Any]:
    _verify_terminal_scope(receipt, expected_scope)
    try:
        vm_job.write_at(
            private,
            TERMINAL_PRIVATE,
            _json_bytes(receipt),
            exclusive=True,
        )
    except FileExistsError:
        existing = _read_document_at(private, TERMINAL_PRIVATE)
        _verify_terminal_scope(existing, expected_scope)
        _receipt_log_integrity(private, existing)
        _publish_receipt(task, job_id, existing)
        return existing
    _publish_receipt(task, job_id, receipt)
    return receipt


def _request_bytes_are_grant(
    public: int,
    grant_bytes: bytes,
) -> bytes:
    request_bytes = vm_job.read_at(
        public,
        REQUEST_NAME,
        limit=MAX_PUBLIC_REQUEST_BYTES,
    )
    if request_bytes != grant_bytes:
        raise NativeJobError("native request does not exactly match the controller grant")
    return request_bytes


def serve_job(
    task: Any,
    job_id: str,
    *,
    exchange_timeout: float = EXCHANGE_WAIT_SECONDS,
    poll_seconds: float = 0.25,
) -> dict[str, Any]:
    """Controller-owned one-job request/serve exchange."""

    registry = RECIPES
    _raw, specifications = _packet_specs(task, job_id, registry)
    active_binding = _current_boss_binding(task)
    if (
        active_binding.get("project_id") != task.project_id
        or active_binding.get("status") != "ACTIVE"
        or active_binding.get("checkpoint") != task.data.get("project_checkpoint")
    ):
        raise NativeJobError("BOSS project binding does not authorize this job")
    packet_digest = _packet_sha256(task.data)
    reservation = _launched_reservation(task, packet_digest)
    binding_sha256 = _binding_digest(active_binding)
    admission_sha256 = _canonical_sha256(reservation)
    scope = _job_scope(
        task,
        packet_digest,
        job_id,
        reservation["reservation_id"],
        admission_sha256,
        binding_sha256,
    )
    ios_lifecycle_recipes = [
        item["recipe"]
        for item in specifications
        if registry[item["recipe"]].oracle
        in {
            "ios_simulator_lifecycle",
            IOS_UI_SMOKE_ORACLE,
            IOS_XCUITEST_ORACLE,
        }
    ]
    if len(ios_lifecycle_recipes) > 1:
        raise NativeJobError("native job may contain only one simulator lifecycle recipe")
    ios_recipe_id = ios_lifecycle_recipes[0] if ios_lifecycle_recipes else None
    if ios_recipe_id is not None:
        _assert_ios_simulator_gate(task, job_id, scope, ios_recipe_id)

    grant_bytes: bytes
    manifests: list[dict[str, Any]]
    with _private_lock(task, job_id) as private:
        try:
            existing_terminal = _read_document_at(private, TERMINAL_PRIVATE)
        except FileNotFoundError:
            existing_terminal = None
        if existing_terminal is not None:
            _verify_terminal_scope(existing_terminal, scope)
            _receipt_log_integrity(private, existing_terminal)
            _publish_receipt(task, job_id, existing_terminal)
            return existing_terminal
        if _optional_document_at(private, IOS_RELEASE_FENCE) is not None:
            blocked = _blocked_job_receipt(
                scope,
                [],
                "NATIVE_RELEASE_FENCED",
            )
            return _store_terminal_receipt(task, job_id, private, blocked, scope)
        try:
            existing_grant = vm_job.read_at(
                private,
                GRANT_PRIVATE,
                limit=MAX_PUBLIC_REQUEST_BYTES,
            )
        except FileNotFoundError:
            existing_grant = None
        work_dir = _private_work_dir(task, job_id)
        if existing_grant is None:
            for protected in (REQUEST_PRIVATE, EXECUTION_PRIVATE, JOURNAL_PRIVATE):
                try:
                    vm_job.read_at(private, protected)
                except FileNotFoundError:
                    continue
                blocked = _blocked_job_receipt(
                    scope,
                    [],
                    "INCOMPLETE_PREVIOUS_NATIVE_EXCHANGE",
                )
                return _store_terminal_receipt(task, job_id, private, blocked, scope)
            manifests = _build_manifests(specifications, registry, work_dir)
            grant = {
                "schema_version": SCHEMA_VERSION,
                "kind": "devroom-native-job-grant",
                "protocol": PROTOCOL,
                "scope": scope,
                "nonce": secrets.token_hex(32),
                "manifests": manifests,
            }
            grant_bytes = _json_bytes(grant)
            vm_job.write_at(
                private,
                JOURNAL_PRIVATE,
                _json_bytes(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "kind": "devroom-native-job-journal",
                        "phase": "GRANTED",
                        "scope": scope,
                        "grant_sha256": hashlib.sha256(grant_bytes).hexdigest(),
                        "manifests": manifests,
                    }
                ),
                exclusive=True,
            )
            vm_job.write_at(private, GRANT_PRIVATE, grant_bytes, exclusive=True)
        else:
            grant_bytes = existing_grant
            grant = _read_document_at(private, GRANT_PRIVATE)
            manifests = grant.get("manifests")
            if (
                not isinstance(manifests, list)
                or grant.get("scope") != scope
                or grant.get("protocol") != PROTOCOL
            ):
                blocked = _blocked_job_receipt(
                    scope,
                    manifests if isinstance(manifests, list) else [],
                    "GRANT_REPLAY_MISMATCH",
                )
                return _store_terminal_receipt(task, job_id, private, blocked, scope)
            _verify_manifests(specifications, manifests, registry, work_dir)

    with _open_public(task, job_id, create=True) as public:
        try:
            published_grant = vm_job.read_at(
                public,
                GRANT_NAME,
                limit=MAX_PUBLIC_REQUEST_BYTES,
            )
        except FileNotFoundError:
            vm_job.write_at(public, GRANT_NAME, grant_bytes, exclusive=True)
        else:
            if published_grant != grant_bytes:
                with _private_lock(task, job_id) as private:
                    blocked = _blocked_job_receipt(
                        scope,
                        manifests,
                        "PUBLIC_GRANT_REPLAY_MISMATCH",
                        grant_sha256=hashlib.sha256(grant_bytes).hexdigest(),
                    )
                    return _store_terminal_receipt(task, job_id, private, blocked, scope)

    deadline = time.monotonic() + max(0.1, float(exchange_timeout))
    request_bytes: bytes | None = None
    with _open_public(task, job_id, create=False) as public:
        while time.monotonic() < deadline:
            try:
                request_bytes = _request_bytes_are_grant(public, grant_bytes)
                break
            except FileNotFoundError:
                time.sleep(max(0.01, float(poll_seconds)))
            except vm_job.JobError as error:
                with _private_lock(task, job_id) as private:
                    blocked = _blocked_job_receipt(
                        scope,
                        manifests,
                        f"INVALID_PUBLIC_REQUEST: {str(error)[:300]}",
                        grant_sha256=hashlib.sha256(grant_bytes).hexdigest(),
                    )
                    return _store_terminal_receipt(task, job_id, private, blocked, scope)
            except NativeJobError as error:
                with _private_lock(task, job_id) as private:
                    blocked = _blocked_job_receipt(
                        scope,
                        manifests,
                        str(error),
                        grant_sha256=hashlib.sha256(grant_bytes).hexdigest(),
                    )
                    return _store_terminal_receipt(task, job_id, private, blocked, scope)
    if request_bytes is None:
        with _private_lock(task, job_id) as private:
            blocked = _blocked_job_receipt(
                scope,
                manifests,
                "NATIVE_REQUEST_TIMEOUT",
                grant_sha256=hashlib.sha256(grant_bytes).hexdigest(),
            )
            return _store_terminal_receipt(task, job_id, private, blocked, scope)

    with _private_lock(task, job_id) as private:
        try:
            existing_terminal = _read_document_at(private, TERMINAL_PRIVATE)
        except FileNotFoundError:
            existing_terminal = None
        if existing_terminal is not None:
            _verify_terminal_scope(existing_terminal, scope)
            _receipt_log_integrity(private, existing_terminal)
            _publish_receipt(task, job_id, existing_terminal)
            return existing_terminal
        if _optional_document_at(private, IOS_RELEASE_FENCE) is not None:
            blocked = _blocked_job_receipt(
                scope,
                manifests,
                "NATIVE_RELEASE_FENCED",
                grant_sha256=hashlib.sha256(grant_bytes).hexdigest(),
                request_sha256=hashlib.sha256(request_bytes).hexdigest(),
            )
            return _store_terminal_receipt(task, job_id, private, blocked, scope)
        try:
            existing_request = vm_job.read_at(
                private,
                REQUEST_PRIVATE,
                limit=MAX_PUBLIC_REQUEST_BYTES,
            )
        except FileNotFoundError:
            vm_job.write_at(
                private,
                REQUEST_PRIVATE,
                request_bytes,
                exclusive=True,
            )
        else:
            if existing_request != request_bytes:
                blocked = _blocked_job_receipt(
                    scope,
                    manifests,
                    "PRIVATE_REQUEST_REPLAY_MISMATCH",
                    grant_sha256=hashlib.sha256(grant_bytes).hexdigest(),
                )
                return _store_terminal_receipt(task, job_id, private, blocked, scope)
        try:
            _packet_specs(task, job_id, registry)
            current_binding = _current_boss_binding(task)
            if _binding_digest(current_binding) != binding_sha256:
                raise NativeJobError("BOSS binding changed before native execution")
            current_reservation = _launched_reservation(task, packet_digest)
            if (
                current_reservation["reservation_id"] != reservation["reservation_id"]
                or _canonical_sha256(current_reservation) != admission_sha256
            ):
                raise NativeJobError(
                    "admission reservation changed before native execution"
                )
            _verify_manifests(specifications, manifests, registry, work_dir)
            started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            vm_job.write_at(
                private,
                EXECUTION_PRIVATE,
                _json_bytes(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "scope": scope,
                        "request_sha256": hashlib.sha256(request_bytes).hexdigest(),
                        "grant_sha256": hashlib.sha256(grant_bytes).hexdigest(),
                        "started_at": started_at,
                        "manifests": manifests,
                    }
                ),
                exclusive=True,
            )
            tests = _execute_manifests(
                task=task,
                job_id=job_id,
                scope=scope,
                specifications=specifications,
                manifests=manifests,
                recipes=registry,
                private=private,
                work_dir=work_dir,
                request_sha256=hashlib.sha256(request_bytes).hexdigest(),
                popen_factory=subprocess.Popen,
                authorize_gate=lambda _phase: _assert_ios_simulator_gate(
                    task,
                    job_id,
                    scope,
                    ios_recipe_id,
                ),
            )
            receipt = _job_receipt(
                scope=scope,
                grant_sha256=hashlib.sha256(grant_bytes).hexdigest(),
                request_sha256=hashlib.sha256(request_bytes).hexdigest(),
                manifests=manifests,
                tests=tests,
                started_at=started_at,
                finished_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            )
        except (
            KeyError,
            OSError,
            TypeError,
            ValueError,
            subprocess.SubprocessError,
            vm_job.JobError,
            NativeJobError,
        ) as error:
            receipt = _blocked_job_receipt(
                scope,
                manifests,
                f"{type(error).__name__}: {str(error)[:400]}",
                grant_sha256=hashlib.sha256(grant_bytes).hexdigest(),
                request_sha256=hashlib.sha256(request_bytes).hexdigest(),
            )
        return _store_terminal_receipt(task, job_id, private, receipt, scope)


def request_job(
    task: Any,
    job_id: str,
    *,
    recipes: Mapping[str, Recipe] | None = None,
    grant_timeout: float = GRANT_WAIT_SECONDS,
    receipt_timeout: float = EXCHANGE_WAIT_SECONDS,
) -> dict[str, Any]:
    """Worker-side public request and receipt exchange; never executes recipes."""

    registry = RECIPES if recipes is None else dict(recipes)
    _raw, _specifications = _packet_specs(task, job_id, registry)
    packet_digest = _packet_sha256(task.data)
    public_deadline = time.monotonic() + max(0.1, float(grant_timeout))
    while True:
        if _public_directory_state(task, job_id) == "ready":
            break
        if time.monotonic() >= public_deadline:
            raise NativeJobError("native controller output directory is unavailable")
        time.sleep(0.01)
    with _open_public(task, job_id, create=False) as public:
        try:
            grant = vm_job.await_document(
                public,
                GRANT_NAME,
                public_deadline,
            )
            grant_raw = vm_job.read_at(
                public,
                GRANT_NAME,
                limit=MAX_PUBLIC_REQUEST_BYTES,
            )
        except (OSError, vm_job.JobError) as error:
            raise NativeJobError("native controller grant is unavailable") from error
        if json.loads(grant_raw) != grant:
            raise NativeJobError("native grant changed while being read")
        if (
            grant.get("kind") != "devroom-native-job-grant"
            or grant.get("protocol") != PROTOCOL
            or grant.get("scope", {}).get("task_id") != task.task_id
            or grant.get("scope", {}).get("project_id") != task.project_id
            or grant.get("scope", {}).get("attempt") != task.attempt
            or grant.get("scope", {}).get("job_id") != job_id
            or grant.get("scope", {}).get("packet_sha256") != packet_digest
        ):
            raise NativeJobError("native grant tenant or packet mismatch")
        try:
            vm_job.write_at(public, REQUEST_NAME, grant_raw, exclusive=True)
        except FileExistsError:
            if vm_job.read_at(
                public,
                REQUEST_NAME,
                limit=MAX_PUBLIC_REQUEST_BYTES,
            ) != grant_raw:
                raise NativeJobError("native request was already submitted differently")
        try:
            receipt = vm_job.await_document(
                public,
                RECEIPT_NAME,
                time.monotonic() + max(0.1, float(receipt_timeout)),
            )
        except (OSError, vm_job.JobError) as error:
            raise NativeJobError("native controller receipt is unavailable") from error
        grant_sha256 = hashlib.sha256(grant_raw).hexdigest()
        request_sha256 = hashlib.sha256(grant_raw).hexdigest()
        if (
            receipt.get("schema_version") != SCHEMA_VERSION
            or receipt.get("kind") != "devroom-native-job-receipt"
            or receipt.get("protocol") != PROTOCOL
            or receipt.get("scope") != grant.get("scope")
            or receipt.get("grant_sha256") != grant_sha256
            or receipt.get("request_sha256") != request_sha256
        ):
            raise NativeJobError("public native receipt failed structural verification")
        return receipt


def run_job(task: Any, job_id: str, **_kwargs: Any) -> dict[str, Any]:
    """Compatibility guard: privileged execution requires serve/request."""

    raise NativeJobError("DIRECT_NATIVE_EXECUTION_REMOVED")


def _load_controller_task(root: str | Path, task_id: str) -> Any:
    root_path = Path(root).resolve(strict=False)
    import devroom

    task = devroom.load_task(
        root_path / "tasks" / task_id / "task.json",
        root=root_path,
    )
    if task.task_id != task_id:
        raise NativeJobError("loaded task ID does not match the request")
    return task


def serve_controller_job(
    root: str | Path,
    task_id: str,
    job_id: str,
    *,
    exchange_timeout: float = EXCHANGE_WAIT_SECONDS,
) -> dict[str, Any]:
    """Controller service entrypoint, invoked once by the BOSS thread."""

    task = _load_controller_task(root, task_id)
    return serve_job(
        task,
        job_id,
        exchange_timeout=exchange_timeout,
    )


def request_controller_job(
    root: str | Path,
    task_id: str,
    job_id: str,
    *,
    grant_timeout: float = GRANT_WAIT_SECONDS,
    receipt_timeout: float = EXCHANGE_WAIT_SECONDS,
    recipes: Mapping[str, Recipe] | None = None,
) -> dict[str, Any]:
    """Worker entrypoint; only exchanges public request/receipt documents."""

    task = _load_controller_task(root, task_id)
    return request_job(
        task,
        job_id,
        recipes=recipes,
        grant_timeout=grant_timeout,
        receipt_timeout=receipt_timeout,
    )


def run_controller_job(root: str | Path, task_id: str, job_id: str) -> dict[str, Any]:
    """Compatibility name for the controller-served path."""

    return serve_controller_job(root, task_id, job_id)
