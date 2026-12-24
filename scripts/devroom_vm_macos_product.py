"""Concrete example R4D macOS ARM64 Electron product adapter.

The adapter is intentionally separate from the generic product preflight.  It
requires separately verified inputs for the configured example revision, verifies
the controller's EXCLUSIVE macOS reservation, assembles the supplied assets
over the pinned stock Electron runtime inside a task-owned Guest workspace,
and performs one UI-only startup/login-root case.

No credential, authenticated-login result, provider data, host foreground
window, or generic remote-shell endpoint is part of this route.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shlex
import stat
import subprocess
import tempfile
import time
from typing import Callable
import zipfile

import devroom_vm_macos as macos


SCHEMA_VERSION = 1
RECIPE = "macos-electron-r4d-ui-v1"
CASE_ID = "example-r4d-electron-macos-ui-only-v1"
PROTOCOL = "devroom-vm-job-v1"
RUNNER_UUID = macos.UUID
LAB_ENVIRONMENT = "utm-maclab"
REVISION = "0123456789abcdef0123456789abcdef01234567"
LOGIN_ROUTE = "/example-local/login"
DOM_ROOT_ID = "root"
MOCK_PORT = 3001
MOCK_HEALTH_PATH = "/api/audit-health"
MOCK_HEALTH_URL = f"http://127.0.0.1:{MOCK_PORT}{MOCK_HEALTH_PATH}"
MOCK_HEALTH_METHOD = "GET"
MOCK_HEALTH_SERVICE = "example-r4d-dev-smoke-mock"
MOCK_HEALTH_ENDPOINT = f"127.0.0.1:{MOCK_PORT}"
MOCK_HEALTH_HTTP_MARKER = b"\nPDX_MOCK_HTTP="
MOCK_HEALTH_ATTEMPTS = 8
MOCK_HEALTH_INITIAL_BACKOFF_SECONDS = 0.25
MOCK_HEALTH_MAX_BACKOFF_SECONDS = 1.0
MOCK_PYTHON_STOCK_FALLBACK = "/usr/bin/python3"
MOCK_PYTHON_OBSERVED_FRAMEWORK_IMAGE = (
    "/Applications/Xcode.app/Contents/Developer/Library/Frameworks/"
    "Python3.framework/Versions/3.9/Resources/Python.app/Contents/MacOS/Python"
)
MOCK_PYTHON_DEVELOPER_PATH = re.compile(
    r"(?:"
    r"/Library/Developer/CommandLineTools/usr/bin/python3(?:\.[0-9]+)?"
    r"|/Applications/Xcode(?:-[A-Za-z0-9._-]+)?\.app/Contents/Developer/usr/bin/"
    r"python3(?:\.[0-9]+)?"
    r")\Z"
)
MOCK_PROCESS_STARTUP_TRANSITIONS = 1
EXACT_FRAMEWORK_LINKS = 14
MAX_JSON_BYTES = 1024 * 1024
MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
MAX_EXPANDED_BYTES = 1024 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 8192
CUA_WINDOW_VISIBILITY_SOURCE = "cua_list_windows_bool"
NATIVE_WINDOW_VISIBILITY_SOURCE = "cgwindowlist_onscreen_exact_pid_window_v1"
NATIVE_WINDOW_VISIBILITY_EXIT_CODES = {
    "YES": 0,
    "NO": 3,
    "CANNOT_VERIFY": 2,
}
HEX_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
SAFE_COMPONENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
PRIVATE_NETWORKS = macos.PRIVATE_NETWORKS
INPUT_NAMES = (
    "runnable_manifest",
    "mock",
    "package_wrapper",
    "assets_zip",
    "runtime_zip",
)
PIN_PATHS = {
    "runnable_manifest": "inputs/runnable-input-manifest.json",
    "mock": "inputs/r4d_devsmoke_mock.py",
    "package_wrapper": "inputs/r4d-devsmoke.package.json",
    "assets_zip": "inputs/R08_MACOS_ARM64_UNSIGNED_BUILD.zip",
    "runtime_zip": "inputs/electron-v43.2.0-darwin-arm64.zip",
}
PROFILE_OUTPUTS = ("product-summary.json", "capture.png")
DRIVER_BUNDLE = "com.trycua.driver"
DRIVER_SHA256 = "95adb77a094b5bf58ef9b544945b91629b2b5b62809ae90266f1023659669b56"
SSH_READINESS_ATTEMPTS = 8
SSH_READINESS_RETRY_SECONDS = 3
COLD_PROFILE_SETTLE_SECONDS = 75
COLD_PROFILE_READINESS_POLICY = "task-started-host-only-pinned-cold-profile-v1"
COLD_PROFILE_READINESS_PHASES = [
    "power",
    "host-only-address",
    "pinned-host-key",
    "cold-profile-settle",
    "pin-stability-recheck",
    "ssh-auth",
]
ATTACHED_R4D_MODE = "attached-r4d"
ATTACHED_R4D_READINESS_POLICY = "boss-attached-started-host-only-pinned-profile-v1"
ATTACHED_R4D_READINESS_PHASES = [
    "power",
    "host-only-address",
    "pinned-host-key",
    "pin-stability-recheck",
    "ssh-auth",
]
SSH_FAILURE_CLASSES = (
    (
        "AUTHENTICATION_DENIED",
        (
            "permission denied",
            "authentication failed",
            "too many authentication failures",
            "no supported authentication methods",
            "no more authentication methods",
            "account is locked",
            "load key",
            "invalid format",
        ),
    ),
    (
        "HOST_KEY_REJECTED",
        (
            "host key verification failed",
            "remote host identification has changed",
            "no matching host key",
            "host key algorithms",
        ),
    ),
    (
        "TRANSIENT_CONNECTION",
        (
            "connection refused",
            "connection reset",
            "connection closed",
            "connection timed out",
            "operation timed out",
            "timed out",
            "no route to host",
            "network is unreachable",
            "host is down",
            "broken pipe",
            "connection attempt failed",
            "connection lost",
            "kex_exchange_identification",
            "banner exchange",
        ),
    ),
)


@dataclass(frozen=True)
class Pin:
    bytes: int
    sha256: str


INPUT_PINS = {
    "runnable_manifest": Pin(
        10485,
        "e99a0f1798b546dac25a25fd23bf423e22eb22dcbf4e2809f4d9a50cc91a3797",
    ),
    "mock": Pin(
        1490,
        "0794d41f131a8be674cc9634b3f9daeb3ce6fba63878da48cd717753ea0903f3",
    ),
    "package_wrapper": Pin(
        444,
        "563f6d59cb3b789d51b897bb4487347f00bbf11649d036fbcb6c4ebcbf836ef8",
    ),
    "assets_zip": Pin(
        2_953_449,
        "4917911844e5ce8007c51ee0598571fae488561ce715344aea5430d432db9868",
    ),
    "runtime_zip": Pin(
        122_090_802,
        "ad4a0ae3c37ee05aa06c7e2ed0627608389790f0505a2b0d20319efbe33ffe28",
    ),
}


class ProductRouteError(RuntimeError):
    """A scoped failure that must be surfaced without inventing a PASS."""


def _exact_keys(value, keys, error):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ProductRouteError(error)
    return value


def _safe_archive_name(name: str, *, directory: bool = False) -> str:
    if (
        not isinstance(name, str)
        or not name
        or "\\" in name
        or "\x00" in name
        or any(ord(character) < 32 for character in name)
        or name.startswith("/")
        or re.match(r"^[A-Za-z]:", name)
    ):
        raise ProductRouteError("UNSAFE_ARCHIVE_PATH")
    parts = name[:-1].split("/") if directory and name.endswith("/") else name.split("/")
    if not parts or any(part in {"", ".", ".."} or part.endswith((" ", ".")) for part in parts):
        raise ProductRouteError("UNSAFE_ARCHIVE_PATH")
    return "/".join(parts)


def _safe_link_target(link_path: str, target: str) -> str:
    if (
        not isinstance(target, str)
        or not target
        or target.startswith("/")
        or "\\" in target
        or "\x00" in target
        or any(ord(character) < 32 for character in target)
    ):
        raise ProductRouteError("UNSAFE_FRAMEWORK_LINK")
    link_parent = PurePosixPath(link_path).parent
    normalized = PurePosixPath(target)
    if normalized.is_absolute() or any(part == ".." for part in normalized.parts):
        resolved_parts = []
        for part in (*link_parent.parts, *normalized.parts):
            if part in {"", "."}:
                continue
            if part == "..":
                if not resolved_parts:
                    raise ProductRouteError("UNSAFE_FRAMEWORK_LINK")
                resolved_parts.pop()
            else:
                resolved_parts.append(part)
        if not resolved_parts:
            raise ProductRouteError("UNSAFE_FRAMEWORK_LINK")
        archive_root = PurePosixPath(link_path).parts[0]
        if resolved_parts[0] != archive_root:
            raise ProductRouteError("UNSAFE_FRAMEWORK_LINK")
    return target


def _hash_regular_file(path: Path, expected: Pin) -> dict:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        raise ProductRouteError("INPUT_UNREADABLE_" + path.name) from error
    try:
        with os.fdopen(fd, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode):
                raise ProductRouteError("INPUT_NOT_REGULAR_" + path.name)
            if metadata.st_size != expected.bytes:
                raise ProductRouteError("INPUT_SIZE_MISMATCH_" + path.name)
            digest = hashlib.sha256()
            observed = 0
            while True:
                chunk = stream.read(1024 * 1024)
                if not chunk:
                    break
                observed += len(chunk)
                if observed > expected.bytes:
                    raise ProductRouteError("INPUT_GREW_DURING_READ_" + path.name)
                digest.update(chunk)
            after = os.fstat(stream.fileno())
            if (
                observed != expected.bytes
                or after.st_size != metadata.st_size
                or after.st_mtime_ns != metadata.st_mtime_ns
            ):
                raise ProductRouteError("INPUT_CHANGED_DURING_READ_" + path.name)
            if digest.hexdigest() != expected.sha256:
                raise ProductRouteError("INPUT_SHA256_MISMATCH_" + path.name)
    finally:
        pass
    return {"bytes": observed, "sha256": expected.sha256}


def inspect_inputs(context: dict) -> tuple[dict, dict]:
    """Verify the five exact host inputs and return parsed approved data."""
    inputs = context.get("inputs")
    if not isinstance(inputs, dict) or set(inputs) != set(INPUT_NAMES):
        raise ProductRouteError("EXACT_APPROVED_INPUT_SET_REQUIRED")
    records = {}
    paths = {}
    for name in INPUT_NAMES:
        raw = inputs[name]
        if not isinstance(raw, (str, os.PathLike)):
            raise ProductRouteError("INVALID_INPUT_PATH_" + name)
        path = Path(raw)
        records[name] = _hash_regular_file(path, INPUT_PINS[name])
        paths[name] = path
    manifest = _load_manifest(paths["runnable_manifest"])
    _validate_wrapper(paths["package_wrapper"], manifest)
    _validate_mock(paths["mock"], manifest)
    return records, {
        "paths": paths,
        "manifest": manifest,
        **analyze_archives(paths["runtime_zip"], paths["assets_zip"]),
    }


def _load_manifest(path: Path) -> dict:
    try:
        value = json.loads(path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ProductRouteError("RUNNABLE_MANIFEST_INVALID") from error
    if not isinstance(value, dict):
        raise ProductRouteError("RUNNABLE_MANIFEST_NOT_OBJECT")
    if (
        value.get("schema_version") != 1
        or value.get("project_id") != "sample-app-000000000002"
        or value.get("revision") != REVISION
        or value.get("ack") != "APPROVED_RUNNABLE_INPUTS_ONLY"
    ):
        raise ProductRouteError("RUNNABLE_MANIFEST_IDENTITY_MISMATCH")
    case = value.get("case_r4d_macos")
    if not isinstance(case, dict):
        raise ProductRouteError("R4D_MACOS_CASE_REQUIRED")
    mock = case.get("mock")
    inputs = case.get("inputs")
    assembly = case.get("assembly")
    launch = case.get("launch_contract")
    oracle = case.get("oracle")
    if not all(isinstance(item, dict) for item in (mock, inputs, assembly, launch, oracle)):
        raise ProductRouteError("R4D_MACOS_CASE_SHAPE")
    expected_pins = {
        "mock": INPUT_PINS["mock"],
        "unsigned_assets": INPUT_PINS["assets_zip"],
        "stock_electron_43_2_0": INPUT_PINS["runtime_zip"],
        "task_local_resources_app_package_wrapper": INPUT_PINS["package_wrapper"],
    }
    for key, pin in expected_pins.items():
        record = mock if key == "mock" else inputs.get(key)
        if (
            not isinstance(record, dict)
            or record.get("bytes") != pin.bytes
            or record.get("sha256") != pin.sha256
        ):
            raise ProductRouteError("RUNNABLE_INPUT_PIN_MISMATCH_" + key)
    if (
        mock.get("bind_host") != "127.0.0.1"
        or mock.get("bind_port") != MOCK_PORT
        or mock.get("backend_api_origin") != "http://127.0.0.1:3001/api"
    ):
        raise ProductRouteError("MOCK_BINDING_MISMATCH")
    if (
        inputs.get("stock_executable") != "Electron.app/Contents/MacOS/Electron"
        or assembly.get("product_assets_under") != "Electron.app/Contents/Resources/app/"
        or assembly.get("required_asset_subpaths") != ["dist", "dist-electron"]
        or assembly.get("entrypoint") != "dist-electron/main.js"
        or assembly.get("preload") != "dist-electron/preload.js"
    ):
        raise ProductRouteError("PRODUCT_ASSEMBLY_MISMATCH")
    env = launch.get("env")
    flags = launch.get("runtime_flags")
    if (
        not isinstance(env, dict)
        or env.get("ELECTRON_DESKTOP_SERVER_PORT") != "0"
        or env.get("ELECTRON_USER_DATA_DIR") != "<task-owned-fresh-profile>"
        or set(launch.get("leave_unset", [])) != {"DESKTOP_API_TARGET", "ELECTRON_RENDERER_URL"}
        or flags
        != [
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-breakpad",
            "--no-first-run",
        ]
    ):
        raise ProductRouteError("PRODUCT_LAUNCH_CONTRACT_MISMATCH")
    if (
        oracle.get("route") != LOGIN_ROUTE
        or oracle.get("http_status") != 200
        or oracle.get("dom_root_id") != DOM_ROOT_ID
        or oracle.get("accepted_run_status") != "UI_ONLY_CASE_APPROVED"
        or oracle.get("synthetic_authentication_outcome") != "NOT_CLAIMED"
    ):
        raise ProductRouteError("PRODUCT_ORACLE_MISMATCH")
    return value


def _validate_wrapper(path: Path, manifest: dict) -> None:
    try:
        value = json.loads(path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ProductRouteError("PACKAGE_WRAPPER_INVALID") from error
    expected = {
        "name": "demo-desktop-r4d-dev-smoke",
        "version": "1.0.0",
        "private": True,
        "main": "dist-electron/main.js",
    }
    if not isinstance(value, dict) or any(value.get(key) != item for key, item in expected.items()):
        raise ProductRouteError("PACKAGE_WRAPPER_IDENTITY_MISMATCH")
    special = value.get("exampleR4DDev")
    if (
        not isinstance(special, dict)
        or special.get("enabled") is not True
        or special.get("apiOrigin") != "http://127.0.0.1:3001/api"
        or special.get("loginPath") != LOGIN_ROUTE
        or special.get("desktopServerPort") != 0
        or special.get("productionProvidersEnabled") is not False
    ):
        raise ProductRouteError("PACKAGE_WRAPPER_LAUNCH_MISMATCH")
    if manifest["case_r4d_macos"]["launch_contract"].get("provider_scope") != (
        "productionProvidersEnabled=false in the verified wrapper; enforce loopback isolation"
    ):
        raise ProductRouteError("PACKAGE_WRAPPER_PROVIDER_SCOPE_MISMATCH")


def _validate_mock(path: Path, manifest: dict) -> None:
    try:
        source = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise ProductRouteError("MOCK_SOURCE_INVALID") from error
    mock = manifest["case_r4d_macos"]["mock"]
    required = (
        'http.server.ThreadingHTTPServer(("127.0.0.1", 3001)',
        "do_GET = _handle",
        '"ok": True',
    )
    if any(marker not in source for marker in required) or mock.get("scope") != (
        "Canned JSON only. Use synthetic fixture inputs, no authenticated login assertion."
    ):
        raise ProductRouteError("MOCK_SOURCE_SCOPE_MISMATCH")


def _archive_members(archive: zipfile.ZipFile, name: str) -> tuple[list[zipfile.ZipInfo], list[dict]]:
    infos = archive.infolist()
    if len(infos) > MAX_ARCHIVE_ENTRIES:
        raise ProductRouteError("ARCHIVE_ENTRY_LIMIT_" + name)
    seen = set()
    expanded = 0
    links = []
    for info in infos:
        is_directory = info.is_dir()
        safe = _safe_archive_name(info.filename, directory=is_directory)
        key = safe.casefold()
        if key in seen:
            raise ProductRouteError("ARCHIVE_DUPLICATE_PATH_" + name)
        seen.add(key)
        if info.flag_bits & 0x1:
            raise ProductRouteError("ARCHIVE_ENCRYPTED_" + name)
        if info.file_size < 0:
            raise ProductRouteError("ARCHIVE_INVALID_SIZE_" + name)
        expanded += info.file_size
        if expanded > MAX_EXPANDED_BYTES:
            raise ProductRouteError("ARCHIVE_EXPANDED_LIMIT_" + name)
        file_type = (info.external_attr >> 16) & 0o170000
        if file_type == stat.S_IFLNK:
            try:
                target = archive.read(info).decode("utf-8")
            except (UnicodeDecodeError, RuntimeError, OSError) as error:
                raise ProductRouteError("FRAMEWORK_LINK_UNREADABLE") from error
            links.append({"path": safe, "target": _safe_link_target(safe, target)})
    return infos, links


def _contains_path(names: set[str], path: str, *, directory: str = False) -> bool:
    if path in names:
        return True
    return directory and any(name.startswith(path + "/") for name in names)


def _asset_prefixes(names: set[str], required: tuple[str, ...]) -> list[str]:
    candidates = {""}
    for name in names:
        parts = name.split("/")
        for item in required:
            for index in range(1, len(parts)):
                if parts[index] == item:
                    candidates.add("/".join(parts[:index]))
        for index, part in enumerate(parts):
            if part == "app" and index >= 1 and parts[index - 1] in {"Resources", "resources"}:
                candidates.add("/".join(parts[: index + 1]))
    matches = []
    for prefix in candidates:
        base = prefix + "/" if prefix else ""
        if all(
            any(name == base + item or name.startswith(base + item + "/") for name in names)
            for item in required
        ):
            matches.append(prefix)
    matches.sort(key=lambda value: (value.count("/"), len(value)), reverse=True)
    return matches


def analyze_archives(runtime_path: Path, assets_path: Path) -> dict:
    """Validate safe ZIP layouts and identify the exact extraction prefixes."""
    try:
        with zipfile.ZipFile(runtime_path, "r") as runtime:
            runtime_infos, runtime_links = _archive_members(runtime, "runtime")
            runtime_names = {_safe_archive_name(info.filename, directory=info.is_dir()) for info in runtime_infos}
        with zipfile.ZipFile(assets_path, "r") as assets:
            asset_infos, asset_links = _archive_members(assets, "assets")
            asset_names = {_safe_archive_name(info.filename, directory=info.is_dir()) for info in asset_infos}
    except zipfile.BadZipFile as error:
        raise ProductRouteError("INPUT_ARCHIVE_INVALID") from error
    if asset_links:
        raise ProductRouteError("ASSET_ARCHIVE_LINK_NOT_APPROVED")
    executable_parts = "Electron.app/Contents/MacOS/Electron".split("/")
    runtime_roots = [
        name[: -len("/Contents/MacOS/Electron")]
        for name in runtime_names
        if name.endswith("/Contents/MacOS/Electron") and name.split("/")[-3:] == executable_parts[-3:]
    ]
    if len(runtime_roots) != 1:
        raise ProductRouteError("STOCK_RUNTIME_ROOTS_AMBIGUOUS")
    runtime_root = runtime_roots[0]
    framework_base = runtime_root + "/Contents/Frameworks/"
    scoped_links = [item for item in runtime_links if item["path"].startswith(framework_base)]
    if len(scoped_links) != EXACT_FRAMEWORK_LINKS or len(runtime_links) != EXACT_FRAMEWORK_LINKS:
        raise ProductRouteError(
            f"STOCK_RUNTIME_FRAMEWORK_LINK_COUNT_{len(scoped_links)}_EXPECTED_{EXACT_FRAMEWORK_LINKS}"
        )
    runtime_required = (
        "/Contents/MacOS/Electron",
        "/Contents/Resources",
        "/Contents/Frameworks",
    )
    if any(
        not any(name.startswith(runtime_root + suffix) for name in runtime_names)
        for suffix in runtime_required
    ):
        raise ProductRouteError("STOCK_RUNTIME_LAYOUT_MISSING")
    prefixes = _asset_prefixes(asset_names, ("dist", "dist-electron"))
    if len(prefixes) != 1:
        raise ProductRouteError("ASSET_ROOT_AMBIGUOUS")
    asset_prefix = prefixes[0]
    asset_base = asset_prefix + "/" if asset_prefix else ""
    for required in ("dist-electron/main.js", "dist-electron/preload.js"):
        if asset_base + required not in asset_names:
            raise ProductRouteError("ASSET_ENTRYPOINT_MISSING_" + required.replace("/", "_"))
    return {
        "runtime_root": runtime_root,
        "asset_prefix": asset_prefix,
        "framework_links": sorted(scoped_links, key=lambda item: item["path"]),
    }


def _parse_expiry(value) -> datetime:
    if not isinstance(value, str):
        raise ProductRouteError("PRODUCT_EXPIRY_REQUIRED")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ProductRouteError("PRODUCT_EXPIRY_INVALID") from error
    if parsed.tzinfo is None:
        raise ProductRouteError("PRODUCT_EXPIRY_INVALID")
    return parsed


def validate_packet(packet: dict, *, now=None, require_fresh=True) -> None:
    """Validate the dedicated R4D recipe without consulting admission state.

    This validator is safe for request-side static checks and for later
    release/reconciliation validation with ``require_fresh=False``.
    """
    packet = _exact_required_object(packet, "PACKET_REQUIRED")
    vm_job = _exact_required_object(packet.get("vm_job"), "VM_JOB_REQUIRED")
    if (
        not isinstance(packet.get("task_id"), str)
        or not SAFE_COMPONENT.fullmatch(packet["task_id"])
        or not isinstance(packet.get("project_id"), str)
        or not packet["project_id"]
        or type(packet.get("attempt")) is not int
        or packet["attempt"] < 1
        or packet.get("role") != "qa"
        or packet.get("provider") != "deepseek"
        or vm_job.get("protocol") != PROTOCOL
        or vm_job.get("recipe") != RECIPE
        or not isinstance(packet.get("lab"), dict)
        or packet["lab"].get("runner") != RUNNER_UUID
    ):
        raise ProductRouteError("PACKET_SCOPE_NOT_APPROVED")
    if "product_manifest" in vm_job:
        raise ProductRouteError("R4D_GENERIC_PRODUCT_MANIFEST_FORBIDDEN")
    if set(vm_job) != {
        "protocol",
        "recipe",
        "expires_at",
        "outputs",
        "secondary_enabled",
        "pinned_inputs",
    }:
        raise ProductRouteError("R4D_VM_JOB_SHAPE")
    outputs = vm_job.get("outputs")
    if (
        not isinstance(outputs, list)
        or outputs != list(PROFILE_OUTPUTS)
        or any(name not in PROFILE_OUTPUTS for name in outputs)
        or len(set(outputs)) != len(outputs)
    ):
        raise ProductRouteError("UNAPPROVED_PRODUCT_OUTPUT")
    if type(vm_job.get("secondary_enabled")) is not bool:
        raise ProductRouteError("SECONDARY_PROFILE_POLICY_REQUIRED")
    specifications = vm_job.get("pinned_inputs")
    if not isinstance(specifications, list) or len(specifications) != len(INPUT_NAMES):
        raise ProductRouteError("R4D_EXACT_PINNED_INPUTS_REQUIRED")
    for index, name in enumerate(INPUT_NAMES):
        item = specifications[index]
        expected = INPUT_PINS[name]
        if (
            not isinstance(item, dict)
            or set(item) != {"name", "path", "bytes", "sha256"}
            or item.get("name") != name
            or item.get("path") != PIN_PATHS[name]
            or item.get("bytes") != expected.bytes
            or item.get("sha256") != expected.sha256
        ):
            raise ProductRouteError("R4D_PINNED_INPUT_MISMATCH_" + name)
    if require_fresh:
        expires = _parse_expiry(vm_job.get("expires_at"))
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None or expires <= current:
            raise ProductRouteError("PRODUCT_EXPIRED")


def _controller_execution_mode(controller):
    if not isinstance(controller, dict):
        return None
    return controller.get("execution_mode", controller.get("mode"))


def validate_controller(packet: dict, controller: dict) -> None:
    """Require the real launched EXCLUSIVE reservation supplied by the controller."""
    packet = _exact_required_object(packet, "PACKET_REQUIRED")
    validate_packet(packet, require_fresh=False)
    controller = _exact_required_object(controller, "VERIFIED_CONTROLLER_CONTEXT_REQUIRED")
    required_controller = {
        "task_id",
        "project_id",
        "attempt",
        "runner",
        "lab_environment",
        "reservation_id",
        "resource_claims",
        "vm_started_by_task",
        "secondary_enabled",
    }
    controller_keys = set(controller)
    if controller_keys not in (
        required_controller,
        required_controller | {"execution_mode"},
        required_controller | {"mode"},
    ):
        raise ProductRouteError("CONTROLLER_CONTEXT_SHAPE")
    execution_mode = _controller_execution_mode(controller)
    if execution_mode not in {None, ATTACHED_R4D_MODE}:
        raise ProductRouteError("CONTROLLER_EXECUTION_MODE_INVALID")
    if (
        controller["task_id"] != packet.get("task_id")
        or controller["project_id"] != packet.get("project_id")
        or controller["attempt"] != packet.get("attempt")
        or type(controller["attempt"]) is not int
        or controller["runner"] != RUNNER_UUID
        or controller["lab_environment"] != LAB_ENVIRONMENT
        or not isinstance(controller["reservation_id"], str)
        or not SAFE_COMPONENT.fullmatch(controller["reservation_id"])
        or type(controller["vm_started_by_task"]) is not bool
        or type(controller["secondary_enabled"]) is not bool
        or controller["secondary_enabled"] != packet["vm_job"]["secondary_enabled"]
    ):
        raise ProductRouteError("CONTROLLER_CONTEXT_BINDING_MISMATCH")
    claims = controller["resource_claims"]
    if (
        not isinstance(claims, dict)
        or claims.get(f"lab:environment:{LAB_ENVIRONMENT}") != "EXCLUSIVE"
    ):
        raise ProductRouteError("EXCLUSIVE_MACOS_RESERVATION_REQUIRED")
    if controller["vm_started_by_task"] is True:
        if execution_mode is not None:
            raise ProductRouteError("TASK_STARTED_CONTROLLER_MODE_INVALID")
    elif execution_mode != ATTACHED_R4D_MODE:
        raise ProductRouteError("ATTACHED_R4D_MODE_REQUIRED")


def validate_for_start(packet: dict, controller: dict, *, now=None) -> None:
    """Perform the complete static and authority check immediately before start."""
    validate_packet(packet, now=now, require_fresh=True)
    validate_controller(packet, controller)


def _exact_required_object(value, error):
    if not isinstance(value, dict):
        raise ProductRouteError(error)
    return value


def snapshot_inputs(job, private) -> dict:
    """Stream all five exact pins into the per-recipe private job directory.

    The stock Electron runtime exceeds the generic 32 MiB snapshot limit, so
    this route never buffers a whole input. Each source component is opened
    without following symlinks, each destination is written atomically with
    mode 0600, and both bytes and SHA-256 are checked while streaming.
    """
    packet = job.packet if hasattr(job, "packet") else job.data
    validate_packet(packet, require_fresh=False)
    root = Path(job.task_dir if hasattr(job, "task_dir") else job.root / "tasks" / packet["task_id"])
    destination = Path(job.private) if hasattr(job, "private") else Path(private)
    owns_destination_fd = not isinstance(private, int)
    destination_fd = (
        os.open(destination, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        if owns_destination_fd
        else private
    )
    metadata = os.fstat(destination_fd)
    if not stat.S_ISDIR(metadata.st_mode):
        if owns_destination_fd:
            os.close(destination_fd)
        raise ProductRouteError("SNAPSHOT_PRIVATE_DIRECTORY_INVALID")
    result = {}
    created = []
    try:
        try:
            for specification in packet["vm_job"]["pinned_inputs"]:
                name = specification["name"]
                source_fd = _open_relative_regular(root, specification["path"])
                temporary_name = f".input-{name}-{secrets.token_hex(8)}.tmp"
                temporary_fd = os.open(
                    temporary_name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                    dir_fd=destination_fd,
                )
                try:
                    digest = hashlib.sha256()
                    observed = 0
                    with os.fdopen(source_fd, "rb") as source, os.fdopen(temporary_fd, "wb") as output:
                        source_fd = None
                        temporary_fd = None
                        while True:
                            chunk = source.read(1024 * 1024)
                            if not chunk:
                                break
                            observed += len(chunk)
                            if observed > specification["bytes"]:
                                raise ProductRouteError("SNAPSHOT_INPUT_GREW_" + name)
                            digest.update(chunk)
                            output.write(chunk)
                        output.flush()
                        os.fsync(output.fileno())
                    if observed != specification["bytes"] or digest.hexdigest() != specification["sha256"]:
                        raise ProductRouteError("SNAPSHOT_INPUT_DIGEST_MISMATCH_" + name)
                    final_name = "input-" + name
                    try:
                        os.stat(final_name, dir_fd=destination_fd, follow_symlinks=False)
                    except FileNotFoundError:
                        pass
                    else:
                        raise ProductRouteError("SNAPSHOT_INPUT_ALREADY_EXISTS_" + name)
                    os.replace(
                        temporary_name,
                        final_name,
                        src_dir_fd=destination_fd,
                        dst_dir_fd=destination_fd,
                    )
                    created.append(final_name)
                    os.fsync(destination_fd)
                    result[name] = destination / final_name
                finally:
                    if source_fd is not None:
                        os.close(source_fd)
                    if temporary_fd is not None:
                        os.close(temporary_fd)
                    try:
                        os.unlink(temporary_name, dir_fd=destination_fd)
                    except FileNotFoundError:
                        pass
        except Exception:
            for final_name in created:
                try:
                    os.unlink(final_name, dir_fd=destination_fd)
                except FileNotFoundError:
                    pass
            raise
    finally:
        if owns_destination_fd:
            os.close(destination_fd)
    return result


def _open_relative_regular(base: Path, relative: str) -> int:
    parts = relative.split("/")
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise ProductRouteError("SNAPSHOT_INPUT_PATH_ESCAPE")
    directory_fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            child = os.open(
                part,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=directory_fd,
            )
            os.close(directory_fd)
            directory_fd = child
        descriptor = os.open(
            parts[-1],
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=directory_fd,
        )
    finally:
        os.close(directory_fd)
    metadata = os.fstat(descriptor)
    if not stat.S_ISREG(metadata.st_mode):
        os.close(descriptor)
        raise ProductRouteError("SNAPSHOT_INPUT_NOT_REGULAR")
    return descriptor


def _ssh_script(*parts: str) -> str:
    """Join only pre-reviewed command fragments, never arbitrary packet text."""
    return " && ".join(parts)


def _classify_ssh_result(result):
    """Return a stable, sanitized failure class without echoing remote stderr."""
    if result is None:
        return "TIMEOUT", []
    returncode = getattr(result, "returncode", None)
    if returncode == 0:
        return "OK", []
    stderr = getattr(result, "stderr", b"") or b""
    decoded = stderr.decode("utf-8", "replace").lower()
    matches = {
        name: [marker.replace(" ", "_").upper() for marker in markers if marker in decoded]
        for name, markers in SSH_FAILURE_CLASSES
    }
    if returncode != 255:
        return "REMOTE_COMMAND_FAILED", sorted(
            {item for values in matches.values() for item in values}
        )
    for name, _markers in SSH_FAILURE_CLASSES:
        if matches[name]:
            return name, sorted(set(matches[name]))
    return "SSH_CONNECTION_UNPROVEN", []


def check_mock_port(ssh: Callable, case: str = "mock-port-check"):
    result = ssh(
        case,
        _ssh_script(
            "/usr/sbin/lsof -nP -iTCP:3001 -sTCP:LISTEN -Fpcn",
            "/usr/bin/true",
        ),
    )
    listeners = result.stdout.decode("utf-8", "replace").strip()
    if result.returncode == 0 and listeners:
        raise ProductRouteError("MOCK_PORT_3001_OCCUPIED")
    if result.returncode not in {0, 1}:
        raise ProductRouteError("MOCK_PORT_PROBE_UNAVAILABLE")


def check_mock_listener(ssh: Callable, pid: int, case: str = "mock-listener-check"):
    result = ssh(
        case,
        "/usr/sbin/lsof -nP -iTCP:3001 -sTCP:LISTEN -Fpcn",
    )
    if result.returncode != 0:
        raise ProductRouteError("MOCK_LISTENER_IDENTITY_UNPROVEN")
    listeners = []
    listener_pid = None
    for line in result.stdout.decode("utf-8", "replace").splitlines():
        if line.startswith("p") and line[1:].isdigit():
            listener_pid = int(line[1:])
        elif line.startswith("n") and listener_pid is not None:
            listeners.append((listener_pid, line[1:]))
    if listeners != [(pid, MOCK_HEALTH_ENDPOINT)]:
        raise ProductRouteError("MOCK_LISTENER_IDENTITY_MISMATCH")


def mock_health_command():
    """Return the only approved direct loopback health request."""
    return (
        "/usr/bin/curl --disable --noproxy '*' --silent --show-error "
        f"--request {MOCK_HEALTH_METHOD} --proto '=http' --max-redirs 0 --path-as-is "
        "--connect-timeout 2 --max-time 5 --write-out '\nPDX_MOCK_HTTP=%{http_code}' "
        + MOCK_HEALTH_URL
    )


def _mock_health_response(stdout):
    if not isinstance(stdout, (bytes, bytearray)) or len(stdout) > MAX_JSON_BYTES + 64:
        raise ProductRouteError("MOCK_HEALTH_INVALID")
    body, marker, code = bytes(stdout).rpartition(MOCK_HEALTH_HTTP_MARKER)
    if not marker or not code.isdigit():
        raise ProductRouteError("MOCK_HEALTH_INVALID")
    if code != b"200":
        raise ProductRouteError("MOCK_HEALTH_HTTP_STATUS_INVALID")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ProductRouteError("MOCK_HEALTH_INVALID") from error
    expected = {
        "ok": True,
        "service": MOCK_HEALTH_SERVICE,
        "path": MOCK_HEALTH_PATH,
        "method": MOCK_HEALTH_METHOD,
    }
    if not isinstance(payload, dict) or set(payload) != set(expected):
        raise ProductRouteError("MOCK_HEALTH_IDENTITY_MISMATCH")
    if payload["ok"] is not True or any(
        payload[key] != value
        for key, value in expected.items()
        if key != "ok"
    ):
        raise ProductRouteError("MOCK_HEALTH_IDENTITY_MISMATCH")
    return payload


def _mock_health_not_ready(result) -> bool:
    """Only curl exit 7 is a transport-level refusal eligible for retry."""
    return getattr(result, "returncode", None) == 7


def _approved_mock_python(executable):
    """Accept only launch candidates from the existing reviewed fallback paths."""
    return isinstance(executable, str) and (
        executable == MOCK_PYTHON_STOCK_FALLBACK
        or bool(MOCK_PYTHON_DEVELOPER_PATH.fullmatch(executable))
    )


def _approved_observed_mock_python(executable):
    """Accept the pinned observed framework image in addition to launch candidates."""
    return _approved_mock_python(executable) or (
        executable == MOCK_PYTHON_OBSERVED_FRAMEWORK_IMAGE
    )


def _mock_script_identity(process, mock_path):
    """Require the exact owned script as the interpreter's sole command argument."""
    command = process.get("command")
    if not isinstance(command, str):
        return None, "MOCK_PROCESS_COMMAND_UNAVAILABLE"
    suffix = " " + mock_path
    if not command.endswith(suffix):
        return None, "MOCK_PROCESS_SCRIPT_MISMATCH"
    executable = command[: -len(suffix)]
    if not _approved_observed_mock_python(executable):
        return None, "MOCK_PROCESS_EXECUTABLE_UNPROVEN"
    return {"executable": executable, "script": mock_path}, None


def _process_fingerprint(pid, started, command):
    # PPID is mutable across reparenting and does not identify the process image.
    payload = "\0".join((str(pid), started, command)).encode("utf-8", "replace")
    return hashlib.sha256(payload).hexdigest()


def _parse_ps_snapshot(payload):
    processes = []
    for line in payload.decode("utf-8", "replace").splitlines():
        fields = line.strip().split(None, 7)
        if len(fields) != 8:
            continue
        pid_text, ppid_text, *rest = fields
        if not pid_text.isdigit() or not ppid_text.isdigit():
            continue
        started = " ".join(rest[:5])
        command = rest[5]
        pid = int(pid_text)
        ppid = int(ppid_text)
        processes.append(
            {
                "pid": pid,
                "ppid": ppid,
                "started": started,
                "command": command,
                "fingerprint": _process_fingerprint(pid, started, command),
            }
        )
    return processes


def _parse_ps_fingerprint(payload, pid):
    fields = payload.decode("utf-8", "replace").strip().split(None, 6)
    if len(fields) != 7 or not fields[0].isdigit():
        return None
    ppid = int(fields[0])
    started = " ".join(fields[1:6])
    command = fields[6]
    return {
        "pid": pid,
        "ppid": ppid,
        "started": started,
        "command": command,
        "fingerprint": _process_fingerprint(pid, started, command),
    }


class GuestTransport:
    """Reviewed SSH/SFTP transport scoped to one task-owned Guest workspace."""

    def __init__(
        self,
        context: dict,
        case: dict,
        layout: dict,
        *,
        run_argv: Callable = macos._run_argv,
    ):
        self.context = context
        self.packet = context["packet"]
        self.controller = context["controller_context"]
        self.case = case
        self.layout = layout
        self.attempt_dir = Path(context["attempt_dir"])
        self.room_root = Path(context["room_root"])
        self.run_utm = context["run_utm"]
        self.run_argv = run_argv
        self.identity_path = self.room_root / macos.IDENTITY_RELATIVE
        self.workspace = None
        self.workspace_proof = None
        self.scratch = None
        self.ssh_options = None
        self.destination = None
        self.processes = []
        self.process_scan_status = "NOT_RUN"
        self.process_scan = {"status": "NOT_RUN", "processes": []}
        self.cleanup_receipt = {"status": "NOT_RUN", "processes": [], "workspace_preserved": True}
        self.actions = []
        self.helper_summaries = []
        self.shutdown_request = "NOT_APPLICABLE"
        self.guest_cleanup = "PENDING"
        self.uploaded = {}
        self.product_launch_attempted = False
        self.connection_ready = False
        self.readiness_receipt = {
            "schema_version": 1,
            "policy": COLD_PROFILE_READINESS_POLICY,
            "outcome": "NOT_STARTED",
            "classification": "NOT_STARTED",
            "attempts": 0,
            "stderr_classes": [],
            "power": "NOT_CHECKED",
            "host_only_address": "NOT_CHECKED",
            "host_key_stable": None,
            "settle_budget_seconds": COLD_PROFILE_SETTLE_SECONDS,
            "settle_elapsed_ms": None,
            "auth_start_elapsed_ms": None,
            "elapsed_ms": None,
            "phase_order": list(COLD_PROFILE_READINESS_PHASES),
        }
        self.workspace_creation_attempted = False
        self.workspace_created = False
        self.workspace_state = "NOT_ATTEMPTED"
        self.attached_r4d = (
            self.controller.get("vm_started_by_task") is False
            and _controller_execution_mode(self.controller) == ATTACHED_R4D_MODE
        )
        if self.attached_r4d:
            self.readiness_receipt.update(
                {
                    "policy": ATTACHED_R4D_READINESS_POLICY,
                    "settle_budget_seconds": 0,
                    "phase_order": list(ATTACHED_R4D_READINESS_PHASES),
                }
            )

    def _note(self, case_name, result, *, phase="operation"):
        exit_code = None if result is None else getattr(result, "returncode", None)
        action = {"case": case_name, "phase": phase, "exit": exit_code}
        if result is None or exit_code != 0:
            classification, stderr_classes = _classify_ssh_result(result)
            action["classification"] = classification
            action["stderr_classes"] = stderr_classes
        self.actions.append(action)

    def _power_state(self):
        try:
            result = self.run_utm("status", RUNNER_UUID, timeout=20)
        except (OSError, subprocess.TimeoutExpired):
            return "UNPROVEN"
        if result.returncode != 0:
            return "UNAVAILABLE"
        state = result.stdout.decode("utf-8", "replace").strip().lower()
        return state or "UNPROVEN"

    def _elapsed_ms(self, started_ns):
        return max(0, (time.monotonic_ns() - started_ns) // 1_000_000)

    def connect(self):
        readiness_started_ns = time.monotonic_ns()
        if (
            not self.identity_path.is_file()
            or self.identity_path.is_symlink()
            or self.identity_path.resolve(strict=True) != self.identity_path
        ):
            raise ProductRouteError("IDENTITY_FILE_UNSAFE")
        identity_stat = self.identity_path.stat()
        if identity_stat.st_uid != os.getuid() or identity_stat.st_mode & 0o077:
            raise ProductRouteError("IDENTITY_MODE_NOT_PRIVATE")
        if self.controller.get("vm_started_by_task") is not True:
            execution_mode = _controller_execution_mode(self.controller)
            if execution_mode is None:
                raise ProductRouteError("TASK_STARTED_VM_REQUIRED")
            if execution_mode != ATTACHED_R4D_MODE:
                raise ProductRouteError("ATTACHED_R4D_MODE_INVALID")
            self.attached_r4d = True
            self.readiness_receipt.update(
                {
                    "policy": ATTACHED_R4D_READINESS_POLICY,
                    "settle_budget_seconds": 0,
                    "phase_order": list(ATTACHED_R4D_READINESS_PHASES),
                }
            )
        self.scratch = tempfile.TemporaryDirectory(prefix=".macos-product-ssh-", dir=self.attempt_dir)
        known_hosts = Path(self.scratch.name) / "known_hosts"
        options = macos._ssh_options(self.identity_path, known_hosts)
        address = None
        host_key = None
        for _ in range(8):
            address = macos._private_ipv4(self.run_utm, RUNNER_UUID)
            if address:
                host_key = macos._pinned_host_key(address)
                if host_key:
                    break
            time.sleep(2)
        if not host_key:
            self.readiness_receipt.update(
                {
                    "outcome": "HOST_KEY_PIN_OR_PRIVATE_IP_UNAVAILABLE",
                    "classification": "HOST_KEY_PIN_OR_PRIVATE_IP_UNAVAILABLE",
                    "elapsed_ms": self._elapsed_ms(readiness_started_ns),
                }
            )
            raise ProductRouteError("HOST_KEY_PIN_OR_PRIVATE_IP_UNAVAILABLE")
        self.ssh_options = options
        settle_started_ns = time.monotonic_ns()
        elapsed_seconds = (settle_started_ns - readiness_started_ns) / 1_000_000_000
        settle_budget = 0 if self.attached_r4d else COLD_PROFILE_SETTLE_SECONDS
        settle_remaining = max(0.0, settle_budget - elapsed_seconds)
        self.readiness_receipt.update(
            {
                "outcome": "COLD_PROFILE_SETTLING",
                "classification": "PENDING",
                "settle_elapsed_ms": 0,
                "elapsed_ms": self._elapsed_ms(readiness_started_ns),
            }
        )
        if settle_remaining:
            time.sleep(settle_remaining)
        self.readiness_receipt.update(
            {
                "outcome": "READY_FOR_FIRST_CREDENTIAL",
                "classification": None,
                "settle_elapsed_ms": self._elapsed_ms(settle_started_ns),
                "elapsed_ms": self._elapsed_ms(readiness_started_ns),
            }
        )
        last_classification = None
        last_stderr_classes = []
        for attempt in range(1, SSH_READINESS_ATTEMPTS + 1):
            power = self._power_state()
            self.readiness_receipt["power"] = power.upper()
            if power != "started":
                self.readiness_receipt.update(
                    {
                        "outcome": "VM_POWER_NOT_READY",
                        "classification": "VM_POWER_NOT_READY",
                        "elapsed_ms": self._elapsed_ms(readiness_started_ns),
                    }
                )
                raise ProductRouteError("VM_POWER_NOT_READY")
            current_address = macos._private_ipv4(self.run_utm, RUNNER_UUID)
            if not current_address:
                self.readiness_receipt.update(
                    {
                        "outcome": "HOST_ONLY_ADDRESS_UNAVAILABLE",
                        "classification": "HOST_ONLY_ADDRESS_UNAVAILABLE",
                        "host_only_address": "UNAVAILABLE",
                        "elapsed_ms": self._elapsed_ms(readiness_started_ns),
                    }
                )
                raise ProductRouteError("HOST_ONLY_ADDRESS_UNAVAILABLE")
            self.readiness_receipt["host_only_address"] = "PASS"
            current_host_key = macos._pinned_host_key(current_address)
            if not current_host_key:
                self.readiness_receipt.update(
                    {
                        "outcome": "HOST_KEY_PIN_UNAVAILABLE",
                        "classification": "HOST_KEY_PIN_UNAVAILABLE",
                        "host_key_stable": False,
                        "elapsed_ms": self._elapsed_ms(readiness_started_ns),
                    }
                )
                raise ProductRouteError("HOST_KEY_PIN_UNAVAILABLE")
            if current_host_key != host_key:
                self.readiness_receipt.update(
                    {
                        "outcome": "HOST_KEY_PIN_UNSTABLE",
                        "classification": "HOST_KEY_PIN_UNSTABLE",
                        "host_key_stable": False,
                        "elapsed_ms": self._elapsed_ms(readiness_started_ns),
                    }
                )
                raise ProductRouteError("HOST_KEY_PIN_UNSTABLE")
            self.readiness_receipt["host_key_stable"] = True
            address = current_address
            known_hosts.write_bytes(current_host_key)
            self.destination = f"{macos.ACCOUNT}@{address}"
            self.readiness_receipt["auth_start_elapsed_ms"] = self._elapsed_ms(
                readiness_started_ns
            )
            login = self.ssh(
                f"ssh-login-readiness-{attempt}",
                "/usr/bin/sw_vers -productVersion",
                timeout=20,
                phase="readiness",
            )
            if login.returncode == 0:
                self.connection_ready = True
                self.readiness_receipt = {
                    **self.readiness_receipt,
                    "outcome": "PASS",
                    "classification": "OK",
                    "attempts": attempt,
                    "last_failure": last_classification,
                    "stderr_classes": last_stderr_classes,
                    "elapsed_ms": self._elapsed_ms(readiness_started_ns),
                }
                break
            last_classification, last_stderr_classes = _classify_ssh_result(login)
            self.readiness_receipt = {
                **self.readiness_receipt,
                "outcome": last_classification,
                "classification": last_classification,
                "attempts": attempt,
                "stderr_classes": last_stderr_classes,
                "elapsed_ms": self._elapsed_ms(readiness_started_ns),
            }
            if last_classification == "AUTHENTICATION_DENIED":
                raise ProductRouteError("SSH_AUTHENTICATION_DENIED")
            if last_classification == "HOST_KEY_REJECTED":
                raise ProductRouteError("SSH_HOST_KEY_REJECTED")
            if login.returncode != 255:
                raise ProductRouteError("SSH_VERSION_PROBE_COMMAND_FAILED")
            if attempt < SSH_READINESS_ATTEMPTS:
                time.sleep(SSH_READINESS_RETRY_SECONDS)
        else:
            self.readiness_receipt = {
                **self.readiness_receipt,
                "outcome": (
                    "TRANSIENT_CONNECTION_EXHAUSTED"
                    if last_classification == "TRANSIENT_CONNECTION"
                    else "SSH_READINESS_UNPROVEN"
                ),
                "classification": last_classification,
                "attempts": SSH_READINESS_ATTEMPTS,
                "last_failure": last_classification,
                "stderr_classes": last_stderr_classes,
                "elapsed_ms": self._elapsed_ms(readiness_started_ns),
            }
            raise ProductRouteError(
                "SSH_READINESS_TRANSIENT_EXHAUSTED"
                if last_classification == "TRANSIENT_CONNECTION"
                else "SSH_READINESS_UNPROVEN"
            )
        os_name = login.stdout.decode("utf-8", "replace").strip()
        arch = self.ssh("guest-arch", "/usr/bin/uname -m")
        if arch.returncode != 0 or arch.stdout.decode("utf-8", "replace").strip() != "arm64":
            raise ProductRouteError("GUEST_ARCH_NOT_ARM64")
        uid = macos._remote_uid(self.ssh)
        if uid is None or uid == 0:
            raise ProductRouteError("GUEST_UID_UNAVAILABLE_OR_ROOT")
        account = self.ssh("guest-account", "/usr/bin/id -un")
        console_uid = self.ssh("guest-console-uid", "/usr/bin/stat -f %u /dev/console")
        try:
            console_value = int(console_uid.stdout.decode("utf-8", "replace").strip())
        except ValueError:
            console_value = None
        if (
            account.returncode != 0
            or account.stdout.decode("utf-8", "replace").strip() != macos.ACCOUNT
            or console_value != uid
        ):
            raise ProductRouteError("LOGGED_IN_LAB_UID_MISMATCH")
        self.workspace = macos._workspace_path()
        nonce = secrets.token_hex(24)
        folder = shlex.quote(self.workspace)
        marker = shlex.quote(self.workspace + "/.pdx-lease")
        self.workspace_proof = _ssh_script(
            f"/bin/test ! -L {folder}",
            f'/bin/test "$(/usr/bin/stat -f "%u %Lp" {folder})" = "{uid} 700"',
            f"/usr/bin/grep -Fqx {shlex.quote(nonce)} {marker}",
        )
        self.workspace_creation_attempted = True
        self.workspace_state = "UNKNOWN"
        created = self.ssh(
            "workspace-create",
            _ssh_script(
                f"/bin/mkdir -m 700 {folder}",
                f"/usr/bin/printf '%s\\n' {shlex.quote(nonce)} > {marker}",
            ),
            phase="workspace",
        )
        workspace_state = self.probe_workspace_state("workspace-create-verify")
        if workspace_state == "OWNED":
            self.workspace_created = True
        elif workspace_state == "ABSENT" and created.returncode != 0:
            raise ProductRouteError("GUEST_DIRECTORY_CREATE_FAILED")
        elif workspace_state == "ABSENT":
            raise ProductRouteError("GUEST_DIRECTORY_CREATE_NOT_DURABLE")
        else:
            raise ProductRouteError("GUEST_WORKSPACE_OWNERSHIP_UNPROVEN")
        self.capabilities = {
            "host-key": "PASS",
            "host-only": "PASS",
            "ssh": "PASS",
            "guest-os": os_name[:64],
            "arch": "arm64",
            "guest-uid": uid,
            "logged-in-uid": "PASS",
            "ssh-readiness": "PASS",
            "workspace": self.workspace_state,
        }
        return self

    def ssh(self, case, script, *, timeout=30, phase="operation"):
        try:
            result = self.run_argv(
                ["/usr/bin/ssh", *self.ssh_options, self.destination, script],
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            self._note(case, None, phase=phase)
            raise
        except OSError:
            self._note(case, None, phase=phase)
            raise
        self._note(case, result, phase=phase)
        return result

    def probe_workspace_state(self, case):
        if self.workspace is None or self.workspace_proof is None:
            self.workspace_state = "UNKNOWN"
            return self.workspace_state
        folder = shlex.quote(self.workspace)
        command = (
            f"if /bin/test ! -e {folder} && /bin/test ! -L {folder}; then "
            "/usr/bin/printf '%s\\n' PDX_WORKSPACE_ABSENT; "
            f"elif {self.workspace_proof}; then "
            "/usr/bin/printf '%s\\n' PDX_WORKSPACE_OWNED; "
            "else /usr/bin/printf '%s\\n' PDX_WORKSPACE_UNPROVEN; /bin/false; fi"
        )
        try:
            result = self.ssh(case, command, phase="workspace-proof")
        except (OSError, subprocess.TimeoutExpired):
            self.workspace_state = "UNKNOWN"
            return self.workspace_state
        output = result.stdout.decode("utf-8", "replace").strip()
        if result.returncode == 0 and output == "PDX_WORKSPACE_ABSENT":
            self.workspace_state = "ABSENT"
        elif result.returncode == 0 and output == "PDX_WORKSPACE_OWNED":
            self.workspace_state = "OWNED"
        else:
            self.workspace_state = "UNKNOWN"
        return self.workspace_state

    def scan_workspace_processes(self, case):
        """Return only on a complete process snapshot; transport errors are UNKNOWN."""
        try:
            result = self.ssh(
                case,
                "/bin/ps -ww -axo pid=,ppid=,lstart=,command=",
                timeout=20,
            )
        except (OSError, subprocess.TimeoutExpired):
            self.process_scan_status = "UNKNOWN"
            self.process_scan = {"status": "UNKNOWN", "processes": []}
            return self.process_scan
        if result.returncode != 0:
            self.process_scan_status = "UNKNOWN"
            self.process_scan = {"status": "UNKNOWN", "processes": []}
            return self.process_scan
        processes = [
            process
            for process in _parse_ps_snapshot(result.stdout)
            if self.workspace and self.workspace in process["command"]
        ]
        self.process_scan_status = "PROVEN"
        self.process_scan = {"status": "PROVEN", "processes": processes}
        self.processes = processes
        return self.process_scan

    def verify_process_fingerprint(self, process):
        case = f"process-fingerprint-{process['pid']}"
        try:
            result = self.ssh(
                case,
                f"/bin/ps -ww -p {process['pid']} -o ppid=,lstart=,command=",
                timeout=15,
            )
        except subprocess.TimeoutExpired:
            return "UNKNOWN"
        if result.returncode != 0:
            return "ABSENT"
        observed = _parse_ps_fingerprint(result.stdout, process["pid"])
        if observed is None:
            return "UNKNOWN"
        return "MATCH" if observed["fingerprint"] == process["fingerprint"] else "MISMATCH"

    def process_product_tree(self, scan):
        if not hasattr(self, "product_app"):
            return []
        return [
            process
            for process in scan.get("processes", [])
            if self.product_app in process["command"]
        ]

    def sftp_upload(self, name, local_path, remote_path, expected_sha):
        if not str(remote_path).startswith(self.workspace.rstrip("/") + "/"):
            raise ProductRouteError("SFTP_REMOTE_PATH_ESCAPE")
        batch = (
            f"put {macos._sftp_quote(local_path)} {macos._sftp_quote(remote_path)}\n"
        ).encode("utf-8")
        result = self.run_argv(
            ["/usr/bin/sftp", *self.ssh_options, "-b", "-", self.destination],
            timeout=180,
            data=batch,
        )
        self._note("sftp-upload-" + name, result)
        if result.returncode != 0:
            raise ProductRouteError("SFTP_UPLOAD_FAILED_" + name)
        remote = self.ssh(
            "sftp-upload-hash-" + name,
            f"/usr/bin/shasum -a 256 {shlex.quote(str(remote_path))}",
        )
        observed = remote.stdout.decode("utf-8", "replace").split()
        if remote.returncode != 0 or not observed or observed[0] != expected_sha:
            raise ProductRouteError("SFTP_UPLOAD_DIGEST_MISMATCH_" + name)
        self.uploaded[name] = expected_sha
        return str(remote_path)

    def sftp_export(self, name, remote_path, *, expected_size=None, expected_sha=None):
        if not str(remote_path).startswith(self.workspace.rstrip("/") + "/"):
            raise ProductRouteError("SFTP_REMOTE_PATH_ESCAPE")
        stat_result = self.ssh(
            "artifact-stat-" + name,
            f"/usr/bin/stat -f '%z %HT' {shlex.quote(str(remote_path))}",
        )
        fields = stat_result.stdout.decode("utf-8", "replace").strip().split(maxsplit=1)
        try:
            size = int(fields[0])
        except (IndexError, ValueError) as error:
            raise ProductRouteError("ARTIFACT_STAT_INVALID_" + name) from error
        if size <= 0 or size > 8 * 1024 * 1024 or len(fields) != 2 or not fields[1].startswith("Regular File"):
            raise ProductRouteError("ARTIFACT_NOT_BOUNDED_REGULAR_FILE_" + name)
        digest_result = self.ssh(
            "artifact-sha-" + name,
            f"/usr/bin/shasum -a 256 {shlex.quote(str(remote_path))}",
        )
        digest_fields = digest_result.stdout.decode("utf-8", "replace").split()
        if digest_result.returncode != 0 or not digest_fields or not HEX_SHA256.fullmatch(digest_fields[0]):
            raise ProductRouteError("ARTIFACT_GUEST_DIGEST_UNAVAILABLE_" + name)
        digest = digest_fields[0]
        if expected_size is not None and size != expected_size:
            raise ProductRouteError("ARTIFACT_SIZE_MISMATCH_" + name)
        if expected_sha is not None and digest != expected_sha:
            raise ProductRouteError("ARTIFACT_DIGEST_MISMATCH_" + name)
        local = self.attempt_dir / name
        batch = f"get {macos._sftp_quote(str(remote_path))} {macos._sftp_quote(local)}\n".encode()
        result = self.run_argv(
            ["/usr/bin/sftp", *self.ssh_options, "-b", "-", self.destination],
            timeout=180,
            data=batch,
        )
        self._note("sftp-export-" + name, result)
        if result.returncode != 0 or not local.is_file() or local.is_symlink():
            raise ProductRouteError("SFTP_EXPORT_FAILED_" + name)
        payload = local.read_bytes()
        if len(payload) != size or hashlib.sha256(payload).hexdigest() != digest:
            try:
                local.unlink()
            except OSError:
                pass
            raise ProductRouteError("SFTP_EXPORT_DIGEST_MISMATCH_" + name)
        return {"bytes": size, "sha256": digest}

    def prepare(self, input_paths: dict):
        if self.workspace is None:
            raise ProductRouteError("TRANSPORT_NOT_CONNECTED")
        inputs_dir = self.workspace + "/inputs"
        extract_dir = self.workspace + "/extract"
        assembly_dir = self.workspace + "/product"
        created = self.ssh(
            "workspace-layout",
            _ssh_script(
                f"/bin/mkdir -m 700 {shlex.quote(inputs_dir)}",
                f"/bin/mkdir -m 700 {shlex.quote(extract_dir)}",
                f"/bin/mkdir -m 700 {shlex.quote(assembly_dir)}",
                f"/bin/mkdir -m 700 {shlex.quote(extract_dir + '/runtime')}",
                f"/bin/mkdir -m 700 {shlex.quote(extract_dir + '/assets')}",
            ),
        )
        if created.returncode != 0:
            raise ProductRouteError("GUEST_STAGING_CREATE_FAILED")
        remote = {}
        for name in INPUT_NAMES:
            remote[name] = self.sftp_upload(
                name,
                input_paths[name],
                f"{inputs_dir}/{name}",
                INPUT_PINS[name].sha256,
            )
        extracted_runtime = self.ssh(
            "extract-stock-runtime",
            _ssh_script(
                f"/usr/bin/ditto -x -k {shlex.quote(remote['runtime_zip'])} {shlex.quote(extract_dir + '/runtime')}",
                "/usr/bin/true",
            ),
            timeout=180,
        )
        extracted_assets = self.ssh(
            "extract-product-assets",
            _ssh_script(
                f"/usr/bin/ditto -x -k {shlex.quote(remote['assets_zip'])} {shlex.quote(extract_dir + '/assets')}",
                "/usr/bin/true",
            ),
            timeout=120,
        )
        if extracted_runtime.returncode != 0 or extracted_assets.returncode != 0:
            raise ProductRouteError("GUEST_ARCHIVE_EXTRACTION_FAILED")
        runtime_app = f"{extract_dir}/runtime/{self.layout['runtime_root']}"
        product_app = f"{assembly_dir}/Electron.app"
        copied = self.ssh(
            "assemble-stock-runtime",
            _ssh_script(
                f"/bin/cp -R {shlex.quote(runtime_app)} {shlex.quote(product_app)}",
                f"/bin/test -x {shlex.quote(product_app + '/Contents/MacOS/Electron')}",
            ),
            timeout=120,
        )
        if copied.returncode != 0:
            raise ProductRouteError("STOCK_RUNTIME_COPY_FAILED")
        asset_prefix = self.layout["asset_prefix"]
        asset_source = f"{extract_dir}/assets"
        if asset_prefix:
            asset_source += "/" + asset_prefix
        asset_dest = product_app + "/Contents/Resources/app"
        asset_command = _ssh_script(
            f"/bin/mkdir -m 700 {shlex.quote(asset_dest)}",
            f"/bin/cp -R {shlex.quote(asset_source)}/. {shlex.quote(asset_dest)}/",
            f"/bin/cp {shlex.quote(remote['package_wrapper'])} {shlex.quote(asset_dest + '/package.json')}",
            f"/bin/test -f {shlex.quote(asset_dest + '/dist-electron/main.js')}",
            f"/bin/test -f {shlex.quote(asset_dest + '/dist-electron/preload.js')}",
        )
        assembled = self.ssh("assemble-product-assets", asset_command, timeout=120)
        if assembled.returncode != 0:
            raise ProductRouteError("PRODUCT_ASSET_OVERLAY_FAILED")
        link_commands = [f"/bin/test -L {shlex.quote(product_app + '/Contents/Frameworks/' + item['path'].split('/Contents/Frameworks/', 1)[1])}" for item in self.layout["framework_links"]]
        link_commands.extend(
            f"/bin/test \"$(/usr/bin/readlink {shlex.quote(product_app + '/Contents/Frameworks/' + item['path'].split('/Contents/Frameworks/', 1)[1])})\" = {shlex.quote(item['target'])}"
            for item in self.layout["framework_links"]
        )
        links = self.ssh("verify-framework-links", _ssh_script(*link_commands))
        if links.returncode != 0:
            raise ProductRouteError("STOCK_RUNTIME_FRAMEWORK_LINK_NOT_PRESERVED")
        self.product_app = product_app
        self.product_executable = product_app + "/Contents/MacOS/Electron"
        self.layout_ready = True
        return {
            "stock-runtime": "PASS",
            "framework-links": EXACT_FRAMEWORK_LINKS,
            "product-assets": "PASS",
            "package-wrapper": "PASS",
        }

    def start_mock(self):
        check_mock_port(self.ssh)
        mock_path = f"{self.workspace}/inputs/mock"
        log_path = f"{self.workspace}/mock.log"
        discovered = self.ssh(
            "mock-python-discovery",
            "/usr/bin/xcrun --find python3",
        )
        candidate = discovered.stdout.decode("utf-8", "replace").strip()
        if (
            discovered.returncode == 0
            and "\n" not in candidate
            and _approved_mock_python(candidate)
        ):
            python_executable = candidate
            python_source = "XCRUN"
        else:
            python_executable = MOCK_PYTHON_STOCK_FALLBACK
            python_source = "STOCK_FALLBACK"
        prepared = self.ssh(
            "mock-prepare",
            f"/bin/chmod 700 {shlex.quote(mock_path)}",
        )
        if prepared.returncode != 0:
            raise ProductRouteError("MOCK_PREPARE_FAILED")
        started = self.ssh(
            "mock-start",
            f"/usr/bin/nohup {shlex.quote(python_executable)} {shlex.quote(mock_path)} "
            f"> {shlex.quote(log_path)} 2>&1 & /bin/echo $!",
        )
        pid_text = started.stdout.decode("utf-8", "replace").strip()
        if started.returncode != 0 or not pid_text.isdigit():
            raise ProductRouteError("MOCK_START_NOT_ACKNOWLEDGED")
        pid = int(pid_text)
        self.processes.append({"pid": pid, "path": mock_path, "kind": "mock"})
        identity = {
            "started": None,
            "fingerprint": None,
            "initial_fingerprint": None,
            "transitions": 0,
        }

        def reject(case, classification):
            self.actions.append(
                {
                    "case": case,
                    "phase": "mock-process-identity",
                    "exit": None,
                    "classification": classification,
                }
            )
            raise ProductRouteError(classification)

        def require_owned_process(case):
            current = self.scan_workspace_processes(case)
            if current["status"] != "PROVEN":
                reject(case, "MOCK_PROCESS_STATE_UNKNOWN")
            current_matches = [
                process for process in current["processes"] if process["pid"] == pid
            ]
            if not current_matches:
                reject(case, "MOCK_PROCESS_ABSENT")
            if len(current_matches) != 1:
                reject(case, "MOCK_PROCESS_IDENTITY_DUPLICATE")
            process = current_matches[0]
            _script_identity, issue = _mock_script_identity(process, mock_path)
            if issue is not None:
                reject(case, issue)
            if not process["started"]:
                reject(case, "MOCK_PROCESS_BIRTH_UNAVAILABLE")
            if identity["started"] is None:
                identity["started"] = process["started"]
                identity["fingerprint"] = process["fingerprint"]
                identity["initial_fingerprint"] = process["fingerprint"]
            elif process["started"] != identity["started"]:
                reject(case, "MOCK_PROCESS_BIRTH_MISMATCH")
            elif process["fingerprint"] != identity["fingerprint"]:
                if identity["transitions"] >= MOCK_PROCESS_STARTUP_TRANSITIONS:
                    reject(case, "MOCK_PROCESS_TRANSITION_UNBOUNDED")
                identity["transitions"] += 1
                identity["fingerprint"] = process["fingerprint"]
            return process

        require_owned_process("mock-process-snapshot")

        backoff = MOCK_HEALTH_INITIAL_BACKOFF_SECONDS
        for attempt in range(1, MOCK_HEALTH_ATTEMPTS + 1):
            require_owned_process(f"mock-process-readiness-{attempt}")
            health_case = "mock-health" if attempt == 1 else f"mock-health-retry-{attempt - 1}"
            health = self.ssh(health_case, mock_health_command())
            require_owned_process(f"mock-process-response-{attempt}")
            if health.returncode == 0:
                _mock_health_response(health.stdout)
                check_mock_listener(
                    self.ssh,
                    pid,
                    case=f"mock-listener-check-{attempt}",
                )
                require_owned_process(f"mock-process-final-{attempt}")
                break
            if not _mock_health_not_ready(health):
                raise ProductRouteError("MOCK_HEALTH_FAILED")
            if attempt == MOCK_HEALTH_ATTEMPTS:
                raise ProductRouteError("MOCK_HEALTH_NOT_READY")
            time.sleep(backoff)
            backoff = min(MOCK_HEALTH_MAX_BACKOFF_SECONDS, backoff * 2)
        return {
            "pid": pid,
            "start_fingerprint": identity["fingerprint"],
            "initial_fingerprint": identity["initial_fingerprint"],
            "startup_transitions": identity["transitions"],
            "startup_identity": (
                "SAME_PID_APPROVED_EXEC"
                if identity["transitions"]
                else "STABLE"
            ),
            "python_source": python_source,
            "bind": "127.0.0.1:3001",
            "health": "PASS",
        }

    def run_profile(self, profile_index: int):
        profile_name = "primary" if profile_index == 1 else "secondary"
        profile_dir = f"{self.workspace}/profiles/{profile_name}"
        prepare_profile = self.ssh(
            "profile-create-" + profile_name,
            _ssh_script(
                f"/bin/mkdir -p {shlex.quote(self.workspace + '/profiles')}",
                f"/bin/mkdir -m 700 {shlex.quote(profile_dir)}",
            ),
        )
        if prepare_profile.returncode != 0:
            raise ProductRouteError("PROFILE_CREATE_FAILED_" + profile_name)
        helper_path = self.attempt_dir / "macos-product-guest-helper.py"
        helper_payload = PRODUCT_GUEST_HELPER.encode("utf-8")
        temporary = helper_path.with_name("." + helper_path.name + "-" + secrets.token_hex(6))
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(helper_payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, helper_path)
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass
        helper_sha = hashlib.sha256(helper_payload).hexdigest()
        remote_helper = self.workspace + "/macos-product-guest-helper.py"
        self.sftp_upload("guest_helper_" + profile_name, helper_path, remote_helper, helper_sha)
        summary_name = f"{profile_name}-profile-summary.json"
        remote_summary = f"{self.workspace}/{summary_name}"
        remote_capture = f"{self.workspace}/capture-{profile_name}.png"
        flags = [
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-breakpad",
            "--no-first-run",
        ]
        self.product_launch_attempted = True
        try:
            result = self.ssh(
                "product-helper-" + profile_name,
                " ".join(
                    [
                        "/usr/bin/python3",
                        shlex.quote(remote_helper),
                        shlex.quote(self.workspace),
                        shlex.quote(self.product_app),
                        shlex.quote(profile_dir),
                        shlex.quote(remote_summary),
                        shlex.quote(remote_capture),
                        *map(shlex.quote, flags),
                    ]
                ),
                timeout=180,
            )
        except subprocess.TimeoutExpired as error:
            scan = self.scan_workspace_processes("product-timeout-process-scan")
            raise ProductRouteError(
                "GUEST_HELPER_TIMEOUT_PROCESS_STATE_" + scan["status"]
            ) from error
        scan = self.scan_workspace_processes("product-post-helper-process-scan")
        if scan["status"] != "PROVEN":
            raise ProductRouteError("GUEST_HELPER_EXIT_PROCESS_STATE_UNKNOWN")
        living_product = self.process_product_tree(scan)
        if result.returncode != 0:
            raise ProductRouteError(
                "GUEST_HELPER_EXIT_UNPROVEN"
                + ("_WITH_LIVE_PRODUCT_PROCESS" if living_product else "")
            )
        if living_product:
            raise ProductRouteError("PRODUCT_PROCESS_SURVIVED_HELPER")
        summary_record = self.sftp_export(summary_name, remote_summary)
        try:
            summary = json.loads((self.attempt_dir / summary_name).read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ProductRouteError("PRODUCT_SUMMARY_INVALID") from error
        if summary_record["bytes"] > MAX_JSON_BYTES or not isinstance(summary, dict):
            raise ProductRouteError("PRODUCT_SUMMARY_INVALID")
        self.helper_summaries.append(summary)
        passed, error = evaluate_profile(summary)
        capture = None
        if summary.get("capture", {}).get("status") == "PASS":
            expected_size = summary["capture"].get("bytes")
            expected_sha = summary["capture"].get("sha256")
            capture = self.sftp_export(
                "capture.png" if profile_index == 1 else f"capture-{profile_name}.png",
                remote_capture,
                expected_size=expected_size,
                expected_sha=expected_sha,
            )
        return {
            "profile": profile_name,
            "case_id": CASE_ID,
            "status": "READY" if passed else "BLOCKED",
            "passed": passed,
            "error": error,
            "summary": summary,
            "capture": capture,
            "summary_record": summary_record,
            "permissions": dict(summary.get("permissions") or {}),
            "product_process": {
                "pid": summary.get("product_pid"),
                "start_fingerprint": summary.get("product_start_fingerprint"),
            },
            "privacy": {
                "payload_logs_exported": False,
                "credentials_used": False,
                "external_services_used": False,
            },
        }

    def request_task_owned_shutdown(self):
        if self.controller.get("vm_started_by_task") is not True:
            self.shutdown_request = "NOT_APPLICABLE"
            return self.shutdown_request
        if not self.connection_ready:
            self.shutdown_request = "NOT_READY"
            return self.shutdown_request
        try:
            shutdown = self.ssh(
                "guest-graceful-shutdown",
                "/usr/bin/sudo -n /sbin/shutdown -h now",
                timeout=20,
                phase="power",
            )
            if shutdown.returncode == 0:
                self.shutdown_request = "requested"
            else:
                stderr = shutdown.stderr.decode("utf-8", "replace").lower()
                self.shutdown_request = (
                    "rejected"
                    if any(
                        token in stderr
                        for token in ("sudo", "password", "denied", "not allowed", "no tty")
                    )
                    else "uncertain"
                )
        except (OSError, subprocess.TimeoutExpired):
            self.shutdown_request = "uncertain"
        return self.shutdown_request

    def cleanup(self):
        if not self.workspace_creation_attempted:
            self.guest_cleanup = "NO_WORKSPACE_CREATED"
            self.cleanup_receipt = {
                "status": "PASS",
                "workspace_preserved": False,
                "workspace_attempted": False,
                "process_scan": "NO_WORKSPACE_ATTEMPTED",
                "reason": "NO_WORKSPACE_ATTEMPTED",
            }
            self.request_task_owned_shutdown()
            return "PASS"
        if self.workspace is None or self.workspace_proof is None:
            self.guest_cleanup = "PENDING"
            self.cleanup_receipt = {
                "status": "PENDING",
                "workspace_preserved": True,
                "workspace_attempted": True,
                "process_scan": "OWNERSHIP_PROOF_MISSING",
                "reason": "WORKSPACE_TRACKER_INCOMPLETE",
            }
            return self.guest_cleanup
        workspace_state = self.probe_workspace_state("cleanup-workspace-state")
        if workspace_state == "ABSENT":
            self.guest_cleanup = "PASS"
            self.cleanup_receipt = {
                "status": "PASS",
                "workspace_preserved": False,
                "workspace_attempted": True,
                "workspace_created": self.workspace_created,
                "workspace_state": "ABSENT",
                "process_scan": "NO_WORKSPACE_PATH",
                "reason": "WORKSPACE_ABSENCE_PROVEN",
            }
            self.request_task_owned_shutdown()
            return self.guest_cleanup
        if workspace_state != "OWNED":
            self.guest_cleanup = "PENDING"
            self.cleanup_receipt = {
                "status": "PENDING",
                "workspace_preserved": True,
                "workspace_attempted": True,
                "workspace_created": self.workspace_created,
                "workspace_state": workspace_state,
                "process_scan": "NOT_RUN",
                "reason": "WORKSPACE_STATE_UNPROVEN",
            }
            return self.guest_cleanup
        absent_proven = False
        try:
            for _ in range(3):
                scan = self.scan_workspace_processes("cleanup-process-scan")
                if scan["status"] != "PROVEN":
                    break
                if not scan["processes"]:
                    absent_proven = True
                    break
                mismatch = False
                for process in scan["processes"]:
                    verdict = self.verify_process_fingerprint(process)
                    if verdict == "ABSENT":
                        continue
                    if verdict != "MATCH":
                        mismatch = True
                        break
                    killed = self.ssh(
                        "cleanup-process-%d" % process["pid"],
                        f"/bin/kill -TERM {process['pid']}",
                        timeout=15,
                    )
                    if killed.returncode not in {0, 1}:
                        mismatch = True
                        break
                if mismatch:
                    break
                time.sleep(0.5)
            if not absent_proven:
                scan = self.scan_workspace_processes("cleanup-process-absence-scan")
                absent_proven = scan["status"] == "PROVEN" and not scan["processes"]
        except (OSError, subprocess.TimeoutExpired):
            absent_proven = False
        if not absent_proven:
            self.guest_cleanup = "PENDING"
            self.cleanup_receipt = {
                "status": "PENDING",
                "workspace_preserved": True,
                "workspace_attempted": True,
                "workspace_created": self.workspace_created,
                "workspace_state": self.workspace_state,
                "process_scan": self.process_scan_status,
                "processes": list(self.process_scan.get("processes", [])),
                "reason": "EXACT_PROCESS_ABSENCE_UNPROVEN",
            }
            return self.guest_cleanup
        try:
            removed = self.ssh(
                "cleanup-files",
                _ssh_script(
                    self.workspace_proof,
                    f"/bin/rm -rf {shlex.quote(self.workspace)}",
                ),
                timeout=30,
                phase="cleanup",
            )
            final_state = self.probe_workspace_state("cleanup-verify")
        except (OSError, subprocess.TimeoutExpired):
            self.guest_cleanup = "PENDING"
            self.cleanup_receipt = {
                "status": "PENDING",
                "workspace_preserved": True,
                "workspace_attempted": True,
                "workspace_created": self.workspace_created,
                "workspace_state": "UNKNOWN",
                "process_scan": "PROVEN_ABSENT",
                "reason": "WORKSPACE_REMOVAL_UNPROVEN",
            }
            return self.guest_cleanup
        cleanup_ok = final_state == "ABSENT"
        self.guest_cleanup = "PASS" if cleanup_ok else "PENDING"
        self.cleanup_receipt = {
            "status": self.guest_cleanup,
            "workspace_preserved": not cleanup_ok,
            "workspace_attempted": True,
            "workspace_created": self.workspace_created,
            "workspace_state": final_state,
            "process_scan": "PROVEN_ABSENT",
            "removal_exit": removed.returncode,
            "reason": "WORKSPACE_ABSENCE_PROVEN" if cleanup_ok else "WORKSPACE_REMOVAL_UNPROVEN",
        }
        if cleanup_ok:
            self.request_task_owned_shutdown()
        return self.guest_cleanup

    def close(self):
        if self.scratch is not None:
            self.scratch.cleanup()


def evaluate_profile(summary: dict):
    """Accept only positive UI-only evidence; never infer authentication."""
    if summary.get("error_code"):
        return False, str(summary["error_code"])
    if summary.get("status") not in {None, "READY"}:
        return False, "PRODUCT_PROFILE_STATUS_" + str(summary.get("status"))
    privacy = summary.get("privacy")
    visibility = summary.get("window_visibility")
    accessibility_readiness = summary.get("accessibility_readiness")
    checks = {
        "case-id": summary.get("case_id") in {None, CASE_ID},
        "startup-complete": summary.get("startup_complete"),
        "renderer-did-finish-load": summary.get("renderer_did_finish_load"),
        "login-route": summary.get("login_route_http_status") == 200,
        "login-root": summary.get("login_root_present") is True,
        "login-route-loaded": summary.get("login_route_loaded") is True,
        "exact-pid": isinstance(summary.get("product_pid"), int) and summary.get("product_pid") > 0,
        "start-fingerprint": isinstance(summary.get("product_start_fingerprint"), str)
        and bool(HEX_SHA256.fullmatch(summary["product_start_fingerprint"])),
        "exact-window": isinstance(summary.get("window_id"), int) and summary.get("window_id") > 0,
        "visible-window": summary.get("window_visible") is True,
        "window-visibility-receipt": isinstance(visibility, dict)
        and visibility.get("schema_version") == 1
        and visibility.get("source")
        in {CUA_WINDOW_VISIBILITY_SOURCE, NATIVE_WINDOW_VISIBILITY_SOURCE}
        and visibility.get("status") == "YES"
        and visibility.get("pid") == summary.get("product_pid")
        and visibility.get("window_id") == summary.get("window_id")
        and visibility.get("pid_match") is True
        and visibility.get("window_match") is True
        and visibility.get("on_screen") is True,
        "accessibility-readiness": isinstance(accessibility_readiness, dict)
        and accessibility_readiness.get("schema_version") == 1
        and accessibility_readiness.get("source") == "cua_get_window_state_elements_readiness_v1"
        and accessibility_readiness.get("status") == "PASS"
        and accessibility_readiness.get("pid") == summary.get("product_pid")
        and accessibility_readiness.get("window_id") == summary.get("window_id")
        and accessibility_readiness.get("pid_match") is True
        and accessibility_readiness.get("window_match") is True
        and isinstance(accessibility_readiness.get("attempts"), int)
        and 1 <= accessibility_readiness["attempts"] <= 6
        and isinstance(accessibility_readiness.get("element_count"), int)
        and accessibility_readiness["element_count"] > 0,
        "interactive-ui": summary.get("interactive_ui") is True,
        "capture": isinstance(summary.get("capture"), dict)
        and summary["capture"].get("status") == "PASS"
        and isinstance(summary["capture"].get("bytes"), int)
        and 0 < summary["capture"]["bytes"] <= 8 * 1024 * 1024
        and isinstance(summary["capture"].get("sha256"), str)
        and bool(HEX_SHA256.fullmatch(summary["capture"]["sha256"])),
        "cleanup": summary.get("cleanup") == "PASS",
        "synthetic-auth-not-claimed": summary.get("synthetic_authentication_outcome")
        == "NOT_CLAIMED"
        and summary.get("authenticated_login") is not True,
        "payload-logs-not-exported": isinstance(privacy, dict)
        and privacy.get("payload_logs_exported") is False,
    }
    for name, passed in checks.items():
        if passed:
            continue
        if name == "capture" and isinstance(summary.get("capture"), dict):
            status = summary["capture"].get("status")
            return False, "UI_GATE_" + str(status or "CAPTURE_UNAVAILABLE")
        if name == "interactive-ui" and summary.get("accessibility_status") not in {None, "PASS"}:
            return False, "UI_GATE_" + str(summary["accessibility_status"])
        if name == "accessibility-readiness" and isinstance(accessibility_readiness, dict):
            return False, "UI_GATE_AX_" + str(
                accessibility_readiness.get("status") or "RECEIPT_INVALID"
            )
        return False, "PRODUCT_EVIDENCE_MISSING_" + name.replace("-", "_").upper()
    return True, None


def _atomic_host_json(path: Path, payload: dict) -> dict:
    path = Path(path)
    temporary = path.with_name("." + path.name + "-" + secrets.token_hex(8) + ".tmp")
    encoded = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
    )
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
    return {"bytes": len(encoded), "sha256": hashlib.sha256(encoded).hexdigest()}


def _profile_receipt(profile: dict) -> dict:
    summary = profile.get("summary") or {}
    return {
        "profile": profile["profile"],
        "status": profile["status"],
        "error_code": profile.get("error"),
        "startup_complete": summary.get("startup_complete") is True,
        "renderer_did_finish_load": summary.get("renderer_did_finish_load") is True,
        "login_route_loaded": summary.get("login_route_loaded") is True,
        "login_route_http_status": summary.get("login_route_http_status"),
        "login_root_present": summary.get("login_root_present") is True,
        "window_id": summary.get("window_id"),
        "window_visible": summary.get("window_visible") is True,
        "interactive_ui": summary.get("interactive_ui") is True,
        "permissions": dict(summary.get("permissions") or {}),
        "process": {
            "pid": summary.get("product_pid"),
            "start_fingerprint": summary.get("product_start_fingerprint"),
            "tree": list(summary.get("process_tree") or []),
        },
        "capture": dict(summary.get("capture") or {}),
        "guest_summary": profile.get("summary_record"),
        "privacy": dict(profile.get("privacy") or {}),
    }


def _case_summary(result: dict, controller: dict) -> dict:
    return {
        "schema_version": 1,
        "case_id": CASE_ID,
        "recipe": RECIPE,
        "status": "READY" if result.get("passed") is True else "BLOCKED",
        "error_code": result.get("error"),
        "controller": {
            "reservation_id": controller.get("reservation_id"),
            "runner": controller.get("runner"),
            "lab_environment": controller.get("lab_environment"),
            "secondary_enabled": controller.get("secondary_enabled"),
        },
        "profiles": [_profile_receipt(profile) for profile in result.get("profiles", [])],
        "secondary_profile": result.get("secondary_profile", "NOT_REQUIRED"),
        "mock": dict(result.get("mock") or {}),
        "cleanup": result.get("cleanup"),
        "cleanup_receipt": dict(result.get("cleanup_receipt") or {}),
        "synthetic_authentication_outcome": "NOT_CLAIMED",
        "privacy": {
            "payload_logs_exported": False,
            "credentials_used": False,
            "external_services_used": False,
            "host_foreground_used": False,
        },
    }


def _empty_result():
    return {
        "schema_version": SCHEMA_VERSION,
        "case_id": CASE_ID,
        "recipe": RECIPE,
        "passed": False,
        "cleanup": "PASS",
        "product_live": False,
        "workspace_created": False,
        "accepted_run_status": "NOT_CLAIMED",
        "synthetic_authentication_outcome": "NOT_CLAIMED",
        "evidence_class": "GUEST_LIVE_UI_ONLY",
        "error": None,
        "profiles": [],
        "artifacts": {},
        "actions": [],
        "lifecycle": {
            "phase": "INITIALIZED",
            "first_error": None,
            "timeline": [],
        },
        "cleanup_receipt": {"status": "NOT_RUN", "workspace_preserved": True},
        "capabilities": {
            "adapter": "macos-electron-r4d-ui-v1",
            "authority": "FAIL_CLOSED",
            "artifact-transfer": "NOT_RUN",
            "job-submission": "NOT_RUN",
            "gui": "NOT_RUN",
            "guest-cleanup": "NOT_RUN",
        },
    }


def _new_transport(context, case, layout):
    return GuestTransport(context, case, layout)


def execute(context):
    """Run one UI-only R4D case from a task-started or BOSS-attached VM."""
    result = _empty_result()
    transport = None
    packet = context.get("packet") if isinstance(context, dict) else None
    controller = context.get("controller_context") if isinstance(context, dict) else None

    def mark(phase, status=None, **details):
        result["lifecycle"]["phase"] = phase
        event = {"phase": phase, "at_ns": time.monotonic_ns()}
        if status is not None:
            event["status"] = status
            result["lifecycle"][phase] = status
        if details:
            event.update(details)
        result["lifecycle"]["timeline"].append(event)

    try:
        if not isinstance(context, dict):
            raise ProductRouteError("CONTEXT_REQUIRED")
        required = {
            "packet",
            "uuid",
            "task_dir",
            "room_root",
            "lab_environment",
            "attempt_dir",
            "inputs",
            "run_utm",
            "controller_context",
        }
        if set(context) != required:
            raise ProductRouteError("EXACT_ADAPTER_CONTEXT_REQUIRED")
        validate_for_start(packet, controller)
        if context["uuid"] != RUNNER_UUID:
            raise ProductRouteError("UUID_MISMATCH")
        if context["lab_environment"] != LAB_ENVIRONMENT:
            raise ProductRouteError("LAB_ENVIRONMENT_MISMATCH")
        if not callable(context["run_utm"]):
            raise ProductRouteError("RUN_UTM_NOT_CALLABLE")
        attempt_dir = Path(context["attempt_dir"])
        if not attempt_dir.is_dir() or attempt_dir.is_symlink():
            raise ProductRouteError("ATTEMPT_DIR_REQUIRED")
        if _controller_execution_mode(controller) == ATTACHED_R4D_MODE:
            result["execution_mode"] = ATTACHED_R4D_MODE
            result["vm_power"] = "started"
            result["power_actions"] = "NONE"
        result["capabilities"]["authority"] = "PASS"
        mark("STATIC_AND_AUTHORITY_PASS", "PASS")
        input_records, case = inspect_inputs(context)
        result["capabilities"]["input-integrity"] = "PASS"
        result["capabilities"]["artifact-transfer"] = "READY"
        result["inputs"] = input_records
        mark("INPUTS_VERIFIED", "PASS")
        transport = _new_transport(context, case, case)
        transport.connect()
        result["workspace_attempted"] = transport.workspace_creation_attempted
        result["workspace_created"] = transport.workspace_created
        result["connection_receipt"] = dict(transport.readiness_receipt)
        result["capabilities"].update(transport.capabilities)
        result["capabilities"].update(transport.prepare(case["paths"]))
        mark("ASSEMBLY_READY", "PASS")
        mock = transport.start_mock()
        result["mock"] = mock
        result["capabilities"]["mock-health"] = "PASS"
        mark("MOCK_READY", "PASS")
        profile_limit = 2 if controller["secondary_enabled"] else 1
        for index in range(1, profile_limit + 1):
            profile = transport.run_profile(index)
            result["profiles"].append(profile)
            if index == 1 and profile.get("capture"):
                result["artifacts"]["capture.png"] = profile["capture"]
            mark(
                f"PROFILE_{index}_{profile['status']}",
                profile["status"],
                profile=profile["profile"],
                error_code=profile.get("error"),
            )
            if not profile["passed"]:
                result["error"] = profile["error"]
                break
        if profile_limit == 1:
            result["secondary_profile"] = "SKIPPED_BY_CONTROLLER_RESOURCE_POLICY"
        primary = result["profiles"][0] if result["profiles"] else None
        if primary is not None:
            summary = primary["summary"]
            result["capabilities"].update(
                {
                    "startup-complete": "PASS" if summary.get("startup_complete") else "NOT_PROVEN",
                    "renderer": "PASS" if summary.get("renderer_did_finish_load") else "NOT_PROVEN",
                    "login-route": "PASS" if summary.get("login_route_http_status") == 200 else "NOT_PROVEN",
                    "login-root": "PASS" if summary.get("login_root_present") is True else "NOT_PROVEN",
                    "exact-pid": "PASS" if isinstance(summary.get("product_pid"), int) else "NOT_PROVEN",
                    "exact-window": "PASS" if isinstance(summary.get("window_id"), int) else "NOT_PROVEN",
                    "window-visibility": (
                        "PASS"
                        if summary.get("window_visibility", {}).get("status") == "YES"
                        else "NOT_PROVEN"
                    ),
                    "window-visibility-source": summary.get(
                        "window_visibility", {}
                    ).get("source", "NOT_PROVEN"),
                    "gui": "PASS" if primary["passed"] else "BLOCKED",
                    "capture": summary.get("capture", {}).get("status", "MISSING"),
                }
            )
        else:
            result["capabilities"]["gui"] = "FAIL"
        result["product_live"] = bool(result["profiles"])
    except (ProductRouteError, OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired) as error:
        if isinstance(error, subprocess.TimeoutExpired):
            result["error"] = result["error"] or "GUEST_OPERATION_TIMEOUT"
        elif isinstance(error, ProductRouteError):
            result["error"] = result["error"] or str(error)
        else:
            result["error"] = result["error"] or type(error).__name__
        result["lifecycle"]["first_error"] = result["error"]
        mark("BLOCKED", "BLOCKED", error_code=result["error"])
    finally:
        if transport is not None:
            result["workspace_attempted"] = getattr(
                transport, "workspace_creation_attempted", False
            )
            result["workspace_created"] = getattr(transport, "workspace_created", False)
            readiness = getattr(transport, "readiness_receipt", None)
            if isinstance(readiness, dict):
                result["connection_receipt"] = dict(readiness)
            try:
                result["cleanup"] = transport.cleanup()
            except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired):
                result["cleanup"] = "PENDING"
                transport.guest_cleanup = "PENDING"
            result["actions"] = list(getattr(transport, "actions", []))
            result["capabilities"]["guest-cleanup"] = getattr(
                transport, "guest_cleanup", "PENDING"
            )
            result["cleanup_receipt"] = dict(getattr(transport, "cleanup_receipt", {}))
            if hasattr(transport, "shutdown_request"):
                result["capabilities"]["shutdown-request"] = transport.shutdown_request
            mark("CLEANUP_" + result["cleanup"], result["cleanup"])
            try:
                transport.close()
            except (OSError, TypeError, ValueError):
                result["error"] = result["error"] or "TRANSPORT_CLOSE_FAILED"
        else:
            result["capabilities"]["guest-cleanup"] = "NO_WORKSPACE_CREATED"
    profiles_ok = bool(result["profiles"]) and all(profile.get("passed") is True for profile in result["profiles"])
    required_secondary = controller.get("secondary_enabled") is True if isinstance(controller, dict) else False
    secondary_ok = not required_secondary or len(result["profiles"]) == 2
    base_passed = bool(
        result["error"] is None
        and profiles_ok
        and secondary_ok
        and result["cleanup"] == "PASS"
        and "capture.png" in result["artifacts"]
    )
    result["passed"] = base_passed
    if isinstance(controller, dict) and isinstance(context, dict):
        attempt_dir = context.get("attempt_dir")
        if attempt_dir is not None and Path(attempt_dir).is_dir() and not Path(attempt_dir).is_symlink():
            summary_payload = _case_summary(result, controller)
            result["case_receipt"] = summary_payload
            try:
                result["artifacts"]["product-summary.json"] = _atomic_host_json(
                    Path(attempt_dir) / "product-summary.json",
                    summary_payload,
                )
            except OSError as error:
                result["error"] = result["error"] or "CASE_SUMMARY_WRITE_FAILED"
                result["passed"] = False
    result["passed"] = bool(result["passed"] and "product-summary.json" in result["artifacts"])
    result["accepted_run_status"] = "UI_ONLY_CASE_APPROVED" if result["passed"] else "NOT_CLAIMED"
    if result["passed"]:
        result["capabilities"]["adapter"] = "VERIFIED_EXACT_CASE"
    return result


# This helper is intentionally deterministic. It accepts no packet text, uses
# no credentials, launches only the supplied app, and performs passive capture.
PRODUCT_GUEST_HELPER = r'''#!/usr/bin/python3
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import signal
import stat
import subprocess
import sys
import time

DRIVER = Path("/Applications/CuaDriver.app/Contents/MacOS/cua-driver")
DRIVER_SHA256 = "95adb77a094b5bf58ef9b544945b91629b2b5b62809ae90266f1023659669b56"
STARTUP_LOG_PREFIX = "[startup] "
MAX_STARTUP_LOG_BYTES = 1024 * 1024
MAX_STARTUP_LINE_BYTES = 16 * 1024
LOGIN_ROUTE_STARTUP_TIMEOUT_SECONDS = 20
LOGIN_ROUTE_POLL_SECONDS = 0.25
LOGIN_ROUTE_MAX_BODY_BYTES = 1024 * 1024
LOOPBACK_HOSTS = {"127.0.0.1", "::1"}
NATIVE_VISIBILITY_COMPILE_TIMEOUT_SECONDS = 30
NATIVE_VISIBILITY_PROBE_TIMEOUT_SECONDS = 5
NATIVE_VISIBILITY_MAX_OUTPUT_BYTES = 16 * 1024
AX_READINESS_SOURCE = "cua_get_window_state_elements_readiness_v1"
AX_READINESS_MAX_ATTEMPTS = 6
AX_READINESS_POLL_SECONDS = 0.25
AX_READINESS_CALL_TIMEOUT_SECONDS = 5
NATIVE_WINDOW_VISIBILITY_SOURCE = "cgwindowlist_onscreen_exact_pid_window_v1"
NATIVE_WINDOW_VISIBILITY_EXIT_CODES = {
    "YES": 0,
    "NO": 3,
    "CANNOT_VERIFY": 2,
}
NATIVE_WINDOW_VISIBILITY_SWIFT = r"""import CoreGraphics
import Darwin
import Foundation

let sourceTag = "cgwindowlist_onscreen_exact_pid_window_v1"

func emit(
    _ status: String,
    _ reason: String,
    _ pid: Int32?,
    _ windowID: Int?,
    _ pidMatch: Bool,
    _ windowMatch: Bool
) -> Never {
    var payload: [String: Any] = [
        "schema_version": 1,
        "source": sourceTag,
        "status": status,
        "reason": reason,
        "pid_match": pidMatch,
        "window_match": windowMatch,
        "on_screen": status == "YES",
    ]
    if let pid = pid {
        payload["pid"] = Int(pid)
    }
    if let windowID = windowID {
        payload["window_id"] = windowID
    }
    let data = (try? JSONSerialization.data(
        withJSONObject: payload,
        options: [.sortedKeys]
    )) ?? Data("{}".utf8)
    FileHandle.standardOutput.write(data)
    FileHandle.standardOutput.write(Data("\n".utf8))
    switch status {
    case "YES":
        exit(0)
    case "NO":
        exit(3)
    default:
        exit(2)
    }
}

let arguments = CommandLine.arguments
guard arguments.count == 3,
      let targetPID = Int32(arguments[1]),
      let targetWindowID = Int(arguments[2]),
      targetPID > 0,
      targetWindowID > 0 else {
    emit(
        "CANNOT_VERIFY",
        "INVALID_EXACT_PID_WINDOW_ARGUMENTS",
        nil,
        nil,
        false,
        false
    )
}

let options: CGWindowListOption = [
    .optionOnScreenOnly,
    .excludeDesktopElements,
]
guard let windows = CGWindowListCopyWindowInfo(options, kCGNullWindowID)
        as? [[String: Any]] else {
    emit(
        "CANNOT_VERIFY",
        "WINDOW_LIST_UNAVAILABLE",
        targetPID,
        targetWindowID,
        false,
        false
    )
}

var pidSeen = false
var exactMatches = 0
for window in windows {
    guard let ownerPID = (
        window[kCGWindowOwnerPID as String] as? NSNumber
    )?.int32Value,
    let windowID = (
        window[kCGWindowNumber as String] as? NSNumber
    )?.intValue else {
        continue
    }
    if ownerPID == targetPID {
        pidSeen = true
    }
    if ownerPID == targetPID && windowID == targetWindowID {
        exactMatches += 1
    }
}

if exactMatches == 1 {
    emit(
        "YES",
        "EXACT_PID_WINDOW_ON_SCREEN",
        targetPID,
        targetWindowID,
        true,
        true
    )
}
if exactMatches == 0 {
    emit(
        "NO",
        "EXACT_PID_WINDOW_NOT_ON_SCREEN",
        targetPID,
        targetWindowID,
        pidSeen,
        false
    )
}
emit(
    "CANNOT_VERIFY",
    "DUPLICATE_EXACT_PID_WINDOW",
    targetPID,
    targetWindowID,
    true,
    true
)
"""


def run(*args, timeout=30, env=None):
    try:
        return subprocess.run(
            [str(x) for x in args],
            capture_output=True,
            timeout=timeout,
            check=False,
            env=env,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return subprocess.CompletedProcess(args, 124, b"", str(exc).encode())


def write_json(path, payload):
    path = Path(path)
    tmp = path.with_name("." + path.name + ".tmp")
    tmp.write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def process_command(pid):
    result = run("/bin/ps", "-p", str(pid), "-o", "command=", timeout=10)
    return result.stdout.decode("utf-8", "replace") if result.returncode == 0 else ""


def process_identity(pid):
    result = run("/bin/ps", "-p", str(pid), "-o", "ppid=,lstart=,command=", timeout=10)
    fields = result.stdout.decode("utf-8", "replace").strip().split(None, 6)
    if result.returncode != 0 or len(fields) != 7:
        return None
    payload = "\0".join((str(pid), " ".join(fields[1:6]), fields[6]))
    return {
        "pid": pid,
        "ppid": int(fields[0]),
        "started": " ".join(fields[1:6]),
        "command": fields[6],
        "fingerprint": hashlib.sha256(payload.encode("utf-8", "replace")).hexdigest(),
    }


def process_map():
    result = run("/bin/ps", "-axo", "pid=,command=", timeout=10)
    values = {}
    if result.returncode == 0:
        for line in result.stdout.decode("utf-8", "replace").splitlines():
            fields = line.strip().split(maxsplit=1)
            if len(fields) == 2 and fields[0].isdigit():
                values[int(fields[0])] = fields[1]
    return values


def png_dimensions(data):
    if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR":
        return None
    width = int.from_bytes(data[16:20], "big")
    height = int.from_bytes(data[20:24], "big")
    return (width, height) if width > 0 and height > 0 else None


def driver_call(tool, values, screenshot=None, timeout=30):
    args = ["call", tool, json.dumps(values), "--socket", str(SOCKET)]
    if screenshot:
        args.extend(["--screenshot-out-file", str(screenshot)])
    result = run(str(DRIVER), *args, timeout=timeout)
    try:
        payload = json.loads(result.stdout.decode("utf-8", "replace")) if result.stdout else {}
    except ValueError:
        payload = {}
    payload["_rc"] = result.returncode
    return payload


def accessibility_readiness_receipt(
    status,
    reason,
    pid,
    window_id,
    *,
    attempts,
    element_count=None,
    pid_match=False,
    window_match=False,
):
    return {
        "schema_version": 1,
        "source": AX_READINESS_SOURCE,
        "status": status,
        "reason": reason,
        "pid": pid,
        "window_id": window_id,
        "pid_match": pid_match is True,
        "window_match": window_match is True,
        "attempts": attempts,
        "element_count": element_count,
    }


def wait_for_accessible_elements(
    target,
    *,
    accessibility,
    call_driver=None,
    sleep_function=None,
    max_attempts=AX_READINESS_MAX_ATTEMPTS,
):
    call_driver = call_driver or driver_call
    sleep_function = sleep_function or time.sleep
    pid = target.get("pid")
    window_id = target.get("window_id")

    def receipt(status, reason, attempts, *, element_count=None, pid_match=False, window_match=False):
        return accessibility_readiness_receipt(
            status,
            reason,
            pid,
            window_id,
            attempts=attempts,
            element_count=element_count,
            pid_match=pid_match,
            window_match=window_match,
        )

    if accessibility is not True:
        return receipt(
            "DENIED",
            "ACCESSIBILITY_PERMISSION_DENIED",
            0,
        )
    if (
        not isinstance(pid, int)
        or isinstance(pid, bool)
        or pid <= 0
        or not isinstance(window_id, int)
        or isinstance(window_id, bool)
        or window_id <= 0
    ):
        return receipt(
            "IDENTITY_MISMATCH",
            "INVALID_EXACT_PID_WINDOW",
            0,
        )

    bounded_attempts = max(1, min(int(max_attempts), AX_READINESS_MAX_ATTEMPTS))
    request = {
        **target,
        "tree_format": "elements",
        "include_accessibility_tree": True,
        "include_screenshot": False,
        "max_elements": 100,
    }
    for attempt in range(1, bounded_attempts + 1):
        payload = call_driver(
            "get_window_state",
            request,
            timeout=AX_READINESS_CALL_TIMEOUT_SECONDS,
        )
        if not isinstance(payload, dict) or payload.get("_rc") != 0:
            return receipt(
                "DRIVER_ERROR",
                "CUA_DRIVER_CALL_FAILED",
                attempt,
            )
        response_pid = payload.get("pid", pid)
        response_window_id = payload.get("window_id", window_id)
        pid_matches = response_pid == pid and not isinstance(response_pid, bool)
        window_matches = (
            response_window_id == window_id
            and not isinstance(response_window_id, bool)
        )
        if not pid_matches or not window_matches:
            return receipt(
                "IDENTITY_MISMATCH",
                "CUA_RESPONSE_IDENTITY_MISMATCH",
                attempt,
                pid_match=pid_matches,
                window_match=window_matches,
            )
        if "elements" not in payload or not isinstance(payload.get("elements"), list):
            return receipt(
                "ABSENT",
                "ACCESSIBILITY_ELEMENTS_ABSENT",
                attempt,
                pid_match=True,
                window_match=True,
            )
        element_count = len(payload["elements"])
        if element_count > 0:
            return receipt(
                "PASS",
                "ACCESSIBILITY_ELEMENTS_READY",
                attempt,
                element_count=element_count,
                pid_match=True,
                window_match=True,
            )
        if attempt < bounded_attempts:
            sleep_function(AX_READINESS_POLL_SECONDS)
    return receipt(
        "EMPTY",
        "ACCESSIBILITY_TREE_EMPTY_AFTER_BOUNDED_WAIT",
        bounded_attempts,
        element_count=0,
        pid_match=True,
        window_match=True,
    )


def visibility_receipt(
    status,
    reason,
    pid,
    window_id,
    *,
    source=NATIVE_WINDOW_VISIBILITY_SOURCE,
    pid_match=False,
    window_match=False,
    on_screen=False,
):
    return {
        "schema_version": 1,
        "source": source,
        "status": status,
        "reason": reason,
        "pid": pid,
        "window_id": window_id,
        "pid_match": pid_match is True,
        "window_match": window_match is True,
        "on_screen": on_screen is True,
    }


def native_window_visibility(root, pid, window_id, run_function=None):
    runner = run_function or run
    failed = lambda reason: visibility_receipt(
        "CANNOT_VERIFY",
        reason,
        pid,
        window_id,
    )
    try:
        root = Path(root).resolve(strict=True)
        probe_root = root / "native-window-visibility"
        if probe_root.is_symlink():
            return failed("PROBE_DIRECTORY_UNSAFE")
        probe_root.mkdir(mode=0o700, exist_ok=True)
        if probe_root.resolve(strict=True).parent != root:
            return failed("PROBE_DIRECTORY_UNSAFE")
        cache_paths = {
            "tmp": probe_root / "tmp",
            "home": probe_root / "home",
            "cache": probe_root / "cache",
            "swift": probe_root / "swift-module-cache",
            "clang": probe_root / "clang-module-cache",
        }
        for path in cache_paths.values():
            path.mkdir(mode=0o700, exist_ok=True)
        source_path = probe_root / "native-window-visibility.swift"
        binary_path = probe_root / "native-window-visibility-probe"
        temporary_binary = binary_path.with_suffix(".tmp")
        source_path.write_text(
            NATIVE_WINDOW_VISIBILITY_SWIFT,
            encoding="utf-8",
        )
        source_path.chmod(0o600)
        for path in (binary_path, temporary_binary):
            try:
                path.unlink()
            except FileNotFoundError:
                pass
        compiler_env = {
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": str(cache_paths["home"]),
            "TMPDIR": str(cache_paths["tmp"]),
            "XDG_CACHE_HOME": str(cache_paths["cache"]),
            "SWIFT_MODULE_CACHE_PATH": str(cache_paths["swift"]),
            "CLANG_MODULE_CACHE_PATH": str(cache_paths["clang"]),
        }
        found = runner(
            "/usr/bin/xcrun",
            "--find",
            "swiftc",
            timeout=NATIVE_VISIBILITY_PROBE_TIMEOUT_SECONDS,
            env=compiler_env,
        )
        compiler = found.stdout.decode("utf-8", "replace").strip()
        if (
            found.returncode != 0
            or "\n" in compiler
            or not os.path.isabs(compiler)
            or os.path.basename(compiler) != "swiftc"
        ):
            return failed("SWIFTC_DISCOVERY_FAILED")
        sdk_found = runner(
            "/usr/bin/xcrun",
            "--sdk",
            "macosx",
            "--show-sdk-path",
            timeout=NATIVE_VISIBILITY_PROBE_TIMEOUT_SECONDS,
            env=compiler_env,
        )
        sdk_path = sdk_found.stdout.decode("utf-8", "replace").strip()
        if (
            sdk_found.returncode != 0
            or "\n" in sdk_path
            or not os.path.isabs(sdk_path)
        ):
            return failed("MACOSX_SDK_DISCOVERY_FAILED")
        compiler_env["SDKROOT"] = sdk_path
        compiled = runner(
            compiler,
            "-sdk",
            sdk_path,
            str(source_path),
            "-module-cache-path",
            str(cache_paths["swift"]),
            "-Xcc",
            "-fmodules-cache-path=" + str(cache_paths["clang"]),
            "-o",
            str(temporary_binary),
            timeout=NATIVE_VISIBILITY_COMPILE_TIMEOUT_SECONDS,
            env=compiler_env,
        )
        if compiled.returncode != 0:
            return failed(
                "COMPILER_TIMEOUT"
                if compiled.returncode == 124
                else "COMPILER_FAILED"
            )
        os.replace(temporary_binary, binary_path)
        binary_path.chmod(0o700)
        probed = runner(
            str(binary_path),
            str(pid),
            str(window_id),
            timeout=NATIVE_VISIBILITY_PROBE_TIMEOUT_SECONDS,
            env=compiler_env,
        )
    except (OSError, ValueError, TypeError, subprocess.TimeoutExpired):
        return failed("PROBE_EXECUTION_FAILED")
    if len(probed.stdout) > NATIVE_VISIBILITY_MAX_OUTPUT_BYTES:
        return failed("PROBE_OUTPUT_TOO_LARGE")
    try:
        payload = json.loads(probed.stdout.decode("utf-8", "replace"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return failed("PROBE_OUTPUT_INVALID")
    expected_keys = {
        "schema_version",
        "source",
        "status",
        "reason",
        "pid",
        "window_id",
        "pid_match",
        "window_match",
        "on_screen",
    }
    if not isinstance(payload, dict) or set(payload) != expected_keys:
        return failed("PROBE_RECEIPT_SHAPE_INVALID")
    status = payload.get("status")
    if (
        payload.get("schema_version") != 1
        or payload.get("source") != NATIVE_WINDOW_VISIBILITY_SOURCE
        or status not in NATIVE_WINDOW_VISIBILITY_EXIT_CODES
        or type(payload.get("pid")) is not int
        or type(payload.get("window_id")) is not int
        or type(payload.get("pid_match")) is not bool
        or type(payload.get("window_match")) is not bool
        or type(payload.get("on_screen")) is not bool
        or not isinstance(payload.get("reason"), str)
        or payload["pid"] != pid
        or payload["window_id"] != window_id
        or probed.returncode != NATIVE_WINDOW_VISIBILITY_EXIT_CODES[status]
    ):
        return failed("PROBE_RECEIPT_INVALID")
    if status == "YES" and not (
        payload["pid_match"]
        and payload["window_match"]
        and payload["on_screen"]
    ):
        return failed("PROBE_POSITIVE_INCOMPLETE")
    return payload


def resolve_window_visibility(
    root,
    pid,
    window_id,
    cua_window,
    *,
    run=None,
):
    if (
        not isinstance(cua_window, dict)
        or cua_window.get("pid") != pid
        or cua_window.get("window_id") != window_id
    ):
        return visibility_receipt(
            "CANNOT_VERIFY",
            "CUA_WINDOW_IDENTITY_MISMATCH",
            pid,
            window_id,
        )
    if cua_window.get("visible") is True or cua_window.get("on_screen") is True:
        return visibility_receipt(
            "YES",
            "CUA_BOOLEAN_POSITIVE",
            pid,
            window_id,
            source="cua_list_windows_bool",
            pid_match=True,
            window_match=True,
            on_screen=True,
        )
    return native_window_visibility(
        root,
        pid,
        window_id,
        run_function=run,
    )


def wait_for(read, timeout):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        value = read()
        if value:
            return value
        time.sleep(0.25)
    return None


def read_startup_log(path, limit):
    try:
        with Path(path).open("rb") as stream:
            payload = stream.read(limit)
    except OSError:
        return ""
    return payload.decode("utf-8", "replace")


def prepare_profile_runtime(profile):
    runtime_dir = Path(profile) / "r4d-runtime"
    os.mkdir(runtime_dir, 0o700)
    metadata = runtime_dir.lstat()
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or stat.S_ISLNK(metadata.st_mode)
        or stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        raise OSError("PROFILE_RUNTIME_DIR_UNSAFE")
    return runtime_dir


def pid_loopback_listeners(payload, product_pid):
    if isinstance(payload, bytes):
        text = payload.decode("utf-8", "replace")
    elif isinstance(payload, str):
        text = payload
    else:
        return []
    if not isinstance(product_pid, int) or product_pid <= 0:
        return []
    current_pid = None
    listeners = set()
    for line in text.splitlines():
        if line.startswith("p"):
            try:
                current_pid = int(line[1:])
            except ValueError:
                current_pid = None
            continue
        if current_pid != product_pid or not line.startswith("n"):
            continue
        endpoint = line[1:]
        host = None
        port_text = None
        if endpoint.startswith("127.0.0.1:"):
            host = "127.0.0.1"
            port_text = endpoint[len("127.0.0.1:"):]
        elif endpoint.startswith("[::1]:"):
            host = "::1"
            port_text = endpoint[len("[::1]:"):]
        if host not in LOOPBACK_HOSTS or not port_text or not port_text.isdigit():
            continue
        port = int(port_text)
        if 1024 <= port <= 65535 and port != 3001:
            listeners.add((host, port))
    return sorted(listeners)


def login_route_response(status, body):
    normalized_status = status if isinstance(status, int) and not isinstance(status, bool) else None
    root_present = bool(
        normalized_status == 200
        and re.search(r"id=[\"']root[\"']", body or "")
    )
    return {
        "http_status": normalized_status,
        "root_present": root_present,
    }


def read_login_route_body(path):
    try:
        with Path(path).open("rb") as stream:
            payload = stream.read(LOGIN_ROUTE_MAX_BODY_BYTES + 1)
    except OSError:
        return ""
    if len(payload) > LOGIN_ROUTE_MAX_BODY_BYTES:
        return ""
    return payload.decode("utf-8", "replace")


def probe_pid_login_route(runtime_dir, product_pid, sequence, *, run_command=None):
    run_command = run_command or run
    lsof = run_command(
        "/usr/sbin/lsof",
        "-nP",
        "-a",
        "-p",
        str(product_pid),
        "-iTCP",
        "-sTCP:LISTEN",
        "-Fpcn",
        timeout=10,
    )
    if lsof.returncode != 0:
        return None
    last = None
    for host, port in pid_loopback_listeners(lsof.stdout, product_pid):
        response_path = Path(runtime_dir) / (
            "login-route-%d-%04d-%s-%d.html"
            % (product_pid, sequence, host.replace(":", "_"), port)
        )
        try:
            response_path.unlink()
        except FileNotFoundError:
            pass
        url_host = "[%s]" % host if host == "::1" else host
        result = run_command(
            "/usr/bin/curl", "--disable", "--noproxy", "*",
            "--request", "GET", "--proto", "=http",
            "--max-redirs",
            "0",
            "--path-as-is",
            "--silent",
            "--max-time",
            "5",
            "-o",
            str(response_path),
            "-w",
            "%{http_code}",
            "http://%s:%d/example-local/login" % (url_host, port),
            timeout=10,
        )
        status = None
        if result.returncode == 0:
            status_text = result.stdout.decode("utf-8", "replace").strip()
            if status_text.isdigit():
                status = int(status_text)
        receipt = login_route_response(status, read_login_route_body(response_path))
        receipt.update({"host": host, "port": port})
        last = receipt
        if receipt["http_status"] == 200 and receipt["root_present"] is True:
            return receipt
    return last


def wait_for_pid_login_route(
    runtime_dir,
    product_pid,
    *,
    run_command=None,
    timeout=LOGIN_ROUTE_STARTUP_TIMEOUT_SECONDS,
    monotonic=None,
    sleep=None,
):
    monotonic = monotonic or time.monotonic
    sleep = sleep or time.sleep
    end = monotonic() + timeout
    sequence = 0
    last = {"http_status": None, "root_present": False}
    while monotonic() < end:
        sequence += 1
        receipt = probe_pid_login_route(
            runtime_dir,
            product_pid,
            sequence,
            run_command=run_command,
        )
        if receipt is not None:
            last = receipt
            if receipt["http_status"] == 200 and receipt["root_present"] is True:
                return receipt
        sleep(LOGIN_ROUTE_POLL_SECONDS)
    return last


def parse_startup_log(text):
    state = {
        "startup_complete": False,
        "renderer_did_finish_load": False,
        "login_route_loaded": False,
    }
    if not isinstance(text, str):
        return state
    bounded = text.encode("utf-8", "replace")[:MAX_STARTUP_LOG_BYTES]
    for line in bounded.decode("utf-8", "replace").splitlines():
        if not line.startswith(STARTUP_LOG_PREFIX):
            continue
        encoded_payload = line[len(STARTUP_LOG_PREFIX):].encode("utf-8", "replace")
        if len(encoded_payload) > MAX_STARTUP_LINE_BYTES:
            continue
        try:
            event = json.loads(encoded_payload.decode("utf-8", "replace"))
        except (ValueError, RecursionError):
            continue
        if not isinstance(event, dict):
            continue
        stage = event.get("stage")
        if stage == "renderer-did-finish-load":
            state["renderer_did_finish_load"] = True
            state["login_route_loaded"] = event.get("loginRouteLoaded") is True
        elif stage == "startup-complete":
            state["startup_complete"] = True
    return state


def main():
    global SOCKET
    if len(sys.argv) < 7:
        return 2
    root = Path(sys.argv[1]).resolve(strict=True)
    app = Path(sys.argv[2]).resolve(strict=True)
    profile = Path(sys.argv[3]).resolve(strict=True)
    summary_path = Path(sys.argv[4]).resolve(strict=False)
    capture_path = Path(sys.argv[5]).resolve(strict=False)
    flags = [value for value in sys.argv[6:] if value.startswith("--disable-") or value == "--no-first-run"]
    executable = app / "Contents" / "MacOS" / "Electron"
    summary = {
        "schema_version": 1,
        "case_id": "example-r4d-electron-macos-ui-only-v1",
        "status": "BLOCKED",
        "error_code": None,
        "startup_complete": False,
        "renderer_did_finish_load": False,
        "login_route_http_status": None,
        "login_root_present": False,
        "login_route_loaded": False,
        "window_visible": False,
        "window_visibility": visibility_receipt(
            "CANNOT_VERIFY",
            "VISIBILITY_NOT_PROBED",
            None,
            None,
        ),
        "interactive_ui": False,
        "accessibility_status": "NOT_RUN",
        "accessibility_readiness": accessibility_readiness_receipt(
            "NOT_RUN",
            "ACCESSIBILITY_READINESS_NOT_PROBED",
            None,
            None,
            attempts=0,
        ),
        "permissions": {},
        "synthetic_authentication_outcome": "NOT_CLAIMED",
        "authenticated_login": False,
        "capture": {"status": "NOT_RUN"},
        "cleanup": "PENDING",
        "product_start_fingerprint": None,
        "process_tree": [],
        "privacy": {
            "payload_logs_exported": False,
            "credentials_used": False,
            "external_services_used": False,
            "host_foreground_used": False,
        },
    }
    product_pids = []
    driver_pid = None
    driver_opened = False
    try:
        if not executable.is_file() or not os.access(executable, os.X_OK):
            summary["error"] = "BLOCKED_PRODUCT_EXECUTABLE"
            return
        info = app / "Contents" / "Info.plist"
        try:
            with info.open("rb") as stream:
                bundle = plistlib.load(stream).get("CFBundleIdentifier")
        except (OSError, ValueError, plistlib.InvalidFileException):
            bundle = None
        summary["bundle_id"] = bundle
        before = set(process_map())
        try:
            runtime_dir = prepare_profile_runtime(profile)
        except OSError:
            summary["error"] = "BLOCKED_PROFILE_RUNTIME_DIR"
            return
        stdout_log = runtime_dir / "product-stdout.log"
        stderr_log = runtime_dir / "product-stderr.log"
        env_args = [
            "--env", "ELECTRON_USER_DATA_DIR=" + str(profile),
            "--env", "ELECTRON_DESKTOP_SERVER_PORT=0",
        ]
        opened = run(
            "/usr/bin/open", "-g", "-n", *env_args,
            "--stdout", str(stdout_log), "--stderr", str(stderr_log),
            str(app), "--args", *flags,
            timeout=30,
        )
        if opened.returncode != 0:
            summary["error"] = "BLOCKED_OPEN_PRODUCT"
            return

        def new_main():
            for pid, command in process_map().items():
                if pid in before:
                    continue
                if command == str(executable) or command.startswith(str(executable) + " "):
                    return pid
            return None

        product_pid = wait_for(new_main, 20)
        if product_pid is None:
            summary["error"] = "BLOCKED_EXACT_PRODUCT_PID"
            return
        summary["product_pid"] = product_pid
        product_pids.append(product_pid)
        identity = process_identity(product_pid)
        if identity is None:
            summary["error"] = "BLOCKED_PRODUCT_START_FINGERPRINT"
            return
        summary["product_start_fingerprint"] = identity["fingerprint"]

        def log_state():
            text = ""
            remaining = MAX_STARTUP_LOG_BYTES
            for path in (stdout_log, stderr_log):
                chunk = read_startup_log(path, remaining)
                text += chunk
                remaining -= len(chunk.encode("utf-8"))
                if remaining <= 0:
                    break
            state = parse_startup_log(text)
            summary["startup_complete"] = state["startup_complete"]
            summary["renderer_did_finish_load"] = state["renderer_did_finish_load"]
            summary["login_route_loaded"] = state["login_route_loaded"]
            return summary["startup_complete"] and summary["renderer_did_finish_load"] and summary["login_route_loaded"]

        if not wait_for(log_state, 35):
            summary["error"] = "BLOCKED_STARTUP_OR_RENDERER_LOG"
            return
        for pid, command in process_map().items():
            if str(app / "Contents" / "Frameworks") in command and "Electron Helper" in command:
                product_pids.append(pid)
        summary["process_tree"] = [
            identity
            for identity in (process_identity(pid) for pid in product_pids)
            if identity is not None
        ]

        route = wait_for_pid_login_route(runtime_dir, product_pid)
        summary["login_route_http_status"] = route["http_status"]
        summary["login_root_present"] = route["root_present"]

        driver_app = Path("/Applications/CuaDriver.app")
        if not DRIVER.is_file() or hashlib.sha256(DRIVER.read_bytes()).hexdigest() != DRIVER_SHA256:
            summary["capture"] = {"status": "BLOCKED_CUA_DRIVER_IDENTITY"}
            summary["accessibility_status"] = "BLOCKED_CUA_DRIVER_IDENTITY"
            return
        SOCKET = runtime_dir / "cua.sock"
        pid_file = runtime_dir / "cua.pid"
        manifest = runtime_dir / "cua-scope.yaml"
        manifest.write_text(
            "version: 3\nexpires_after: 10m\nidle_timeout: 3m\n"
            "allow:\n  tools: [check_permissions, list_windows, get_window_state]\n"
            "resources:\n  apps:\n    - bundle_id: " + str(bundle or "unknown") + "\n"
            "      windows: all\n  files:\n    write:\n      - dir: " + str(root) +
            "\n        recursive: false\n  desktop:\n    display: false\n",
            encoding="utf-8",
        )
        started = run(
            "/usr/bin/open", "-n", "-g", str(driver_app), "--args",
            "serve", "--socket", str(SOCKET), "--pid-file", str(pid_file),
            "--permission-mode", "bounded", "--capability-manifest", str(manifest),
            "--approve-capability-manifest", "--no-overlay", "--no-automation-prompts",
            timeout=30,
        )
        driver_opened = started.returncode == 0
        if not wait_for(lambda: SOCKET.is_socket(), 10):
            summary["capture"] = {"status": "BLOCKED_CUA_DRIVER_START"}
            summary["accessibility_status"] = "BLOCKED_CUA_DRIVER_START"
            return
        if pid_file.is_file() and pid_file.read_text().strip().isdigit():
            driver_pid = int(pid_file.read_text().strip())
        permissions = driver_call("check_permissions", {"prompt": False})
        accessibility = permissions.get("accessibility") is True
        screen = permissions.get("screen_recording") is True
        summary["permissions"] = {
            "accessibility": accessibility,
            "screen_recording": screen,
            "prompted": False,
        }
        summary["accessibility_status"] = "PASS" if accessibility else "BLOCKED_ACCESSIBILITY"
        windows = driver_call("list_windows", {"pid": product_pid, "session": "r4d-ui-only"}).get("windows", [])
        matches = [
            item for item in windows
            if item.get("pid") == product_pid
            and isinstance(item.get("window_id"), int)
            and item.get("window_id", 0) > 0
        ]
        if len(matches) != 1:
            summary["capture"] = {"status": "BLOCKED_EXACT_WINDOW"}
            return
        window = matches[0]
        summary["window_id"] = window["window_id"]
        visibility = resolve_window_visibility(
            root,
            product_pid,
            window["window_id"],
            window,
        )
        summary["window_visibility"] = visibility
        summary["window_visible"] = visibility.get("status") == "YES"
        target = {"pid": product_pid, "session": "r4d-ui-only", "window_id": window["window_id"]}
        readiness = wait_for_accessible_elements(
            target,
            accessibility=accessibility,
        )
        summary["accessibility_readiness"] = readiness
        summary["interactive_ui"] = readiness.get("status") == "PASS"
        if screen:
            driver_call("get_window_state", {
                **target, "include_accessibility_tree": False, "include_screenshot": True,
                "screenshot_out_file": str(capture_path),
            })
            try:
                payload = capture_path.read_bytes()
            except OSError:
                payload = b""
            dimensions = png_dimensions(payload)
            summary["capture"] = {
                "status": "PASS" if dimensions else "BLOCKED_EXACT_WINDOW_CAPTURE",
                "method": "cua_get_window_state",
                "bytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "width": dimensions[0] if dimensions else None,
                "height": dimensions[1] if dimensions else None,
            }
        else:
            summary["capture"] = {"status": "BLOCKED_SCREEN_RECORDING"}
    except Exception as exc:
        summary["error"] = type(exc).__name__
    finally:
        product_clean = True
        for pid in reversed(product_pids):
            command = process_command(pid)
            if command and (command == str(executable) or command.startswith(str(executable) + " ") or
                            (str(app / "Contents" / "Frameworks") in command and "Electron Helper" in command)):
                try:
                    os.kill(pid, signal.SIGTERM)
                except OSError:
                    pass
        end = time.monotonic() + 8
        while time.monotonic() < end:
            alive = [pid for pid in product_pids if process_command(pid)]
            if not alive:
                break
            time.sleep(0.25)
        if any(process_command(pid) for pid in product_pids):
            product_clean = False
        if driver_opened and driver_pid is not None and process_command(driver_pid):
            run(str(DRIVER), "stop", "--socket", str(SOCKET), "--expected-pid", str(driver_pid), timeout=15)
        driver_clean = driver_pid is None or not process_command(driver_pid)
        summary["cleanup"] = "PASS" if product_clean and driver_clean else "PENDING"
        summary["error_code"] = summary.get("error_code") or summary.get("error")
        if summary["error_code"] is None:
            capture_status = summary.get("capture", {}).get("status")
            if capture_status != "PASS":
                summary["error_code"] = "UI_GATE_" + str(capture_status or "CAPTURE_UNAVAILABLE")
            elif summary.get("accessibility_status") != "PASS":
                summary["error_code"] = "UI_GATE_" + str(summary.get("accessibility_status"))
            elif summary.get("accessibility_readiness", {}).get("status") != "PASS":
                summary["error_code"] = "UI_GATE_AX_" + str(
                    summary.get("accessibility_readiness", {}).get("status")
                )
            elif summary.get("window_visibility", {}).get("status") != "YES":
                summary["error_code"] = "UI_GATE_WINDOW_VISIBILITY_UNPROVEN"
        summary["status"] = "READY" if (
            summary.get("error_code") is None
            and summary.get("startup_complete") is True
            and summary.get("renderer_did_finish_load") is True
            and summary.get("login_route_loaded") is True
            and summary.get("login_route_http_status") == 200
            and summary.get("login_root_present") is True
            and isinstance(summary.get("product_pid"), int)
            and isinstance(summary.get("window_id"), int)
            and summary.get("window_visible") is True
            and summary.get("interactive_ui") is True
            and summary.get("accessibility_readiness", {}).get("status") == "PASS"
            and summary.get("capture", {}).get("status") == "PASS"
            and summary.get("cleanup") == "PASS"
        ) else "BLOCKED"
        write_json(summary_path, summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main() or 0)
'''


__all__ = [
    "CASE_ID",
    "CUA_WINDOW_VISIBILITY_SOURCE",
    "GuestTransport",
    "INPUT_PINS",
    "NATIVE_WINDOW_VISIBILITY_EXIT_CODES",
    "NATIVE_WINDOW_VISIBILITY_SOURCE",
    "PIN_PATHS",
    "ProductRouteError",
    "PRODUCT_GUEST_HELPER",
    "RECIPE",
    "ATTACHED_R4D_MODE",
    "ATTACHED_R4D_READINESS_PHASES",
    "ATTACHED_R4D_READINESS_POLICY",
    "analyze_archives",
    "evaluate_profile",
    "execute",
    "inspect_inputs",
    "snapshot_inputs",
    "validate_controller",
    "validate_for_start",
    "validate_packet",
]
