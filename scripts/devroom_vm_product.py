"""Offline-safe Product Runner preflight for the devroom-vm-job-v1 path.

This module deliberately does not contain a VM transport. It validates an
explicit product manifest, inspects an artifact supplied by a trusted
controller, and records guest-job reconciliation state. Product execution
remains closed until a platform adapter has separate live qualification.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import struct
import zipfile


PRODUCT_MANIFEST_SCHEMA = 1
VM_JOB_PROTOCOL = "devroom-vm-job-v1"
CAPABILITY_SCHEMA = 1
MAX_ARTIFACT_BYTES = 144_204_917
MAX_EXPANDED_BYTES = 512 * 1024 * 1024
MAX_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_MANIFEST_BYTES = 256 * 1024
MAX_ARCHIVE_ENTRIES = 4096
MAX_BINARY_HEADER_BYTES = 1024 * 1024
STREAM_CHUNK_BYTES = 1024 * 1024
HEX_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
COMPONENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
ARTIFACT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._()+@-]{0,127}\Z")
WINDOWS_REVISION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@+-]{0,127}\Z")
WINDOWS_STARTUP_ROUTE = "windows-desktop-session-1-v1"
WINDOWS_STARTUP_RECIPES = frozenset({"windows-electron-arm64", "windows-qt-arm64"})
WINDOWS_STARTUP_TRANSPORT = "controller-existing-executable-v1"
WINDOWS_STARTUP_PREFIX = "C:\\ProgramData\\PDX\\Products\\"
CAPABILITY_NAMES = (
    "artifact-preflight",
    "artifact-transfer",
    "startup",
    "renderer",
    "gui-input",
    "screenshot",
    "synthetic-login",
    "e2e",
    "guest-cleanup",
)
CAPABILITY_STATUSES = frozenset({"ENFORCED", "EXACT_CASE_ONLY", "NOT_CLAIMED"})

# Exact routes may name only capabilities that their existing staging adapter
# can evaluate. The caller cannot add stages, commands, or execution claims.
EXACT_CAPABILITY_ROUTES = {
    "windows-qga-product-v1": {
        "recipe_id": "windows-electron-arm64-artifact-transfer",
        "platform": "windows",
        "framework": "electron",
        "arch": "arm64",
        "gui_session": "session-1",
        "evaluated": ("artifact-transfer",),
        "constraints": {
            "app-trust": "artifact-hash-only",
            "authorization": "exact-exclusive-launched-reservation",
            "caller-argv": "rejected",
            "egress": "not-evaluated",
        },
    },
    "macos-electron-r4d-ui-v1": {
        "recipe_id": "macos-electron-r4d-ui-v1",
        "platform": "macos",
        "framework": "electron",
        "arch": "arm64",
        "gui_session": "logged-in-lab-desktop",
        "evaluated": ("artifact-transfer", "startup", "renderer", "screenshot"),
        "constraints": {
            "app-trust": "exact-case-only",
            "authorization": "exact-exclusive-launched-reservation",
            "caller-argv": "rejected",
            "egress": "loopback-exact-case-only",
        },
    },
}


class ProductError(RuntimeError):
    pass


@dataclass(frozen=True)
class ProductRecipe:
    recipe_id: str
    version: str
    platform: str
    arch: str
    framework: str
    runner_env: str
    gui_session: str
    outputs: tuple[str, ...]
    adapter_eligible: bool = False

    @property
    def identity(self):
        value = {
            "arch": self.arch,
            "framework": self.framework,
            "gui_session": self.gui_session,
            "outputs": list(self.outputs),
            "platform": self.platform,
            "recipe_id": self.recipe_id,
            "runner_env": self.runner_env,
            "version": self.version,
        }
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(encoded).hexdigest()


PRODUCT_RECIPES = {
    recipe.recipe_id: recipe
    for recipe in (
        ProductRecipe(
            "windows-electron-arm64", "1", "windows", "arm64", "electron",
            "utm-winlab", "session-1", ("product-summary.json", "capture.png"),
        ),
        ProductRecipe(
            "windows-qt-arm64", "1", "windows", "arm64", "qt",
            "utm-winlab", "session-1", ("product-summary.json", "capture.png"),
        ),
        ProductRecipe(
            "macos-electron-arm64", "1", "macos", "arm64", "electron",
            "utm-maclab", "logged-in-lab-desktop",
            ("product-summary.json", "capture.png"),
        ),
        ProductRecipe(
            "macos-qt-arm64", "1", "macos", "arm64", "qt",
            "utm-maclab", "logged-in-lab-desktop",
            ("product-summary.json", "capture.png"),
        ),
    )
}
PRODUCT_RECIPE_IDS = frozenset(PRODUCT_RECIPES)


def _object(value, error):
    if not isinstance(value, dict):
        raise ProductError(error)
    return value


def _exact_keys(value, keys, error):
    if set(value) != set(keys):
        raise ProductError(error)


def _token(value, error):
    if not isinstance(value, str) or not COMPONENT.fullmatch(value):
        raise ProductError(error)
    return value


def _sha256(value, error):
    if not isinstance(value, str) or not HEX_SHA256.fullmatch(value):
        raise ProductError(error)
    return value


def _artifact_name(value):
    if (not isinstance(value, str) or not ARTIFACT_NAME.fullmatch(value)
            or value in {".", ".."} or "/" in value or "\\" in value):
        raise ProductError("INVALID_ARTIFACT_NAME")
    return value


def _guest_file_receipt(value, expected_name):
    value = _object(value, "JOB_RECEIPT_FILE_REQUIRED")
    _exact_keys(value, {"name", "bytes", "sha256"}, "JOB_RECEIPT_FILE_SHAPE")
    if value["name"] != expected_name:
        raise ProductError("JOB_RECEIPT_FILE_NAME_MISMATCH")
    size = value["bytes"]
    if type(size) is not int or not 0 <= size <= MAX_OUTPUT_BYTES:
        raise ProductError("JOB_RECEIPT_FILE_SIZE")
    _sha256(value["sha256"], "JOB_RECEIPT_FILE_SHA256")
    return dict(value)


def _job_receipt(value, job_id):
    value = _object(value, "JOB_RECEIPT_REQUIRED")
    _exact_keys(
        value,
        {"guest_job_id", "exit_code", "stdout", "stderr", "manifest"},
        "JOB_RECEIPT_SHAPE",
    )
    if value["guest_job_id"] != job_id or type(value["exit_code"]) is not int:
        raise ProductError("JOB_RECEIPT_REQUIRED")
    return {
        "guest_job_id": job_id,
        "exit_code": value["exit_code"],
        "stdout": _guest_file_receipt(value["stdout"], "stdout.log"),
        "stderr": _guest_file_receipt(value["stderr"], "stderr.log"),
        "manifest": _guest_file_receipt(value["manifest"], "manifest.json"),
    }


def _parse_expiry(value):
    if not isinstance(value, str):
        raise ProductError("INVALID_PRODUCT_EXPIRY")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ProductError("INVALID_PRODUCT_EXPIRY") from error
    if parsed.tzinfo is None:
        raise ProductError("INVALID_PRODUCT_EXPIRY")
    return parsed


def _safe_archive_name(value, *, directory=False):
    if (not isinstance(value, str) or not value or "\\" in value
            or any(ord(character) < 32 for character in value)):
        raise ProductError("UNSAFE_ARCHIVE_PATH")
    if value.startswith("/") or re.match(r"[A-Za-z]:", value):
        raise ProductError("UNSAFE_ARCHIVE_PATH")
    raw_parts = value[:-1].split("/") if directory and value.endswith("/") else value.split("/")
    if any(
        not part or part in {".", ".."} or ":" in part or part.endswith((".", " "))
        for part in raw_parts
    ):
        raise ProductError("UNSAFE_ARCHIVE_PATH")
    return "/".join(raw_parts)


def _safe_basename(value):
    if (not isinstance(value, str) or not value or value in {".", ".."}
            or "/" in value or "\\" in value or "\x00" in value or ":" in value):
        raise ProductError("UNSAFE_ARCHIVE_PATH")
    return value


def recipe_for(value):
    recipe = PRODUCT_RECIPES.get(value)
    if recipe is None:
        raise ProductError("UNSUPPORTED_PRODUCT_RECIPE")
    return recipe


def _capability_value(value, error):
    if not isinstance(value, str) or not value or len(value) > 128:
        raise ProductError(error)
    return value


def _capability_contract(
    *,
    route,
    recipe_id,
    platform,
    framework,
    arch,
    gui_session,
    evaluated,
    constraints,
):
    """Build one closed, JSON-safe capability description.

    Statuses describe what an adapter is allowed to evaluate. They are not
    runtime pass claims. Any stage not named by the fixed route remains
    explicitly NOT_CLAIMED.
    """
    route = _capability_value(route, "INVALID_PRODUCT_CAPABILITY_ROUTE")
    recipe_id = _token(recipe_id, "INVALID_PRODUCT_CAPABILITY_RECIPE")
    if platform not in {"windows", "macos"} or framework not in {"electron", "qt"}:
        raise ProductError("UNSUPPORTED_PRODUCT_CAPABILITY_PLATFORM")
    if arch != "arm64" or gui_session not in {
        "session-1",
        "logged-in-lab-desktop",
    }:
        raise ProductError("UNSUPPORTED_PRODUCT_CAPABILITY_CONSTRAINT")
    if (platform == "windows") != (gui_session == "session-1"):
        raise ProductError("PRODUCT_GUI_SESSION_MISMATCH")
    evaluated = tuple(evaluated)
    if len(evaluated) != len(set(evaluated)) or any(
        name not in CAPABILITY_NAMES
        or name in {"artifact-preflight", "gui-input", "synthetic-login", "e2e", "guest-cleanup"}
        for name in evaluated
    ):
        raise ProductError("UNSUPPORTED_PRODUCT_CAPABILITY_CLAIM")
    if not isinstance(constraints, dict) or not all(
        isinstance(key, str)
        and key
        and isinstance(value, str)
        and value
        for key, value in constraints.items()
    ):
        raise ProductError("INVALID_PRODUCT_CAPABILITY_CONSTRAINTS")
    statuses = {
        name: "EXACT_CASE_ONLY" if name in evaluated else "NOT_CLAIMED"
        for name in CAPABILITY_NAMES
    }
    statuses["artifact-preflight"] = "ENFORCED"
    if evaluated:
        statuses["guest-cleanup"] = "EXACT_CASE_ONLY"
    merged_constraints = {
        "artifact-integrity": "size-sha256-and-native-architecture",
        "authorization": "exclusive-launched-reservation",
        "caller-argv": "rejected",
        "runtime-isolation": "guest-profile",
        **constraints,
    }
    merged_constraints["gui-session"] = gui_session
    return {
        "schema_version": CAPABILITY_SCHEMA,
        "route": route,
        "recipe": {
            "id": recipe_id,
            "platform": platform,
            "arch": arch,
            "framework": framework,
        },
        "capabilities": statuses,
        "constraints": merged_constraints,
    }


def product_capability_contract(recipe_id):
    """Describe only the framework/platform preflight currently enforced."""
    recipe = recipe_for(recipe_id)
    return _capability_contract(
        route="product-manifest-preflight-v1",
        recipe_id=recipe.recipe_id,
        platform=recipe.platform,
        framework=recipe.framework,
        arch=recipe.arch,
        gui_session=recipe.gui_session,
        evaluated=(),
        constraints={
            "app-trust": "not-evaluated",
            "egress": "not-evaluated",
            "execution": "PRODUCT_ADAPTER_NOT_VERIFIED",
        },
    )


def exact_capability_contract(route):
    """Return the closed capability description for one reviewed route."""
    route = _capability_value(route, "UNSUPPORTED_PRODUCT_CAPABILITY_ROUTE")
    definition = EXACT_CAPABILITY_ROUTES.get(route)
    if definition is None:
        raise ProductError("UNSUPPORTED_PRODUCT_CAPABILITY_ROUTE")
    return _capability_contract(route=route, **definition)


def windows_startup_capability_contract(recipe_id):
    """Describe the shared Windows route while its GUI observer is unavailable."""
    recipe = recipe_for(recipe_id)
    if recipe_id not in WINDOWS_STARTUP_RECIPES:
        raise ProductError("UNSUPPORTED_WINDOWS_STARTUP_RECIPE")
    contract = _capability_contract(
        route=WINDOWS_STARTUP_ROUTE,
        recipe_id=recipe.recipe_id,
        platform=recipe.platform,
        framework=recipe.framework,
        arch=recipe.arch,
        gui_session=recipe.gui_session,
        evaluated=(),
        constraints={
            "app-trust": "controller-approval-required",
            "egress": "not-evaluated",
            "transport": WINDOWS_STARTUP_TRANSPORT,
        },
    )
    contract["readiness"] = {
        "status": "BLOCKED_MISSING_COMPONENT",
        "error": "WINDOWS_PRODUCT_SESSION1_OBSERVER_REQUIRED",
        "component": "windows-session1-uia-observer-v1",
    }
    return contract


def query_product_capability(packet):
    """Resolve capability metadata without changing an adapter oracle shape."""
    packet = _object(packet, "INVALID_PRODUCT_PACKET")
    vm_job = _object(packet.get("vm_job"), "PRODUCT_VM_JOB_REQUIRED")
    recipe = vm_job.get("recipe")
    if recipe in PRODUCT_RECIPES:
        return product_capability_contract(recipe)
    marker = vm_job.get("product_transport")
    if (recipe == "windows-electron-arm64-artifact-transfer"
            and isinstance(marker, dict)
            and marker.get("kind") == "windows-qga-product-v1"):
        return exact_capability_contract("windows-qga-product-v1")
    if recipe == "macos-electron-r4d-ui-v1":
        return exact_capability_contract("macos-electron-r4d-ui-v1")
    raise ProductError("UNSUPPORTED_PRODUCT_CAPABILITY_ROUTE")


def validate_product_packet(packet, *, expected_uuid=None, expected_env=None, now=None):
    packet = _object(packet, "INVALID_PRODUCT_PACKET")
    vm_job = _object(packet.get("vm_job"), "PRODUCT_VM_JOB_REQUIRED")
    recipe = recipe_for(vm_job.get("recipe"))
    if packet.get("role") != "qa" or packet.get("provider") != "deepseek":
        raise ProductError("PRODUCT_CALLER_ROLE_NOT_ELIGIBLE")
    if vm_job.get("protocol") != VM_JOB_PROTOCOL:
        raise ProductError("PRODUCT_PROTOCOL_MISMATCH")
    if expected_env is not None and recipe.runner_env != expected_env:
        raise ProductError("PRODUCT_ENVIRONMENT_MISMATCH")
    if not isinstance(packet.get("lab"), dict) or packet["lab"].get("runner") is None:
        raise ProductError("PRODUCT_RUNNER_REQUIRED")
    if expected_uuid is not None and packet["lab"]["runner"] != expected_uuid:
        raise ProductError("PRODUCT_RUNNER_MISMATCH")
    outputs = vm_job.get("outputs")
    if (not isinstance(outputs, list)
            or any(not isinstance(name, str) or name not in recipe.outputs for name in outputs)):
        raise ProductError("UNAPPROVED_PRODUCT_OUTPUT")

    manifest = _object(vm_job.get("product_manifest"), "PRODUCT_MANIFEST_REQUIRED")
    _exact_keys(
        manifest,
        {"schema_version", "recipe", "artifact", "caller", "runtime", "oracle"},
        "PRODUCT_MANIFEST_SHAPE",
    )
    if type(manifest["schema_version"]) is not int or manifest["schema_version"] != PRODUCT_MANIFEST_SCHEMA:
        raise ProductError("PRODUCT_MANIFEST_VERSION")

    recipe_record = _object(manifest["recipe"], "PRODUCT_RECIPE_REQUIRED")
    _exact_keys(recipe_record, {"id", "version", "sha256"}, "PRODUCT_RECIPE_SHAPE")
    if recipe_record["id"] != recipe.recipe_id or recipe_record["version"] != recipe.version:
        raise ProductError("PRODUCT_RECIPE_MISMATCH")
    if _sha256(recipe_record["sha256"], "PRODUCT_RECIPE_SHA256") != recipe.identity:
        raise ProductError("PRODUCT_RECIPE_SHA256_MISMATCH")

    artifact = _object(manifest["artifact"], "PRODUCT_ARTIFACT_REQUIRED")
    artifact_format = artifact.get("format")
    expected_artifact_keys = {
        "format", "name", "size", "sha256", "executable_member",
    } if artifact_format == "zip" else {"format", "name", "size", "sha256"}
    _exact_keys(artifact, expected_artifact_keys, "PRODUCT_ARTIFACT_SHAPE")
    if artifact_format not in {"zip", "file"}:
        raise ProductError("UNSUPPORTED_PRODUCT_ARTIFACT_FORMAT")
    _artifact_name(artifact["name"])
    size = artifact["size"]
    if type(size) is not int or not 0 < size <= MAX_ARTIFACT_BYTES:
        raise ProductError("PRODUCT_ARTIFACT_SIZE_LIMIT")
    _sha256(artifact["sha256"], "PRODUCT_ARTIFACT_SHA256")
    if artifact_format == "zip":
        executable_member = artifact["executable_member"]
        if _safe_archive_name(executable_member) != executable_member or executable_member.endswith("/"):
            raise ProductError("UNSAFE_PRODUCT_EXECUTABLE_MEMBER")

    caller = _object(manifest["caller"], "PRODUCT_CALLER_REQUIRED")
    _exact_keys(
        caller,
        {"task_id", "project_id", "attempt", "role", "reservation_id", "vm_uuid", "expires_at"},
        "PRODUCT_CALLER_SHAPE",
    )
    _token(caller["task_id"], "PRODUCT_CALLER_MISMATCH")
    _token(caller["project_id"], "PRODUCT_CALLER_MISMATCH")
    if caller["task_id"] != packet.get("task_id") or caller["project_id"] != packet.get("project_id"):
        raise ProductError("PRODUCT_CALLER_MISMATCH")
    if type(caller["attempt"]) is not int or caller["attempt"] != packet.get("attempt"):
        raise ProductError("PRODUCT_CALLER_MISMATCH")
    if caller["role"] != packet.get("role") or caller["vm_uuid"] != packet["lab"]["runner"]:
        raise ProductError("PRODUCT_CALLER_MISMATCH")
    _token(caller["reservation_id"], "PRODUCT_RESERVATION_REQUIRED")
    expires_at = _parse_expiry(caller["expires_at"])
    if expires_at != _parse_expiry(vm_job.get("expires_at")):
        raise ProductError("PRODUCT_EXPIRY_MISMATCH")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or expires_at <= current:
        raise ProductError("PRODUCT_EXPIRED")

    runtime = _object(manifest["runtime"], "PRODUCT_RUNTIME_REQUIRED")
    _exact_keys(runtime, {"profile_id", "workspace_id", "isolation", "gui_session"}, "PRODUCT_RUNTIME_SHAPE")
    _token(runtime["profile_id"], "INVALID_PRODUCT_PROFILE")
    _token(runtime["workspace_id"], "INVALID_PRODUCT_WORKSPACE")
    if runtime["isolation"] != "guest-profile":
        raise ProductError("PRODUCT_PROFILE_NOT_ISOLATED")
    if runtime["gui_session"] != recipe.gui_session:
        raise ProductError("PRODUCT_GUI_SESSION_MISMATCH")

    oracle = _object(manifest["oracle"], "PRODUCT_ORACLE_REQUIRED")
    _exact_keys(oracle, {"kind", "fixture_id", "backend_id", "approved", "login_required"}, "PRODUCT_ORACLE_SHAPE")
    _token(oracle["fixture_id"], "INVALID_PRODUCT_FIXTURE")
    _token(oracle["backend_id"], "INVALID_PRODUCT_BACKEND")
    if oracle["kind"] != "synthetic" or oracle["approved"] is not True:
        raise ProductError("APPROVED_SYNTHETIC_ORACLE_REQUIRED")
    if type(oracle["login_required"]) is not bool:
        raise ProductError("INVALID_LOGIN_ORACLE")
    return recipe, manifest


def _windows_guest_executable(value):
    if (not isinstance(value, str) or len(value) > 260
            or not value.startswith(WINDOWS_STARTUP_PREFIX)
            or "/" in value or "\x00" in value):
        raise ProductError("WINDOWS_PRODUCT_GUEST_EXECUTABLE_INVALID")
    relative = value[len(WINDOWS_STARTUP_PREFIX):]
    parts = relative.split("\\")
    if not parts or any(
        not part
        or part in {".", ".."}
        or ":" in part
        or part.endswith((".", " "))
        for part in parts
    ):
        raise ProductError("WINDOWS_PRODUCT_GUEST_EXECUTABLE_INVALID")
    if not parts[-1].casefold().endswith(".exe"):
        raise ProductError("WINDOWS_PRODUCT_EXECUTABLE_TYPE_REQUIRED")
    return value


def validate_windows_startup_request(packet, request):
    """Validate an exact controller approval without creating a launch plan."""
    recipe, manifest = validate_product_packet(packet)
    if recipe.recipe_id not in WINDOWS_STARTUP_RECIPES:
        raise ProductError("UNSUPPORTED_WINDOWS_STARTUP_RECIPE")
    request = _object(request, "WINDOWS_PRODUCT_STARTUP_REQUEST_REQUIRED")
    _exact_keys(
        request,
        {
            "schema_version",
            "route",
            "framework",
            "guest_executable",
            "executable_sha256",
            "artifact_revision",
            "transport",
            "reservation_id",
        },
        "WINDOWS_PRODUCT_STARTUP_REQUEST_SHAPE",
    )
    if type(request["schema_version"]) is not int or request["schema_version"] != 1:
        raise ProductError("WINDOWS_PRODUCT_STARTUP_REQUEST_VERSION")
    if request["route"] != WINDOWS_STARTUP_ROUTE:
        raise ProductError("WINDOWS_PRODUCT_STARTUP_ROUTE_MISMATCH")
    if request["framework"] != recipe.framework:
        raise ProductError("WINDOWS_PRODUCT_FRAMEWORK_MISMATCH")
    executable = _windows_guest_executable(request["guest_executable"])
    artifact = manifest["artifact"]
    executable_member = (
        artifact["executable_member"]
        if artifact["format"] == "zip"
        else artifact["name"]
    )
    artifact_basename = executable_member.replace("/", "\\").rsplit("\\", 1)[-1]
    if executable.rsplit("\\", 1)[-1].casefold() != artifact_basename.casefold():
        raise ProductError("WINDOWS_PRODUCT_EXECUTABLE_MISMATCH")
    _sha256(
        request["executable_sha256"],
        "WINDOWS_PRODUCT_EXECUTABLE_SHA256",
    )
    revision = request["artifact_revision"]
    if not isinstance(revision, str) or not WINDOWS_REVISION.fullmatch(revision):
        raise ProductError("WINDOWS_PRODUCT_REVISION_INVALID")
    transport = _object(request["transport"], "WINDOWS_PRODUCT_TRANSPORT_REQUIRED")
    _exact_keys(
        transport,
        {"kind", "receipt_sha256"},
        "WINDOWS_PRODUCT_TRANSPORT_SHAPE",
    )
    if transport["kind"] != WINDOWS_STARTUP_TRANSPORT:
        raise ProductError("WINDOWS_PRODUCT_TRANSPORT_NOT_APPROVED")
    _sha256(
        transport["receipt_sha256"],
        "WINDOWS_PRODUCT_TRANSPORT_RECEIPT_SHA256",
    )
    if request["reservation_id"] != manifest["caller"]["reservation_id"]:
        raise ProductError("WINDOWS_PRODUCT_RESERVATION_MISMATCH")
    return {
        "schema_version": 1,
        "route": WINDOWS_STARTUP_ROUTE,
        "recipe": recipe.recipe_id,
        "framework": recipe.framework,
        "guest_executable": executable,
        "executable_sha256": request["executable_sha256"],
        "artifact_revision": revision,
        "transport": dict(transport),
        "reservation_id": request["reservation_id"],
        "gui_session": recipe.gui_session,
        "runtime_isolation": manifest["runtime"]["isolation"],
        "artifact": {
            "name": artifact["name"],
            "size": artifact["size"],
            "sha256": artifact["sha256"],
            "executable_member": executable_member,
            "architecture": recipe.arch,
        },
    }


def detect_binary_architecture(stream):
    header = stream.read(MAX_BINARY_HEADER_BYTES)
    if len(header) >= 64 and header[:2] == b"MZ":
        offset = struct.unpack_from("<I", header, 0x3C)[0]
        if offset + 6 > len(header) or header[offset:offset + 4] != b"PE\0\0":
            return "invalid-pe"
        machine = struct.unpack_from("<H", header, offset + 4)[0]
        return {0xAA64: "arm64", 0x8664: "x64", 0x014C: "x86"}.get(machine, "unsupported-pe")
    if header[:4] == b"\xcf\xfa\xed\xfe" and len(header) >= 8:
        cpu = struct.unpack_from("<I", header, 4)[0]
        return {0x0100000C: "arm64", 0x01000007: "x64"}.get(cpu, "unsupported-macho")
    if header[:4] in {b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"}:
        endian = ">" if header[:4] == b"\xca\xfe\xba\xbe" else ">"
        count = struct.unpack_from(endian + "I", header, 4)[0]
        entry_size = 20 if header[:4] == b"\xca\xfe\xba\xbe" else 32
        start = 8
        if count > 32 or start + count * entry_size > len(header):
            return "invalid-fat-macho"
        architectures = set()
        for index in range(count):
            offset = start + index * entry_size
            cpu = struct.unpack_from(endian + "I", header, offset)[0]
            architectures.add({0x0100000C: "arm64", 0x01000007: "x64"}.get(cpu, "unsupported-macho"))
        if "arm64" in architectures:
            return "arm64"
        if "x64" in architectures:
            return "x64"
        return "unsupported-macho"
    return "unknown-binary"


def _validate_archive(archive, executable_member):
    seen = set()
    expanded = 0
    executable = None
    infos = archive.infolist()
    if len(infos) > MAX_ARCHIVE_ENTRIES:
        raise ProductError("PRODUCT_ARCHIVE_ENTRY_LIMIT")
    for info in infos:
        is_directory = info.is_dir()
        safe = _safe_archive_name(info.filename, directory=is_directory)
        collision_key = safe.casefold()
        if collision_key in seen:
            raise ProductError("PRODUCT_ARCHIVE_DUPLICATE_PATH")
        seen.add(collision_key)
        if info.flag_bits & 0x1:
            raise ProductError("PRODUCT_ARCHIVE_ENCRYPTED")
        file_type = (info.external_attr >> 16) & 0o170000
        if file_type == stat.S_IFLNK:
            raise ProductError("PRODUCT_ARCHIVE_SYMLINK")
        if info.file_size < 0:
            raise ProductError("PRODUCT_ARCHIVE_INVALID_SIZE")
        expanded += info.file_size
        if expanded > MAX_EXPANDED_BYTES:
            raise ProductError("PRODUCT_ARCHIVE_EXPANDED_LIMIT")
        if safe == executable_member:
            if is_directory:
                raise ProductError("PRODUCT_EXECUTABLE_MEMBER_MISSING")
            executable = info
    if executable is None:
        raise ProductError("PRODUCT_EXECUTABLE_MEMBER_MISSING")
    with archive.open(executable, "r") as member:
        architecture = detect_binary_architecture(member)
    return {
        "architecture": architecture,
        "entries": len(infos),
        "expanded_bytes": expanded,
        "executable_member": executable_member,
    }


def inspect_artifact(path, manifest, *, chunk_size=STREAM_CHUNK_BYTES):
    if type(chunk_size) is not int or chunk_size < 4096:
        raise ProductError("INVALID_STREAM_CHUNK")
    artifact = manifest["artifact"]
    recipe = recipe_for(manifest["recipe"]["id"])
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        raise ProductError("PRODUCT_ARTIFACT_UNREADABLE") from error
    with os.fdopen(fd, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode):
            raise ProductError("PRODUCT_ARTIFACT_NOT_REGULAR")
        if metadata.st_size != artifact["size"] or not 0 < metadata.st_size <= MAX_ARTIFACT_BYTES:
            raise ProductError("PRODUCT_ARTIFACT_SIZE_MISMATCH")
        digest = hashlib.sha256()
        observed = 0
        while True:
            chunk = stream.read(chunk_size)
            if not chunk:
                break
            observed += len(chunk)
            if observed > MAX_ARTIFACT_BYTES:
                raise ProductError("PRODUCT_ARTIFACT_SIZE_LIMIT")
            digest.update(chunk)
        after = os.fstat(stream.fileno())
        if (observed != artifact["size"] or after.st_size != metadata.st_size
                or after.st_mtime_ns != metadata.st_mtime_ns):
            raise ProductError("PRODUCT_ARTIFACT_CHANGED")
        if digest.hexdigest() != artifact["sha256"]:
            raise ProductError("PRODUCT_ARTIFACT_SHA256_MISMATCH")

        stream.seek(0)
        if artifact["format"] == "zip":
            try:
                with zipfile.ZipFile(stream, "r") as archive:
                    archive_result = _validate_archive(archive, artifact["executable_member"])
            except ProductError:
                raise
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError) as error:
                raise ProductError("PRODUCT_ARCHIVE_INVALID") from error
        else:
            archive_result = {
                "architecture": detect_binary_architecture(stream),
                "entries": 1,
                "expanded_bytes": observed,
                "executable_member": artifact["name"],
            }
    if archive_result["architecture"] != recipe.arch:
        raise ProductError("PRODUCT_ARCHITECTURE_MISMATCH")
    return {
        "name": artifact["name"],
        "bytes": observed,
        "sha256": digest.hexdigest(),
        "format": artifact["format"],
        "architecture": archive_result["architecture"],
        **{key: value for key, value in archive_result.items() if key != "architecture"},
    }


def _validate_reservation(reservation, manifest):
    reservation = _object(reservation, "PRODUCT_EXCLUSIVE_RESERVATION_REQUIRED")
    caller = manifest["caller"]
    recipe = recipe_for(manifest["recipe"]["id"])
    if reservation.get("state") != "launched":
        raise ProductError("PRODUCT_EXCLUSIVE_RESERVATION_REQUIRED")
    if (reservation.get("task_id") != caller["task_id"]
            or reservation.get("project_id") != caller["project_id"]
            or reservation.get("attempt") != caller["attempt"]):
        raise ProductError("PRODUCT_RESERVATION_BINDING_MISMATCH")
    claims = reservation.get("resource_claims")
    if not isinstance(claims, dict) or claims.get(f"lab:environment:{recipe.runner_env}") != "EXCLUSIVE":
        raise ProductError("PRODUCT_EXCLUSIVE_RESERVATION_REQUIRED")
    return reservation


def preflight_product(
    packet,
    artifact_path,
    *,
    expected_uuid,
    expected_env,
    reservation,
    now=None,
    chunk_size=STREAM_CHUNK_BYTES,
):
    """Inspect one approved artifact without creating a transport or guest job."""
    recipe, manifest = validate_product_packet(
        packet,
        expected_uuid=expected_uuid,
        expected_env=expected_env,
        now=now,
    )
    lease = _validate_reservation(reservation, manifest)
    if lease.get("reservation_id") not in {None, manifest["caller"]["reservation_id"]}:
        raise ProductError("PRODUCT_RESERVATION_BINDING_MISMATCH")
    observed = inspect_artifact(artifact_path, manifest, chunk_size=chunk_size)
    return {
        "schema_version": 1,
        "status": "PREFLIGHT_PASS_OFFLINE_ONLY",
        "preflight_passed": True,
        "product_passed": False,
        "product_live": False,
        "execution_eligible": False,
        "execution_error": "PRODUCT_ADAPTER_NOT_VERIFIED",
        "evidence_class": "HOST_READ_ONLY",
        "recipe": {
            "id": recipe.recipe_id,
            "version": recipe.version,
            "sha256": recipe.identity,
            "platform": recipe.platform,
            "arch": recipe.arch,
            "framework": recipe.framework,
        },
        "caller": dict(manifest["caller"]),
        "runtime": dict(manifest["runtime"]),
        "oracle": dict(manifest["oracle"]),
        "artifact": observed,
        "capability_contract": product_capability_contract(recipe.recipe_id),
    }


def execute_product(context):
    """Fail closed before reading an artifact or touching a VM transport."""
    packet = context.get("packet", {}) if isinstance(context, dict) else {}
    recipe = (
        packet.get("vm_job", {}).get("recipe")
        if isinstance(packet, dict) and isinstance(packet.get("vm_job"), dict)
        else None
    )
    if recipe in WINDOWS_STARTUP_RECIPES and isinstance(context, dict):
        if context.get("startup_request") is not None:
            from devroom_vm_windows_product import execute_windows_manifest_product
            return execute_windows_manifest_product(context)
    return {
        "passed": False,
        "cleanup": "PASS",
        "product_live": False,
        "workspace_created": False,
        "error": "PRODUCT_ADAPTER_NOT_VERIFIED",
        "recipe": recipe,
        "capabilities": {
            "adapter": "NOT_VERIFIED",
            "artifact-transfer": "NOT_RUN",
            "job-submission": "NOT_RUN",
            "gui": "NOT_RUN",
        },
    }


def _atomic_json(path, value, *, exclusive=False):
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
    temporary = path.parent / f".{path.name}-{secrets.token_hex(8)}.tmp"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        if exclusive:
            os.link(temporary, path, follow_symlinks=False)
        else:
            os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


class GuestJobStore:
    """Durable local mirror for a guest-owned job receipt."""

    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = self.root / "job.json"
        if self.root.is_symlink() or self.path.is_symlink():
            raise ProductError("UNSAFE_JOB_JOURNAL")

    def load(self):
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_MANIFEST_BYTES:
                raise ProductError("UNSAFE_JOB_JOURNAL")
            value = json.load(stream)
        if not isinstance(value, dict):
            raise ProductError("INVALID_JOB_JOURNAL")
        return value

    def _save(self, value, *, exclusive=False):
        if not isinstance(value, dict):
            raise ProductError("INVALID_JOB_JOURNAL")
        _atomic_json(self.path, value, exclusive=exclusive)

    def create(self, request):
        if not isinstance(request, dict):
            raise ProductError("INVALID_JOB_REQUEST")
        request_digest = hashlib.sha256(
            json.dumps(request, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        state = {
            "schema_version": 1,
            "job_id": secrets.token_hex(24),
            "request_sha256": request_digest,
            "status": "PREPARED",
            "submission_attempted": False,
            "submit_count": 0,
            "caller": request.get("caller"),
            "recipe": request.get("recipe"),
        }
        self._save(state, exclusive=True)
        return state

    def mark_submission_started(self):
        state = self.load()
        if state is None:
            raise ProductError("JOB_NOT_PREPARED")
        if state.get("status") != "PREPARED" or state.get("submission_attempted") is not False:
            raise ProductError("JOB_SUBMISSION_ALREADY_ATTEMPTED")
        state["status"] = "UNKNOWN"
        state["submission_attempted"] = True
        state["submit_count"] = state.get("submit_count", 0) + 1
        self._save(state)
        return state

    def record(self, job_id, status, receipt=None):
        state = self.load()
        if state is None or state.get("job_id") != job_id:
            raise ProductError("JOB_ID_MISMATCH")
        if status not in {"SUBMITTED", "RUNNING", "COMPLETED", "FAILED", "UNKNOWN"}:
            raise ProductError("INVALID_JOB_STATUS")
        if state.get("status") in {"COMPLETED", "FAILED"} and status != state["status"]:
            raise ProductError("TERMINAL_JOB_STATE")
        state["status"] = status
        if status in {"COMPLETED", "FAILED"}:
            state["receipt"] = _job_receipt(receipt, job_id)
        self._save(state)
        return state

    def reconcile(self, poll):
        state = self.load()
        if state is None:
            raise ProductError("JOB_NOT_PREPARED")
        try:
            response = poll(state["job_id"])
        except (OSError, TimeoutError, ValueError):
            return self.record(state["job_id"], "UNKNOWN")
        if not isinstance(response, dict) or response.get("job_id") != state["job_id"]:
            return self.record(state["job_id"], "UNKNOWN")
        status = response.get("status")
        if status not in {"SUBMITTED", "RUNNING", "COMPLETED", "FAILED", "UNKNOWN"}:
            return self.record(state["job_id"], "UNKNOWN")
        return self.record(state["job_id"], status, response.get("receipt"))

    def recover_never_submitted(self, proof):
        """Reopen submission only after a transport-specific absence proof."""
        state = self.load()
        if state is None:
            raise ProductError("JOB_NOT_PREPARED")
        if state.get("status") != "UNKNOWN" or state.get("submission_attempted") is not True:
            raise ProductError("SUBMISSION_ABSENCE_NOT_PROVEN")
        if (not isinstance(proof, dict) or proof.get("status") != "ABSENT_CONFIRMED"
                or proof.get("job_id") != state.get("job_id")
                or not isinstance(proof.get("transport"), str) or not proof["transport"]
                or not isinstance(proof.get("receipt_sha256"), str)
                or not HEX_SHA256.fullmatch(proof["receipt_sha256"])):
            raise ProductError("SUBMISSION_ABSENCE_NOT_PROVEN")
        state["status"] = "PREPARED"
        state["submission_attempted"] = False
        state["absence_proof"] = proof
        self._save(state)
        return state


def submit_guest_job(store, request, submit, poll):
    """Submit once and reconnect by job ID; never resubmit an UNKNOWN job."""
    state = store.load()
    if state is None:
        state = store.create(request)
    if state.get("status") in {"COMPLETED", "FAILED"}:
        return state
    if state.get("submission_attempted") is True:
        return store.reconcile(poll)
    state = store.mark_submission_started()
    try:
        response = submit(state["job_id"], request)
    except (OSError, TimeoutError, ValueError):
        return store.record(state["job_id"], "UNKNOWN")
    if not isinstance(response, dict) or response.get("job_id") != state["job_id"]:
        return store.record(state["job_id"], "UNKNOWN")
    status = response.get("status")
    if status not in {"SUBMITTED", "RUNNING", "COMPLETED", "FAILED", "UNKNOWN"}:
        status = "UNKNOWN"
    return store.record(state["job_id"], status, response.get("receipt"))
