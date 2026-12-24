#!/usr/bin/env python3
"""Inventory and select isolated local lab environments.

The command only coordinates logical reservations. It never starts, stops, or
deletes a VM/container/emulator; lifecycle actions remain explicit operator
commands recorded in the inventory.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import platform
import plistlib
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

from devroom_lease_authority import (
    LeaseAuthorityError,
    enforce_legacy_release_authority,
    enforce_legacy_reserve_authority,
)

try:
    import fcntl
except ImportError:  # pragma: no cover - macOS/Linux worker path is exercised.
    fcntl = None


SCHEMA_VERSION = 1
DEFAULT_INVENTORY = Path(__file__).resolve().parent.parent / "lab-inventory.json"
STATUS_VALUES = frozenset(
    {
        "AVAILABLE_VERIFIED",
        "AVAILABLE_UNTESTED",
        "BLOCKED",
        "UNKNOWN",
    }
)
SELECTABLE_STATUSES = frozenset({"AVAILABLE_VERIFIED", "AVAILABLE_UNTESTED"})


class LabError(RuntimeError):
    """Base class for expected lab command failures."""


class InventoryError(LabError):
    """The inventory file is malformed."""


class NoMatchError(LabError):
    """No environment matches the requested filters."""


class EnvironmentUnavailableError(LabError):
    """The requested environment is blocked or unknown."""


class ReservationConflictError(LabError):
    """Another owner already holds an active reservation."""


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def canonical_arch(value: str | None) -> str:
    normalized = (value or "").strip().lower()
    return {
        "aarch64": "arm64",
        "arm64e": "arm64",
        "amd64": "x86_64",
        "x64": "x86_64",
        "i386": "x86",
        "i686": "x86",
    }.get(normalized, normalized)


def canonical_platform(value: str | None) -> str:
    normalized = (value or "").strip().lower()
    return {
        "darwin": "macos",
        "osx": "macos",
        "win": "windows",
        "win32": "windows",
    }.get(normalized, normalized)


def normalize_capabilities(values: Iterable[str]) -> frozenset[str]:
    return frozenset(str(value).strip().lower() for value in values if str(value).strip())


def _require_string(item: dict[str, Any], key: str, owner: str) -> str:
    value = item.get(key)
    if not isinstance(value, str) or not value.strip():
        raise InventoryError(f"{owner}.{key} must be a non-empty string")
    return value


def validate_inventory(data: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise InventoryError("inventory root must be an object")
    if data.get("schema_version") != SCHEMA_VERSION:
        raise InventoryError(f"schema_version must be {SCHEMA_VERSION}")

    environments = data.get("environments")
    if not isinstance(environments, list):
        raise InventoryError("environments must be a list")

    seen: set[str] = set()
    for index, environment in enumerate(environments):
        owner = f"environments[{index}]"
        if not isinstance(environment, dict):
            raise InventoryError(f"{owner} must be an object")
        environment_id = _require_string(environment, "id", owner)
        if environment_id in seen:
            raise InventoryError(f"duplicate environment id: {environment_id}")
        seen.add(environment_id)
        _require_string(environment, "name", owner)
        _require_string(environment, "platform", owner)
        _require_string(environment, "arch", owner)
        status = _require_string(environment, "status", owner)
        if status not in STATUS_VALUES:
            raise InventoryError(f"{owner}.status is unsupported: {status}")
        capabilities = environment.get("capabilities")
        if not isinstance(capabilities, list) or not all(
            isinstance(value, str) and value.strip() for value in capabilities
        ):
            raise InventoryError(f"{owner}.capabilities must be a list of strings")

    reservations = data.setdefault("reservations", [])
    if not isinstance(reservations, list):
        raise InventoryError("reservations must be a list")
    reservation_ids: set[str] = set()
    for index, reservation in enumerate(reservations):
        owner = f"reservations[{index}]"
        if not isinstance(reservation, dict):
            raise InventoryError(f"{owner} must be an object")
        reservation_id = _require_string(reservation, "reservation_id", owner)
        if reservation_id in reservation_ids:
            raise InventoryError(f"duplicate reservation id: {reservation_id}")
        reservation_ids.add(reservation_id)
        environment_id = _require_string(reservation, "environment_id", owner)
        if environment_id not in seen:
            raise InventoryError(f"{owner} references unknown environment: {environment_id}")
        _require_string(reservation, "owner", owner)
    return data


def load_inventory(path: str | Path) -> dict[str, Any]:
    inventory_path = Path(path)
    try:
        data = json.loads(inventory_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise InventoryError(f"inventory not found: {inventory_path}") from exc
    except json.JSONDecodeError as exc:
        raise InventoryError(f"invalid inventory JSON: {inventory_path}: {exc}") from exc
    return validate_inventory(data)


def atomic_write_json(path: str | Path, data: dict[str, Any]) -> None:
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{output_path.name}.", dir=output_path.parent
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, output_path)
    except BaseException:
        temporary_path.unlink(missing_ok=True)
        raise


@contextlib.contextmanager
def inventory_lock(path: str | Path):
    """Serialize read-modify-write operations without adding a repo file."""
    if fcntl is None:
        yield
        return
    inventory_path = Path(path).resolve()
    digest = hashlib.sha256(str(inventory_path).encode("utf-8")).hexdigest()[:24]
    lock_directory = Path(tempfile.gettempdir()) / "devroom-lab-locks"
    lock_directory.mkdir(mode=0o700, exist_ok=True)
    lock_path = lock_directory / f"{digest}.lock"
    with lock_path.open("a+", encoding="utf-8") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def active_reservations(data: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        reservation
        for reservation in data.get("reservations", [])
        if not reservation.get("released_at")
    ]


def effective_status(
    environment: dict[str, Any], reservations: Sequence[dict[str, Any]]
) -> str:
    if any(
        reservation["environment_id"] == environment["id"]
        for reservation in reservations
        if not reservation.get("released_at")
    ):
        return "BUSY"
    return environment["status"]


def environment_matches(
    environment: dict[str, Any],
    *,
    platform_name: str | None = None,
    architecture: str | None = None,
    capabilities: Iterable[str] = (),
) -> bool:
    if platform_name and canonical_platform(environment["platform"]) != canonical_platform(
        platform_name
    ):
        return False
    if architecture:
        requested_arch = canonical_arch(architecture)
        supported_arches = {
            canonical_arch(environment["arch"]),
            *(
                canonical_arch(value)
                for value in environment.get("architectures", [])
                if isinstance(value, str)
            ),
        }
        if "multi" not in supported_arches and requested_arch not in supported_arches:
            return False
    requested_capabilities = normalize_capabilities(capabilities)
    return requested_capabilities.issubset(
        normalize_capabilities(environment["capabilities"])
    )


def select_environments(
    data: dict[str, Any],
    *,
    platform_name: str | None = None,
    architecture: str | None = None,
    capabilities: Iterable[str] = (),
    verified_only: bool = False,
    include_busy: bool = False,
) -> list[dict[str, Any]]:
    reservations = active_reservations(data)
    matches: list[dict[str, Any]] = []
    for environment in data["environments"]:
        status = effective_status(environment, reservations)
        advertised = environment["status"] if include_busy else status
        if advertised not in SELECTABLE_STATUSES:
            continue
        if verified_only and advertised != "AVAILABLE_VERIFIED":
            continue
        if environment_matches(
            environment,
            platform_name=platform_name,
            architecture=architecture,
            capabilities=capabilities,
        ):
            projected = dict(environment)
            projected["effective_status"] = status
            if status == "BUSY":
                reservation = next(
                    item
                    for item in reservations
                    if item["environment_id"] == environment["id"]
                )
                projected["reservation"] = {
                    key: reservation[key]
                    for key in (
                        "reservation_id",
                        "environment_id",
                        "owner",
                        "created_at",
                        "reactivated_at",
                    )
                    if key in reservation
                }
            matches.append(projected)

    status_rank = {"AVAILABLE_VERIFIED": 0, "AVAILABLE_UNTESTED": 1}
    matches.sort(
        key=lambda item: (
            item["effective_status"] == "BUSY",
            status_rank[item["status"]],
            int(item.get("priority", 100)),
            item["id"],
        )
    )
    return matches


def stable_reservation_id(environment_id: str, owner: str) -> str:
    digest = hashlib.sha256(
        f"{environment_id.strip()}\0{owner.strip().lower()}".encode("utf-8")
    ).hexdigest()
    return f"RSV-{digest[:20].upper()}"


def reserve_environment(
    data: dict[str, Any],
    *,
    environment_id: str,
    owner: str,
    purpose: str = "",
) -> tuple[dict[str, Any], bool]:
    if not owner.strip():
        raise LabError("owner must be non-empty")
    environment = next(
        (item for item in data["environments"] if item["id"] == environment_id), None
    )
    if environment is None:
        raise LabError(f"unknown environment: {environment_id}")
    if environment["status"] not in SELECTABLE_STATUSES:
        raise EnvironmentUnavailableError(
            f"environment {environment_id} is {environment['status']}"
        )

    for reservation in active_reservations(data):
        if reservation["environment_id"] != environment_id:
            continue
        if reservation["owner"] == owner:
            return reservation, False
        raise ReservationConflictError(
            f"environment {environment_id} is reserved by {reservation['owner']}"
        )

    historical = next(
        (
            reservation
            for reservation in data.get("reservations", [])
            if reservation["environment_id"] == environment_id
            and reservation["owner"] == owner
        ),
        None,
    )
    if historical is not None:
        historical["purpose"] = purpose
        historical["released_at"] = None
        historical["reactivated_at"] = utc_now()
        return historical, True

    reservation = {
        "reservation_id": stable_reservation_id(environment_id, owner),
        "environment_id": environment_id,
        "owner": owner,
        "purpose": purpose,
        "created_at": utc_now(),
        "released_at": None,
    }
    data.setdefault("reservations", []).append(reservation)
    return reservation, True


def release_reservation(
    data: dict[str, Any], *, reservation_id: str, owner: str
) -> tuple[dict[str, Any], bool]:
    reservation = next(
        (
            item
            for item in data.get("reservations", [])
            if item["reservation_id"] == reservation_id
        ),
        None,
    )
    if reservation is None:
        raise LabError(f"unknown reservation: {reservation_id}")
    if reservation["owner"] != owner:
        raise LabError("reservation owner does not match")
    if reservation.get("released_at"):
        return reservation, False
    reservation["released_at"] = utc_now()
    return reservation, True


def _run(argv: Sequence[str], timeout: float = 10) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(argv),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )


def _known_tool(name: str, candidates: Iterable[str] = ()) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for candidate in candidates:
        if Path(candidate).is_file():
            return candidate
    return None


def _read_key_value_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return values
    for line in lines:
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


def _host_environment(tools: dict[str, str]) -> dict[str, Any]:
    architecture = canonical_arch(platform.machine())
    system = canonical_platform(platform.system())
    if system == "macos":
        system_version = platform.mac_ver()[0] or platform.release()
    else:
        system_version = platform.release()
    return {
        "id": f"host-{system}-{architecture}",
        "name": f"Host {system} {architecture}",
        "kind": "host",
        "resource_mode": "SHARED",
        "platform": system,
        "arch": architecture,
        "capabilities": [
            "artifact-transfer",
            "build",
            "run",
            "test",
        ],
        "runtime_version": system_version,
        "status": "AVAILABLE_UNTESTED",
        "priority": 10,
        "tools": tools,
        "lifecycle": {
            "start": "not applicable",
            "connect": "local process",
            "artifact_transfer": "copy under a unique temporary directory",
            "shutdown": "remove only artifacts created by this probe",
        },
        "verification": {
            "bounds": "collector discovery only; run `inventory` on the target host",
            "evidence": [],
        },
    }


def _collect_docker(tools: dict[str, str]) -> dict[str, Any]:
    docker = tools.get("docker")
    entry: dict[str, Any] = {
        "id": "docker-linux-arm64",
        "name": "Docker Desktop",
        "kind": "container-runtime",
        "resource_mode": "SHARED",
        "platform": "linux",
        "arch": "arm64",
        "capabilities": [
            "artifact-transfer",
            "build",
            "run",
            "test",
            "uninstall",
        ],
        "runtime_version": None,
        "status": "UNKNOWN",
        "priority": 20,
        "lifecycle": {
            "start": "docker run --rm --pull=never <local-image>",
            "connect": "docker exec <container>",
            "artifact_transfer": "bind a unique temporary directory",
            "shutdown": "prefer --rm; never stop containers that predate the probe",
        },
        "verification": {"bounds": "collector discovery only", "evidence": []},
    }
    if not docker:
        entry["status"] = "BLOCKED"
        entry["blocked_reason"] = "docker CLI not found"
        return entry
    try:
        result = _run(
            [
                docker,
                "info",
                "--format",
                "{{json .}}",
            ],
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        entry["status"] = "BLOCKED"
        entry["blocked_reason"] = f"docker probe failed: {type(exc).__name__}"
        return entry
    if result.returncode != 0:
        entry["status"] = "BLOCKED"
        entry["blocked_reason"] = f"docker daemon unavailable (exit {result.returncode})"
        return entry
    try:
        info = json.loads(result.stdout)
    except json.JSONDecodeError:
        info = {}
    architecture = canonical_arch(info.get("Architecture"))
    if architecture:
        entry["arch"] = architecture
        entry["id"] = f"docker-{canonical_platform(info.get('OSType')) or 'linux'}-{architecture}"
    entry["runtime_version"] = info.get("ServerVersion")
    entry["server_os"] = info.get("OperatingSystem")
    entry["status"] = "AVAILABLE_UNTESTED"
    return entry


def _collect_utm(tools: dict[str, str]) -> list[dict[str, Any]]:
    utmctl = tools.get("utmctl")
    documents = Path.home() / "Library/Containers/com.utmapp.UTM/Data/Documents"
    packages = sorted(documents.glob("*.utm"))
    if not packages:
        return []

    cli_ok = False
    cli_exit: int | None = None
    if utmctl:
        try:
            result = _run([utmctl, "list"], timeout=10)
            cli_exit = result.returncode
            cli_ok = result.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            cli_ok = False

    entries: list[dict[str, Any]] = []
    for package in packages:
        config_path = package / "config.plist"
        try:
            with config_path.open("rb") as handle:
                config = plistlib.load(handle)
        except (OSError, plistlib.InvalidFileException):
            continue
        information = config.get("Information", {})
        system = config.get("System", {})
        icon = str(information.get("Icon", "")).lower()
        guest_platform = {
            "windows": "windows",
            "mac": "macos",
            "linux": "linux",
        }.get(icon, "unknown")
        architecture = canonical_arch(system.get("Architecture"))
        name = str(information.get("Name") or package.stem)
        entry: dict[str, Any] = {
            "id": f"utm-{package.stem.lower()}",
            "name": name,
            "kind": "vm",
            "backend": config.get("Backend"),
            "platform": guest_platform,
            "arch": architecture,
            "uuid": information.get("UUID"),
            "package": str(package),
            "capabilities": [
                "artifact-transfer",
                "build",
                "install",
                "run",
                "test",
                "uninstall",
            ],
            "status": "AVAILABLE_UNTESTED" if cli_ok else "BLOCKED",
            "priority": 30,
            "lifecycle": {
                "start": f"{utmctl or 'utmctl'} start {name}",
                "status": f"{utmctl or 'utmctl'} list",
                "connect": "guest-specific SSH/serial/display; discover without storing credentials",
                "shutdown": f"{utmctl or 'utmctl'} stop {name}",
            },
            "verification": {
                "bounds": "configuration and CLI discovery only; no guest login or command execution",
                "evidence": [],
            },
        }
        if not cli_ok:
            entry["blocked_reason"] = (
                f"utmctl list unavailable (exit {cli_exit})"
                if cli_exit is not None
                else "utmctl unavailable"
            )
        entries.append(entry)
    return entries


def _collect_ios_simulators(tools: dict[str, str]) -> list[dict[str, Any]]:
    simulator_root = Path.home() / "Library/Developer/CoreSimulator/Devices"
    plist_paths = sorted(simulator_root.glob("*/device.plist"))
    if not plist_paths:
        return []

    xcrun = tools.get("xcrun")
    service_ok = False
    service_exit: int | None = None
    if xcrun:
        try:
            result = _run([xcrun, "simctl", "list", "devices", "available"], timeout=10)
            service_exit = result.returncode
            service_ok = result.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            service_ok = False

    entries: list[dict[str, Any]] = []
    for plist_path in plist_paths:
        try:
            with plist_path.open("rb") as handle:
                device = plistlib.load(handle)
        except (OSError, plistlib.InvalidFileException):
            continue
        if device.get("isDeleted"):
            continue
        runtime = str(device.get("runtime", ""))
        if "SimRuntime.iOS-" not in runtime:
            continue
        udid = str(device.get("UDID"))
        name = str(device.get("name"))
        entry: dict[str, Any] = {
            "id": f"ios-sim-{udid.lower()}",
            "name": name,
            "kind": "simulator",
            "platform": "ios",
            "arch": "arm64",
            "runtime": runtime,
            "device_type": device.get("deviceType"),
            "udid": udid,
            "capabilities": [
                "artifact-transfer",
                "install",
                "launch",
                "screenshot",
                "test",
                "uninstall",
            ],
            "status": "AVAILABLE_UNTESTED" if service_ok else "BLOCKED",
            "priority": 40,
            "lifecycle": {
                "start": f"xcrun simctl boot {udid}",
                "connect": f"xcrun simctl bootstatus {udid} -b",
                "install": f"xcrun simctl install {udid} <app>",
                "launch": f"xcrun simctl launch {udid} <bundle-id>",
                "shutdown": f"xcrun simctl shutdown {udid}",
            },
            "verification": {
                "bounds": "device discovery only; preserve any already-booted device",
                "evidence": [],
            },
        }
        if not service_ok:
            entry["blocked_reason"] = (
                f"CoreSimulator service unavailable (exit {service_exit})"
                if service_exit is not None
                else "xcrun unavailable"
            )
            entry["recovery_owner"] = "BOSS"
        entries.append(entry)
    return entries


def _collect_android_avds(tools: dict[str, str]) -> list[dict[str, Any]]:
    emulator = tools.get("emulator")
    avd_root = Path.home() / ".android/avd"
    entries: list[dict[str, Any]] = []
    for ini_path in sorted(avd_root.glob("*.ini")):
        values = _read_key_value_file(ini_path)
        avd_name = ini_path.stem
        avd_path = Path(values.get("path", avd_root / f"{avd_name}.avd"))
        config = _read_key_value_file(avd_path / "config.ini")
        architecture = canonical_arch(config.get("hw.cpu.arch", "arm64"))
        target = values.get("target", "unknown")
        entry: dict[str, Any] = {
            "id": f"android-avd-{avd_name.lower()}",
            "name": avd_name,
            "kind": "emulator",
            "platform": "android",
            "arch": architecture,
            "api": target,
            "package": str(avd_path),
            "capabilities": [
                "artifact-transfer",
                "install",
                "launch",
                "screenshot",
                "test",
                "uninstall",
            ],
            "status": "AVAILABLE_UNTESTED" if emulator else "BLOCKED",
            "priority": 50,
            "lifecycle": {
                "start": (
                    f"{emulator or 'emulator'} -avd {avd_name} -no-snapshot "
                    "-no-boot-anim -no-audio -no-window"
                ),
                "connect": f"{tools.get('adb', 'adb')} -s <serial> wait-for-device",
                "install": f"{tools.get('adb', 'adb')} -s <serial> install -r <apk>",
                "launch": f"{tools.get('adb', 'adb')} -s <serial> shell monkey -p <package> 1",
                "shutdown": f"{tools.get('adb', 'adb')} -s <serial> emu kill",
            },
            "verification": {
                "bounds": "AVD configuration discovery only; no snapshot mutation",
                "evidence": [],
            },
        }
        if not emulator:
            entry["blocked_reason"] = "Android emulator binary not found"
        entries.append(entry)
    return entries


def collect_inventory() -> dict[str, Any]:
    tools = {
        name: path
        for name, path in {
            "adb": _known_tool(
                "adb", [str(Path.home() / "Library/Android/sdk/platform-tools/adb")]
            ),
            "clang": _known_tool("clang"),
            "docker": _known_tool("docker"),
            "emulator": _known_tool(
                "emulator",
                [str(Path.home() / "Library/Android/sdk/emulator/emulator")],
            ),
            "git": _known_tool("git"),
            "python": sys.executable,
            "utmctl": _known_tool(
                "utmctl", ["/Applications/UTM.app/Contents/MacOS/utmctl"]
            ),
            "xcrun": _known_tool("xcrun"),
            "xcodebuild": _known_tool("xcodebuild"),
        }.items()
        if path
    }
    environments = [_host_environment(tools), _collect_docker(tools)]
    environments.extend(_collect_utm(tools))
    environments.extend(_collect_ios_simulators(tools))
    environments.extend(_collect_android_avds(tools))
    inventory = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": utc_now(),
        "host": {
            "platform": canonical_platform(platform.system()),
            "arch": canonical_arch(platform.machine()),
            "cpu_count": os.cpu_count(),
        },
        "status_legend": {
            "AVAILABLE_VERIFIED": "A bounded build/install/test/uninstall probe passed.",
            "AVAILABLE_UNTESTED": "Discovered and selectable, but acceptance is not proven.",
            "BLOCKED": "Known inaccessible or failed a required prerequisite.",
            "BUSY": "Effective status while an active logical reservation exists.",
            "UNKNOWN": "Discovery was inconclusive.",
        },
        "environments": environments,
        "reservations": [],
    }
    return validate_inventory(inventory)


def _selection_payload(args: argparse.Namespace) -> dict[str, Any]:
    data = load_inventory(args.inventory)
    matches = select_environments(
        data,
        platform_name=args.platform,
        architecture=args.arch,
        capabilities=args.capability,
        verified_only=args.verified_only,
    )
    request = {
        "platform": args.platform,
        "arch": args.arch,
        "capabilities": sorted(normalize_capabilities(args.capability)),
        "verified_only": args.verified_only,
    }
    if not matches:
        return {
            "schema_version": SCHEMA_VERSION,
            "request": request,
            "selected": None,
            "alternatives": [],
            "reason": "no selectable environment matches all requested constraints",
        }
    selected = matches[0]
    return {
        "schema_version": SCHEMA_VERSION,
        "request": request,
        "selected": {
            "id": selected["id"],
            "name": selected["name"],
            "status": selected["effective_status"],
            "platform": selected["platform"],
            "arch": selected["arch"],
            "capabilities": selected["capabilities"],
        },
        "alternatives": [
            {
                "id": item["id"],
                "name": item["name"],
                "status": item["effective_status"],
            }
            for item in matches[1:]
        ],
    }


def _status_payload(args: argparse.Namespace) -> dict[str, Any]:
    data = load_inventory(args.inventory)
    reservations = active_reservations(data)
    environments = []
    for environment in data["environments"]:
        if args.environment_id and environment["id"] != args.environment_id:
            continue
        active = next(
            (
                reservation
                for reservation in reservations
                if reservation["environment_id"] == environment["id"]
            ),
            None,
        )
        environments.append(
            {
                "id": environment["id"],
                "name": environment["name"],
                "platform": environment["platform"],
                "arch": environment["arch"],
                "status": effective_status(environment, reservations),
                "base_status": environment["status"],
                "reservation": active,
                "blocked_reason": environment.get("blocked_reason"),
                "recovery_owner": environment.get("recovery_owner"),
            }
        )
    if args.environment_id and not environments:
        raise LabError(f"unknown environment: {args.environment_id}")
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": data.get("generated_at"),
        "environments": environments,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    inventory_parser = subparsers.add_parser(
        "inventory", help="discover local environments and write inventory JSON"
    )
    inventory_parser.add_argument("--output", help="write to this path instead of stdout")

    select_parser = subparsers.add_parser(
        "select", help="select a verified environment before an untested one"
    )
    select_parser.add_argument("--inventory", default=str(DEFAULT_INVENTORY))
    select_parser.add_argument("--platform")
    select_parser.add_argument("--arch")
    select_parser.add_argument("--capability", action="append", default=[])
    select_parser.add_argument("--verified-only", action="store_true")

    status_parser = subparsers.add_parser("status", help="show effective status")
    status_parser.add_argument("--inventory", default=str(DEFAULT_INVENTORY))
    status_parser.add_argument("--id", dest="environment_id")

    reserve_parser = subparsers.add_parser(
        "reserve", help="atomically reserve an available environment"
    )
    reserve_parser.add_argument("--inventory", default=str(DEFAULT_INVENTORY))
    reserve_parser.add_argument("--environment", required=True)
    reserve_parser.add_argument("--owner", required=True)
    reserve_parser.add_argument("--purpose", default="")
    reserve_parser.add_argument(
        "--lease-authority",
        choices=("scheduler", "boss-handoff"),
        help=(
            "Declare the V3 lease authority. Policy v3 rejects both choices for "
            "new inventory holds; scheduler leases belong in admission."
        ),
    )

    release_parser = subparsers.add_parser(
        "release", help="release a logical reservation"
    )
    release_parser.add_argument("--inventory", default=str(DEFAULT_INVENTORY))
    release_parser.add_argument("--reservation", required=True)
    release_parser.add_argument("--owner", required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "inventory":
            data = collect_inventory()
            if args.output:
                atomic_write_json(args.output, data)
                payload = {"schema_version": SCHEMA_VERSION, "output": str(Path(args.output))}
            else:
                payload = data
        elif args.command == "select":
            payload = _selection_payload(args)
            if payload["selected"] is None:
                print(json.dumps(payload, indent=2, sort_keys=True))
                return 4
        elif args.command == "status":
            payload = _status_payload(args)
        elif args.command == "reserve":
            enforce_legacy_reserve_authority(
                args.inventory,
                authority=args.lease_authority,
            )
            with inventory_lock(args.inventory):
                data = load_inventory(args.inventory)
                # Physical/admin reservations cover the entire environment.
                # Match controller claims under the same lock ordering as admission.
                inventory_path = Path(args.inventory).resolve()
                if inventory_path.name == "lab-inventory.json":
                    from devroom_admission import AdmissionError, AdmissionStore, ACTIVE_RESERVATION_STATES
                    from devroom_resources import claims, environment_claim

                    environment = environment_claim(args.environment)
                    try:
                        queue = AdmissionStore(inventory_path.parent).read_queue()
                    except AdmissionError as exc:
                        raise LabError("Unable to verify active controller reservations") from exc
                    if any(row["state"] in ACTIVE_RESERVATION_STATES and environment in claims(row)
                           for row in queue["reservations"].values()):
                        raise LabError("Environment has active Dev Room tasks")
                reservation, created = reserve_environment(
                    data,
                    environment_id=args.environment,
                    owner=args.owner,
                    purpose=args.purpose,
                )
                if created:
                    atomic_write_json(args.inventory, data)
            payload = {
                "schema_version": SCHEMA_VERSION,
                "created": created,
                "reservation": reservation,
            }
        elif args.command == "release":
            enforce_legacy_release_authority(args.inventory)
            with inventory_lock(args.inventory):
                data = load_inventory(args.inventory)
                reservation, released = release_reservation(
                    data, reservation_id=args.reservation, owner=args.owner
                )
                if released:
                    atomic_write_json(args.inventory, data)
            payload = {
                "schema_version": SCHEMA_VERSION,
                "released": released,
                "reservation": reservation,
            }
        else:
            parser.error(f"unsupported command: {args.command}")
            return 2
    except (LabError, LeaseAuthorityError) as exc:
        print(json.dumps({"error": type(exc).__name__, "message": str(exc)}))
        return 3
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
