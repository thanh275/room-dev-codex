#!/usr/bin/env python3
"""Read-only STEP 04 native-lab preflight, receipt, and coverage builder.

This module deliberately does not start, stop, install, launch, uninstall, or
erase any device. It consumes the approved inventory, performs bounded
host-read-only probes, and runs offline synthetic media/TLS oracles.
"""

from __future__ import annotations

import argparse
import hashlib
import http.server
import json
import os
import platform
import re
import shlex
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))
import devroom_lab as lab  # noqa: E402


SCHEMA_VERSION = 1
PROFILE_KIND = "devroom-native-lab-preflight-profile"
EVIDENCE_CLASSES = frozenset(
    {
        "worker_synthetic",
        "host_read_only",
        "legacy_inventory_snapshot",
        "product_live",
    }
)
STATUS_VALUES = frozenset({"PASS", "FAIL", "TIMEOUT", "UNAVAILABLE", "OPEN"})
SELECTABLE_INVENTORY_STATUSES = frozenset(
    {"AVAILABLE_VERIFIED", "AVAILABLE_UNTESTED"}
)
ROLE_KEYS = frozenset(
    {"id", "platform", "arch", "minimum_count", "capabilities"}
)
READ_ONLY_TOOL_SUBCOMMANDS = {
    "xcodebuild": frozenset({"-version", "-showsdks", "-list"}),
    "xcrun": frozenset({"simctl"}),
    "adb": frozenset({"version", "devices"}),
}
STEP04_COVERAGE = {
    "DR-07": {
        "status": "PARTIAL",
        "handoff": "NATIVE_UI_E2E",
        "claim": "Read-only tool observations describe the current actor. Native GUI actions require the same actor to pass their own scoped runner oracle.",
    },
    "DR-08": {
        "status": "BLOCKED_EXTERNAL",
        "handoff": "PRODUCT_BUILD_REPRO",
        "claim": "Architecture and PG-major selection is covered synthetically; no protected Docker engine or product build was used.",
    },
    "DR-09": {
        "status": "PARTIAL",
        "handoff": "LOCAL_SERVICE_LINUX",
        "claim": "A trusted loopback TLS service and missing-CA rejection ran offline; Docker/PG actor admission remains external.",
    },
    "DR-10": {
        "status": "COVERED_SCOPE",
        "handoff": "PRODUCT_BUILD_REPRO",
        "claim": "The preflight runs with the pinned room interpreter. Verify product-specific dependency imports and toolchain reachability before reservation.",
    },
    "DR-12": {
        "status": "PARTIAL",
        "handoff": "LAB_DEVICE_ANDROID",
        "claim": "Exact AVD/UDID identities and capabilities came from inventory and read-only actor discovery; no device lifecycle ran.",
    },
    "DR-16": {
        "status": "COVERED_SCOPE",
        "handoff": "NATIVE_UI_E2E",
        "claim": "The reusable receipt separates evidence class, oracle, command, timeout, exit, log, and failure.",
    },
    "DR-18": {
        "status": "PARTIAL",
        "handoff": "PRODUCT_BUILD_REPRO",
        "claim": "AMD64/ARM64 and PG14/PG17 are separate role constraints; no cross-architecture substitution is accepted.",
    },
    "D03": {
        "status": "PARTIAL",
        "handoff": "LAB_DEVICE_ANDROID",
        "claim": "AVD identities and ABI come from approved inventory; boot/focus/UI claims require a scoped device handoff.",
    },
    "D04": {
        "status": "PARTIAL",
        "handoff": "LAB_DEVICE_IOS",
        "claim": "Xcode and CoreSimulator capabilities were observed read-only; simulator build/UI remains a scoped handoff.",
    },
    "D05": {
        "status": "BLOCKED_EXTERNAL",
        "handoff": "LAB_PROFILE_ACCOUNTS",
        "claim": "Two synthetic account profiles, normal login, OTP channel, and functional-screen readiness require product owners.",
    },
    "D08": {
        "status": "PARTIAL",
        "handoff": "LOCAL_SERVICE_LINUX",
        "claim": "Offline loopback TLS trust is proven; Docker daemon permission, PG image/version, persistence, and cleanup remain external.",
    },
    "D09": {
        "status": "PARTIAL",
        "handoff": "MEDIA_REAL_CALL",
        "claim": "Offline audio and audio/video profiles were generated and probed; microphone, camera, call UI, signaling, and teardown remain external.",
    },
    "D10": {
        "status": "BLOCKED_EXTERNAL",
        "handoff": "NATIVE_UI_E2E",
        "claim": "No product app, selectors, synthetic accounts, or E2E workload were available in this scope.",
    },
    "D13": {
        "status": "BLOCKED_EXTERNAL",
        "handoff": "VENDOR_PUSH_SIGNING",
        "claim": "No signing identity, push provider credential, registered device, or vendor delivery was used.",
    },
    "D14": {
        "status": "PARTIAL",
        "handoff": "PRODUCT_BUILD_REPRO",
        "claim": "Pinned tool paths and bounded command receipts exist; first/incremental/resume product builds remain external.",
    },
}


class PreflightError(RuntimeError):
    """A fail-closed preflight contract violation."""


@dataclass(frozen=True)
class ToolPin:
    name: str
    requested_path: str
    resolved_path: str
    sha256: str

    def as_dict(self) -> dict[str, str]:
        return {
            "name": self.name,
            "requested_path": self.requested_path,
            "resolved_path": self.resolved_path,
            "sha256": self.sha256,
        }


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def file_sha256(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def atomic_write_json(path: str | Path, value: Mapping[str, Any]) -> None:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{output.name}.", dir=output.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(value, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, output)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def default_profile() -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": PROFILE_KIND,
        "profile_id": "step04-native-readonly-v1",
        "description": (
            "Exact-device and toolchain preflight for STEP 04. Inventory "
            "readiness is not a product-live result."
        ),
        "device_roles": [
            {
                "id": "android-lab-device",
                "platform": "android",
                "arch": "arm64",
                "minimum_count": 2,
                "capabilities": ["install", "launch", "test"],
            },
            {
                "id": "ios-lab-device",
                "platform": "ios",
                "arch": "arm64",
                "minimum_count": 2,
                "capabilities": ["install", "launch", "test"],
            },
        ],
        "service_roles": [
            {
                "id": "linux-amd64-pg14",
                "platform": "linux",
                "arch": "x86_64",
                "minimum_count": 1,
                "capabilities": ["build", "run", "test"],
                "version_requirements": {"postgres_major": 14},
            },
            {
                "id": "linux-arm64-pg17",
                "platform": "linux",
                "arch": "arm64",
                "minimum_count": 1,
                "capabilities": ["build", "run", "test"],
                "version_requirements": {"postgres_major": 17},
            },
        ],
        "toolchain_roles": [
            {
                "id": "apple-readonly",
                "tools": ["xcodebuild", "xcrun"],
                "evidence_class": "host_read_only",
            },
            {
                "id": "android-readonly",
                "tools": ["adb"],
                "evidence_class": "host_read_only",
            },
            {
                "id": "offline-media",
                "tools": ["ffmpeg", "ffprobe"],
                "evidence_class": "worker_synthetic",
            },
            {
                "id": "loopback-tls",
                "tools": ["openssl"],
                "evidence_class": "worker_synthetic",
            },
        ],
    }


def load_profile(path: str | Path | None = None) -> dict[str, Any]:
    if path is None:
        profile = default_profile()
    else:
        try:
            profile = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise PreflightError("PROFILE_UNREADABLE") from error
    if not isinstance(profile, dict):
        raise PreflightError("PROFILE_NOT_OBJECT")
    if profile.get("schema_version") != SCHEMA_VERSION:
        raise PreflightError("PROFILE_SCHEMA_VERSION")
    if profile.get("kind") != PROFILE_KIND:
        raise PreflightError("PROFILE_KIND")
    if not isinstance(profile.get("profile_id"), str) or not profile["profile_id"]:
        raise PreflightError("PROFILE_ID_REQUIRED")
    for collection in ("device_roles", "service_roles"):
        roles = profile.get(collection)
        if not isinstance(roles, list) or not roles:
            raise PreflightError(f"{collection.upper()}_REQUIRED")
        seen = set()
        for role in roles:
            if not isinstance(role, dict) or not ROLE_KEYS.issubset(role):
                raise PreflightError(f"INVALID_{collection.upper()}_ROLE")
            role_id = role["id"]
            if not isinstance(role_id, str) or not role_id or role_id in seen:
                raise PreflightError(f"INVALID_{collection.upper()}_ROLE_ID")
            seen.add(role_id)
            if type(role["minimum_count"]) is not int or role["minimum_count"] < 1:
                raise PreflightError(f"INVALID_{collection.upper()}_COUNT")
            if not isinstance(role["capabilities"], list) or not all(
                isinstance(item, str) and item for item in role["capabilities"]
            ):
                raise PreflightError(f"INVALID_{collection.upper()}_CAPABILITIES")
    return profile


def _normalize_environment(entry: Mapping[str, Any], source_class: str) -> dict[str, Any]:
    normalized = dict(entry)
    normalized.setdefault("name", normalized.get("id"))
    normalized.setdefault("capabilities", [])
    normalized["evidence_class"] = source_class
    return normalized


def load_approved_inventory(path: str | Path) -> dict[str, Any]:
    """Load standard lab inventory or the sanitized BASELINE lab_inventory list."""

    inventory_path = Path(path)
    try:
        raw = json.loads(inventory_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise PreflightError("INVENTORY_UNREADABLE") from error
    source_class = "legacy_inventory_snapshot"
    if isinstance(raw, dict) and isinstance(raw.get("environments"), list):
        environments = [
            _normalize_environment(entry, source_class)
            for entry in raw["environments"]
            if isinstance(entry, dict)
        ]
    elif isinstance(raw, dict) and isinstance(raw.get("lab_inventory"), list):
        environments = [
            _normalize_environment(entry, source_class)
            for entry in raw["lab_inventory"]
            if isinstance(entry, dict)
        ]
    else:
        raise PreflightError("INVENTORY_SHAPE")
    normalized = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": raw.get("generated_at")
        if isinstance(raw, dict)
        else None,
        "host": raw.get("host") if isinstance(raw, dict) else None,
        "environments": environments,
        "reservations": raw.get("reservations", [])
        if isinstance(raw, dict) and isinstance(raw.get("reservations"), list)
        else [],
        "source": {
            "path": str(inventory_path.resolve()),
            "sha256": file_sha256(inventory_path),
            "evidence_class": source_class,
        },
    }
    try:
        lab.validate_inventory(normalized)
    except lab.InventoryError as error:
        raise PreflightError(f"INVENTORY_INVALID: {error}") from error
    return normalized


def exact_device_id(entry: Mapping[str, Any]) -> str | None:
    direct = entry.get("udid") or entry.get("serial")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()
    identifier = entry.get("id")
    if not isinstance(identifier, str):
        return None
    if identifier.startswith("ios-sim-"):
        candidate = identifier.removeprefix("ios-sim-")
        if re.fullmatch(
            r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
            r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
            candidate,
        ):
            return candidate
    if identifier.startswith("android-avd-") and len(identifier) > len(
        "android-avd-"
    ):
        return identifier
    return identifier if entry.get("kind") in {"emulator", "simulator"} else None


def _role_candidate(
    environment: Mapping[str, Any],
    reservations: Sequence[Mapping[str, Any]],
    *,
    role: Mapping[str, Any],
) -> tuple[dict[str, Any] | None, str | None]:
    platform_name = lab.canonical_platform(environment.get("platform"))
    if platform_name != lab.canonical_platform(role["platform"]):
        return None, "platform_mismatch"
    supported_arches = {
        lab.canonical_arch(environment.get("arch")),
        *(
            lab.canonical_arch(value)
            for value in environment.get("architectures", [])
            if isinstance(value, str)
        ),
    }
    if (
        "multi" not in supported_arches
        and lab.canonical_arch(role["arch"]) not in supported_arches
    ):
        return None, "architecture_mismatch"
    capabilities = set(environment.get("capabilities", []))
    if not set(role["capabilities"]).issubset(capabilities):
        return None, "capability_mismatch"
    effective = lab.effective_status(dict(environment), list(reservations))
    if effective not in SELECTABLE_INVENTORY_STATUSES:
        return None, f"status_{effective.lower()}"
    expected_versions = role.get("version_requirements", {})
    if isinstance(expected_versions, dict) and expected_versions:
        actual_versions = environment.get("versions", {})
        if not isinstance(actual_versions, dict):
            actual_versions = {}
        for key, expected in expected_versions.items():
            actual = environment.get(key, actual_versions.get(key))
            if actual is None and key == "postgres_major":
                text = " ".join(
                    str(environment.get(field, ""))
                    for field in ("runtime_version", "runtime", "name")
                )
                match = re.search(r"(?:PostgreSQL|Postgres|PG)\D{0,8}(\d+)", text, re.I)
                actual = int(match.group(1)) if match else None
            if actual != expected:
                return None, f"version_mismatch:{key}:{actual!s}:{expected!s}"
    identifier = exact_device_id(environment)
    return {
        "inventory_id": environment.get("id"),
        "exact_id": identifier,
        "name": environment.get("name"),
        "kind": environment.get("kind"),
        "platform": platform_name,
        "arch": lab.canonical_arch(environment.get("arch")),
        "abi": environment.get("abi") or lab.canonical_arch(environment.get("arch")),
        "api": environment.get("api"),
        "runtime": environment.get("runtime"),
        "device_type": environment.get("device_type"),
        "status": effective,
        "capabilities": sorted(capabilities),
        "evidence_class": environment.get("evidence_class"),
    }, None


def select_roles(
    inventory: Mapping[str, Any],
    roles: Sequence[Mapping[str, Any]],
    *,
    device_roles: bool,
) -> list[dict[str, Any]]:
    reservations = lab.active_reservations(dict(inventory))
    results = []
    for role in roles:
        candidates = []
        exclusions: dict[str, int] = {}
        for environment in inventory["environments"]:
            if device_roles and environment.get("kind") not in {
                "emulator",
                "simulator",
            }:
                continue
            candidate, reason = _role_candidate(
                environment, reservations, role=role
            )
            if reason:
                exclusions[reason] = exclusions.get(reason, 0) + 1
                continue
            if device_roles and not candidate["exact_id"]:
                exclusions["exact_id_missing"] = (
                    exclusions.get("exact_id_missing", 0) + 1
                )
                continue
            candidates.append(candidate)
        candidates.sort(
            key=lambda item: (
                item["status"] != "AVAILABLE_VERIFIED",
                item["inventory_id"],
            )
        )
        selected = candidates[: role["minimum_count"]]
        ready = len(selected) >= role["minimum_count"]
        reasons = []
        if not ready:
            reasons.append(
                f"selected {len(selected)} of {role['minimum_count']} required"
            )
            reasons.extend(f"{key}={value}" for key, value in sorted(exclusions.items()))
        results.append(
            {
                "role": role["id"],
                "scope": "inventory_only",
                "inventory_ready": ready,
                "live_ready": False,
                "requires_lifecycle_probe": True,
                "selected": selected,
                "candidate_count": len(candidates),
                "exclusions": dict(sorted(exclusions.items())),
                "reasons": reasons,
            }
        )
    return results


def _tool_path(name: str) -> str | None:
    candidates = {
        "adb": [str(Path.home() / "Library/Android/sdk/platform-tools/adb")],
        "ffmpeg": ["/opt/homebrew/bin/ffmpeg", "/usr/local/bin/ffmpeg"],
        "ffprobe": ["/opt/homebrew/bin/ffprobe", "/usr/local/bin/ffprobe"],
        "openssl": ["/opt/homebrew/bin/openssl", "/usr/bin/openssl"],
        "xcodebuild": ["/usr/bin/xcodebuild"],
        "xcrun": ["/usr/bin/xcrun"],
    }.get(name, [])
    found = shutil.which(name)
    if found:
        return found
    return next((value for value in candidates if Path(value).is_file()), None)


def pin_tool(name: str, path: str | Path | None = None) -> ToolPin:
    requested = str(path) if path is not None else _tool_path(name)
    if not requested:
        raise PreflightError(f"TOOL_NOT_FOUND:{name}")
    requested_path = Path(requested)
    if not requested_path.is_absolute():
        raise PreflightError(f"TOOL_PATH_NOT_ABSOLUTE:{name}")
    try:
        resolved = requested_path.resolve(strict=True)
    except OSError as error:
        raise PreflightError(f"TOOL_PATH_UNREADABLE:{name}") from error
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise PreflightError(f"TOOL_PATH_NOT_EXECUTABLE:{name}")
    return ToolPin(
        name=name,
        requested_path=str(requested_path),
        resolved_path=str(resolved),
        sha256=file_sha256(resolved),
    )


def is_read_only_host_command(command: str, argv: Sequence[str]) -> bool:
    if command == "simctl":
        return bool(argv) and argv[0] == "list"
    if command == "xcrun":
        return list(argv[:2]) == ["simctl", "list"]
    if command == "adb":
        if argv and argv[0] in {"version", "devices"}:
            return True
        if (
            len(argv) == 5
            and argv[0] == "-s"
            and bool(re.fullmatch(r"[A-Za-z0-9_.:-]+", argv[1]))
            and list(argv[2:]) == ["emu", "avd", "name"]
        ):
            return True
        return (
            len(argv) == 5
            and argv[0] == "-s"
            and bool(re.fullmatch(r"[A-Za-z0-9_.:-]+", argv[1]))
            and argv[2] == "shell"
            and argv[3] == "getprop"
            and bool(re.fullmatch(r"[A-Za-z0-9_.:-]+", argv[4]))
        )
    allowed = READ_ONLY_TOOL_SUBCOMMANDS.get(command)
    if allowed is None:
        return False
    return bool(argv) and argv[0] in allowed


def _write_log(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _unavailable_receipt(
    *,
    oracle: str,
    evidence_class: str,
    log_path: Path,
    reason: str,
) -> dict[str, Any]:
    _write_log(
        log_path,
        f"status=UNAVAILABLE\noracle={oracle}\nreason={reason}\n",
    )
    return {
        "oracle": oracle,
        "evidence_class": evidence_class,
        "status": "UNAVAILABLE",
        "command_argv": [],
        "timeout_seconds": None,
        "exit_code": None,
        "reason": reason,
        "log_path": str(log_path.resolve()),
        "log_sha256": file_sha256(log_path),
    }


def run_bounded(
    pin: ToolPin,
    argv_tail: Sequence[str],
    *,
    oracle: str,
    evidence_class: str,
    log_path: str | Path,
    timeout: float,
    cwd: str | Path | None = None,
    read_only: bool = False,
) -> tuple[dict[str, Any], str, str]:
    if evidence_class not in EVIDENCE_CLASSES:
        raise PreflightError("INVALID_EVIDENCE_CLASS")
    if not 0 < timeout <= 60:
        raise PreflightError("TIMEOUT_OUT_OF_BOUNDS")
    command_name = Path(pin.resolved_path).name
    argv = [pin.resolved_path, *[str(item) for item in argv_tail]]
    if read_only and not is_read_only_host_command(command_name, argv_tail):
        raise PreflightError("NON_READ_ONLY_HOST_COMMAND")
    destination = Path(log_path)
    started = utc_now()
    stdout = ""
    stderr = ""
    exit_code: int | None = None
    status = "OPEN"
    try:
        completed = subprocess.run(
            argv,
            cwd=str(cwd) if cwd else None,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
            env={
                **os.environ,
                "PYTHONDONTWRITEBYTECODE": "1",
            },
        )
        stdout = completed.stdout
        stderr = completed.stderr
        exit_code = completed.returncode
        status = "PASS" if completed.returncode == 0 else "FAIL"
    except subprocess.TimeoutExpired as error:
        stdout = (
            error.stdout.decode(errors="replace")
            if isinstance(error.stdout, bytes)
            else (error.stdout or "")
        )
        stderr = (
            error.stderr.decode(errors="replace")
            if isinstance(error.stderr, bytes)
            else (error.stderr or "")
        )
        status = "TIMEOUT"
    log_text = "\n".join(
        [
            f"oracle={oracle}",
            f"evidence_class={evidence_class}",
            f"started_at={started}",
            f"command={shlex.join(argv)}",
            f"cwd={cwd or ''}",
            f"timeout_seconds={timeout}",
            f"exit_code={exit_code if exit_code is not None else ''}",
            f"status={status}",
            "--- stdout ---",
            stdout,
            "--- stderr ---",
            stderr,
        ]
    )
    _write_log(destination, log_text)
    receipt = {
        "oracle": oracle,
        "evidence_class": evidence_class,
        "status": status,
        "command_argv": argv,
        "timeout_seconds": timeout,
        "exit_code": exit_code,
        "log_path": str(destination.resolve()),
        "log_sha256": file_sha256(destination),
        "tool": pin.as_dict(),
    }
    return receipt, stdout, stderr


def validate_evidence(
    receipt: Mapping[str, Any],
    *,
    evidence_root: str | Path,
    allowed_classes: Iterable[str],
) -> list[str]:
    problems = []
    evidence_class = receipt.get("evidence_class")
    if evidence_class not in EVIDENCE_CLASSES:
        problems.append("invalid_evidence_class")
    if evidence_class not in set(allowed_classes):
        problems.append("disallowed_evidence_class")
    status = receipt.get("status")
    if status not in STATUS_VALUES:
        problems.append("invalid_status")
    raw_path = receipt.get("log_path")
    if not isinstance(raw_path, str):
        problems.append("log_path_missing")
        return problems
    log_path = Path(raw_path)
    if not log_path.is_absolute():
        problems.append("log_path_not_absolute")
        return problems
    try:
        root = Path(evidence_root).resolve(strict=True)
        resolved = log_path.resolve(strict=True)
    except OSError:
        problems.append("log_missing")
        return problems
    if root != resolved and root not in resolved.parents:
        problems.append("log_outside_evidence_root")
    if not resolved.is_file() or resolved.stat().st_size == 0:
        problems.append("log_empty")
    expected_hash = receipt.get("log_sha256")
    if not isinstance(expected_hash, str) or expected_hash != file_sha256(resolved):
        problems.append("log_hash_mismatch")
    return problems


def attach_actor_readiness(
    device_roles: list[dict[str, Any]],
    *,
    adb_summary: Mapping[str, Any],
    host_receipts: Sequence[Mapping[str, Any]],
) -> None:
    adb_instances = adb_summary.get("instances", [])
    by_avd = {
        instance.get("emu_avd_name")
        or instance.get("props", {}).get("ro.boot.qemu.avd_name"): instance
        for instance in adb_instances
        if isinstance(instance, dict)
        and (
            instance.get("emu_avd_name")
            or instance.get("props", {}).get("ro.boot.qemu.avd_name")
        )
    }
    simctl_devices = next(
        (
            receipt
            for receipt in host_receipts
            if receipt.get("oracle")
            == "host_readonly:xcrun:simctl list devices available --json"
        ),
        None,
    )
    for role in device_roles:
        role["actor_instances"] = []
        if role["role"] == "android-lab-device":
            for selected in role["selected"]:
                avd_name = str(selected.get("name") or "")
                if avd_name.startswith("android-avd-"):
                    avd_name = avd_name.removeprefix("android-avd-")
                instance = by_avd.get(avd_name)
                if instance is None:
                    selected["actor_readiness"] = {
                        "transport_observed": False,
                        "reason": "no exact running AVD matched the inventory name",
                    }
                    continue
                props = instance["props"]
                selected["actor_readiness"] = {
                    "transport_observed": instance["transport_state"] == "device",
                    "serial": instance["serial"],
                    "avd_name": instance.get("emu_avd_name")
                    or props.get("ro.boot.qemu.avd_name"),
                    "abi": props.get("ro.product.cpu.abi")
                    or instance.get("abi_hint"),
                    "boot_completed": props.get("sys.boot_completed") == "1",
                    "inventory_identity_match": True,
                }
            role["actor_instances"] = [
                {
                    "serial": instance.get("serial"),
                    "transport_state": instance.get("transport_state"),
                    "avd_name": instance.get("emu_avd_name")
                    or instance.get("props", {}).get("ro.boot.qemu.avd_name"),
                    "abi": instance.get("props", {}).get("ro.product.cpu.abi")
                    or instance.get("abi_hint"),
                    "boot_completed": instance.get("props", {}).get(
                        "sys.boot_completed"
                    )
                    == "1",
                }
                for instance in adb_instances
            ]
        elif role["role"] == "ios-lab-device":
            observed = bool(simctl_devices and simctl_devices.get("status") == "PASS")
            reason = None
            if not observed:
                reason = (
                    str(simctl_devices.get("reason"))
                    if simctl_devices and simctl_devices.get("reason")
                    else "CoreSimulator device discovery failed; see host read-only log"
                )
            for selected in role["selected"]:
                selected["actor_readiness"] = {
                    "transport_observed": observed,
                    "reason": reason,
                }


def collect_read_only_observations(
    output_dir: str | Path, *, timeout: float = 15
) -> tuple[dict[str, ToolPin], list[dict[str, Any]], dict[str, Any]]:
    root = Path(output_dir)
    pins: dict[str, ToolPin] = {}
    receipts = []
    probes = [
        ("xcodebuild", ["-version"], "xcode-version.log"),
        ("xcodebuild", ["-showsdks"], "xcode-sdks.log"),
        ("xcrun", ["simctl", "list", "runtimes", "--json"], "simctl-runtimes.log"),
        (
            "xcrun",
            ["simctl", "list", "devices", "available", "--json"],
            "simctl-devices.log",
        ),
        ("adb", ["version"], "adb-version.log"),
        ("adb", ["devices", "-l"], "adb-devices.log"),
    ]
    adb_devices_stdout = ""
    for tool_name, tail, log_name in probes:
        log_path = root / log_name
        try:
            pin = pins.get(tool_name) or pin_tool(tool_name)
            pins[tool_name] = pin
        except PreflightError as error:
            receipts.append(
                _unavailable_receipt(
                    oracle=f"host_readonly:{tool_name}",
                    evidence_class="host_read_only",
                    log_path=log_path,
                    reason=str(error),
                )
            )
            continue
        receipt, stdout, _ = run_bounded(
            pin,
            tail,
            oracle=f"host_readonly:{tool_name}:{' '.join(tail)}",
            evidence_class="host_read_only",
            log_path=log_path,
            timeout=timeout,
            read_only=True,
        )
        receipts.append(receipt)
        if tool_name == "adb" and tail == ["devices", "-l"]:
            adb_devices_stdout = stdout

    adb_summary: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": utc_now(),
        "evidence_class": "host_read_only",
        "instances": [],
    }
    if "adb" in pins and adb_devices_stdout:
        instances = []
        for line in adb_devices_stdout.splitlines():
            fields = line.split()
            if len(fields) < 2 or not fields[0].startswith("emulator-"):
                continue
            serial = fields[0]
            transport_state = fields[1]
            properties = {
                field.split(":", 1)[0]: field.split(":", 1)[1]
                for field in fields[2:]
                if ":" in field
            }
            instance = {
                "serial": serial,
                "transport_state": transport_state,
                "product": properties.get("product"),
                "model": properties.get("model"),
                "device": properties.get("device"),
                "abi_hint": (
                    "arm64"
                    if "arm64" in str(properties.get("model", "")).lower()
                    else None
                ),
                "emu_avd_name": None,
                "props": {},
            }
            safe_serial = re.sub(r"[^A-Za-z0-9_.-]", "_", serial)
            emulator_receipt, emulator_stdout, _ = run_bounded(
                pins["adb"],
                ["-s", serial, "emu", "avd", "name"],
                oracle=f"host_readonly:adb:{serial}:emu-avd-name",
                evidence_class="host_read_only",
                log_path=root / f"adb-{safe_serial}-emu-avd-name.log",
                timeout=min(timeout, 5),
                read_only=True,
            )
            receipts.append(emulator_receipt)
            if emulator_receipt["status"] == "PASS":
                instance["emu_avd_name"] = (
                    emulator_stdout.splitlines()[0].strip()
                    if emulator_stdout.splitlines()
                    else None
                )
            for prop in (
                "ro.boot.qemu.avd_name",
                "ro.product.cpu.abi",
                "sys.boot_completed",
            ):
                receipt, stdout, _ = run_bounded(
                    pins["adb"],
                    ["-s", serial, "shell", "getprop", prop],
                    oracle=f"host_readonly:adb:{serial}:getprop:{prop}",
                    evidence_class="host_read_only",
                    log_path=root / f"adb-{safe_serial}-{prop}.log",
                    timeout=min(timeout, 3),
                    read_only=True,
                )
                receipts.append(receipt)
                instance["props"][prop] = stdout.strip() if receipt["status"] == "PASS" else None
            instances.append(instance)
        adb_summary["instances"] = instances
    adb_summary_path = root / "adb-readonly.json"
    atomic_write_json(adb_summary_path, adb_summary)
    adb_summary["path"] = str(adb_summary_path.resolve())
    adb_summary["sha256"] = file_sha256(adb_summary_path)
    return pins, receipts, adb_summary


def run_media_oracle(
    output_dir: str | Path, *, timeout: float = 20
) -> tuple[dict[str, ToolPin], list[dict[str, Any]], dict[str, Any]]:
    root = Path(output_dir) / "media"
    root.mkdir(parents=True, exist_ok=True)
    pins = {}
    receipts = []
    summary: dict[str, Any] = {
        "evidence_class": "worker_synthetic",
        "profiles": [],
        "status": "FAIL",
    }
    for name in ("ffmpeg", "ffprobe"):
        try:
            pins[name] = pin_tool(name)
        except PreflightError as error:
            receipts.append(
                _unavailable_receipt(
                    oracle=f"media:{name}",
                    evidence_class="worker_synthetic",
                    log_path=root / f"{name}-missing.log",
                    reason=str(error),
                )
            )
    if len(pins) != 2:
        return pins, receipts, summary

    audio_path = root / "synthetic-audio.wav"
    video_path = root / "synthetic-av.mkv"
    generation = [
        (
            "media:audio-generate",
            [
                "-nostdin",
                "-hide_banner",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "sine=frequency=1000:sample_rate=48000:duration=0.25",
                "-c:a",
                "pcm_s16le",
                "-y",
                str(audio_path),
            ],
            "audio-generate.log",
        ),
        (
            "media:av-generate",
            [
                "-nostdin",
                "-hide_banner",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "testsrc=size=160x90:rate=10:duration=0.25",
                "-f",
                "lavfi",
                "-i",
                "sine=frequency=440:sample_rate=44100:duration=0.25",
                "-c:v",
                "ffv1",
                "-c:a",
                "pcm_s16le",
                "-shortest",
                "-y",
                str(video_path),
            ],
            "av-generate.log",
        ),
    ]
    generated = True
    for oracle, tail, log_name in generation:
        receipt, _, _ = run_bounded(
            pins["ffmpeg"],
            tail,
            oracle=oracle,
            evidence_class="worker_synthetic",
            log_path=root / log_name,
            timeout=timeout,
        )
        receipts.append(receipt)
        generated = generated and receipt["status"] == "PASS"
    if not generated:
        return pins, receipts, summary

    probe_specs = [
        ("audio", audio_path, "audio-probe.log"),
        ("audio_video", video_path, "av-probe.log"),
    ]
    probes_ok = True
    for profile, media_path, log_name in probe_specs:
        receipt, stdout, _ = run_bounded(
            pins["ffprobe"],
            [
                "-v",
                "error",
                "-show_entries",
                "stream=index,codec_type,codec_name,sample_rate,channels,width,height",
                "-of",
                "json",
                str(media_path),
            ],
            oracle=f"media:{profile}-probe",
            evidence_class="worker_synthetic",
            log_path=root / log_name,
            timeout=timeout,
        )
        receipts.append(receipt)
        valid = False
        try:
            parsed = json.loads(stdout)
            streams = parsed.get("streams", [])
            codec_types = {stream.get("codec_type") for stream in streams}
            if profile == "audio":
                valid = "audio" in codec_types and "video" not in codec_types
            else:
                valid = {"audio", "video"}.issubset(codec_types)
        except (json.JSONDecodeError, AttributeError):
            valid = False
        if receipt["status"] != "PASS" or not valid:
            probes_ok = False
            receipt["status"] = "FAIL"
        summary["profiles"].append(
            {
                "profile": profile,
                "path": str(media_path.resolve()),
                "sha256": file_sha256(media_path),
                "valid": valid,
            }
        )
    summary["status"] = "PASS" if probes_ok else "FAIL"
    (root / "media-summary.json").write_bytes(
        (json.dumps(summary, indent=2, sort_keys=True) + "\n").encode("utf-8")
    )
    return pins, receipts, summary


def run_tls_loopback_oracle(
    output_dir: str | Path, *, timeout: float = 15
) -> tuple[ToolPin | None, list[dict[str, Any]], dict[str, Any]]:
    root = Path(output_dir) / "tls"
    root.mkdir(parents=True, exist_ok=True)
    receipts = []
    summary: dict[str, Any] = {
        "evidence_class": "worker_synthetic",
        "trusted_loopback": False,
        "untrusted_rejected": False,
        "status": "FAIL",
        "external_network": False,
    }
    try:
        openssl = pin_tool("openssl")
    except PreflightError as error:
        receipts.append(
            _unavailable_receipt(
                oracle="tls:openssl",
                evidence_class="worker_synthetic",
                log_path=root / "openssl-missing.log",
                reason=str(error),
            )
        )
        return None, receipts, summary
    version, _, _ = run_bounded(
        openssl,
        ["version"],
        oracle="tls:openssl-version",
        evidence_class="worker_synthetic",
        log_path=root / "openssl-version.log",
        timeout=8,
    )
    receipts.append(version)
    temporary = tempfile.TemporaryDirectory(
        prefix=".native-lab-tls-", dir=root
    )
    temporary_path = Path(temporary.name)
    certificate = temporary_path / "cert.pem"
    private_key = temporary_path / "key.pem"
    server = None
    thread = None
    try:
        certificate_receipt, _, _ = run_bounded(
            openssl,
            [
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                str(private_key),
                "-out",
                str(certificate),
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost,IP:127.0.0.1",
            ],
            oracle="tls:synthetic-certificate",
            evidence_class="worker_synthetic",
            log_path=root / "certificate-generate.log",
            timeout=timeout,
        )
        receipts.append(certificate_receipt)
        if certificate_receipt["status"] != "PASS":
            return openssl, receipts, summary

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                payload = b'{"oracle":"synthetic","tls":"trusted"}\n'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format: str, *args: Any) -> None:
                return

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, private_key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f"https://localhost:{server.server_port}/health"
        trusted_context = ssl.create_default_context(cafile=str(certificate))
        with urllib.request.urlopen(
            url, context=trusted_context, timeout=min(timeout, 5)
        ) as response:
            body = response.read().decode("utf-8")
        summary["trusted_loopback"] = response.status == 200
        summary["trusted_body"] = body.strip()
        try:
            urllib.request.urlopen(
                url, context=ssl.create_default_context(), timeout=min(timeout, 5)
            )
        except ssl.SSLError as error:
            summary["untrusted_rejected"] = (
                "CERTIFICATE_VERIFY_FAILED" in str(error)
                or "certificate verify failed" in str(error).lower()
            )
        except urllib.error.URLError as error:
            summary["untrusted_rejected"] = (
                isinstance(error.reason, ssl.SSLError)
                and "certificate verify failed" in str(error.reason).lower()
            )
        success = (
            summary["trusted_loopback"]
            and summary["untrusted_rejected"]
            and "trusted" in summary.get("trusted_body", "")
        )
        summary["status"] = "PASS" if success else "FAIL"
        log_path = root / "loopback-result.log"
        _write_log(
            log_path,
            "\n".join(
                [
                    "oracle=tls:loopback-trust",
                    "evidence_class=worker_synthetic",
                    f"url={url}",
                    f"trusted_loopback={summary['trusted_loopback']}",
                    f"untrusted_rejected={summary['untrusted_rejected']}",
                    f"status={summary['status']}",
                    "external_network=false",
                    "",
                ]
            ),
        )
        receipts.append(
            {
                "oracle": "tls:loopback-trust",
                "evidence_class": "worker_synthetic",
                "status": summary["status"],
                "command_argv": [],
                "timeout_seconds": min(timeout, 5),
                "exit_code": 0 if success else 1,
                "log_path": str(log_path.resolve()),
                "log_sha256": file_sha256(log_path),
            }
        )
        return openssl, receipts, summary
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join(timeout=2)
        temporary.cleanup()


def _safe_inventory_snapshot(inventory: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "source": inventory["source"],
        "generated_at": inventory.get("generated_at"),
        "host": inventory.get("host"),
        "environments": [
            {
                key: entry.get(key)
                for key in (
                    "id",
                    "name",
                    "kind",
                    "platform",
                    "arch",
                    "architectures",
                    "abi",
                    "api",
                    "runtime",
                    "device_type",
                    "udid",
                    "serial",
                    "status",
                    "capabilities",
                    "blocked_reason",
                    "evidence_class",
                )
                if key in entry
            }
            for entry in inventory["environments"]
        ],
    }


def external_handoffs() -> dict[str, dict[str, Any]]:
    return {
        "LAB_DEVICE_ANDROID": {
            "owner": "Project BOSS + Android LAB operator",
            "required_inputs": [
                "exact AVD ID and serial",
                "candidate APK with SHA-256",
                "synthetic account/profile fixtures",
                "EXCLUSIVE lease for each exact device",
            ],
            "setup": [
                "Admit the exact device and application/window state.",
                "Verify ABI, API, boot-completed, focus, and UI tree.",
                "Install only the candidate APK on the leased device.",
            ],
            "cleanup": [
                "Uninstall the candidate and package-private test data.",
                "Stop only the device or app state started by the task.",
                "Archive PNG, XML/log, exit code, candidate hash, and cleanup receipt.",
            ],
            "retest": [
                "Repeat the same flow on a second exact AVD.",
                "Re-run rotation/multiwindow only where advertised.",
            ],
        },
        "LAB_DEVICE_IOS": {
            "owner": "Project BOSS + Apple LAB operator",
            "required_inputs": [
                "exact simulator UDID and runtime",
                "candidate .app/.ipa with SHA-256",
                "synthetic account/profile fixtures",
                "pinned DEVELOPER_DIR and DerivedData path",
            ],
            "setup": [
                "Admit the exact UDID and app/window state.",
                "Verify runtime, architecture, boot state, and toolchain.",
                "Install only the reviewed candidate.",
            ],
            "cleanup": [
                "Uninstall candidate and scoped test data.",
                "Shut down only a simulator started by this task.",
                "Archive XCUITest result, PNG/log, binary/dSYM, and cleanup receipt.",
            ],
            "retest": [
                "Repeat on an iPhone and an iPad role when inventory exposes both.",
                "Re-run exact build/version and candidate hash checks.",
            ],
        },
        "LAB_PROFILE_ACCOUNTS": {
            "owner": "Product owner + QA owner",
            "required_inputs": [
                "two approved synthetic accounts",
                "normal login route and OTP recovery channel owner",
                "profile isolation/update/restart fixture",
            ],
            "setup": [
                "Provision each profile through the normal authentication path.",
                "Record readiness only after reaching the real functional screen.",
            ],
            "cleanup": [
                "Remove LAB-only sessions and local app data.",
                "Do not capture password, OTP, token, or Owner-live data.",
            ],
            "retest": [
                "Update/restart the app and prove the authenticated state remains usable.",
                "Run both profiles independently and verify isolation.",
            ],
        },
        "LOCAL_SERVICE_LINUX": {
            "owner": "Project BOSS + service/LAB operator",
            "required_inputs": [
                "approved Docker actor and daemon permission",
                "pinned AMD64 image digest and lockfile",
                "exact PostgreSQL 14.24 requirement",
                "unique namespace, ports, volumes, CA, and cleanup names",
            ],
            "setup": [
                "Pass daemon/actor admission before claiming the engine.",
                "Start isolated DB/TLS services with strict certificate checks.",
            ],
            "cleanup": [
                "Stop the scoped service, remove only task-namespaced volumes/files.",
                "Retain logs, DB/image/TLS versions, exit code, and cleanup evidence.",
            ],
            "retest": [
                "Repeat startup/ready/health/restart/persistence/stop.",
                "Reject ARM64 or PostgreSQL 17 as substitutes for AMD64/PG14.",
            ],
        },
        "MEDIA_REAL_CALL": {
            "owner": "Product QA + signaling/vendor owner",
            "required_inputs": [
                "two approved synthetic accounts",
                "LAB-only audio/video devices or approved fake-media route",
                "signaling and TURN/relay conditions without personal devices",
            ],
            "setup": [
                "Use the offline synthetic media profiles only as file/oracle baselines.",
                "Run the product call UI with scoped fake media or approved LAB devices.",
            ],
            "cleanup": [
                "End calls through normal UI teardown and verify capture devices release.",
                "Archive call logs, signals, media metrics, crash/dSYM, and cleanup receipt.",
            ],
            "retest": [
                "Exercise both directions of audio/video where supported.",
                "Distinguish file/fake/simulator/vendor/physical-device evidence.",
            ],
        },
        "NATIVE_UI_E2E": {
            "owner": "Project BOSS + QA worker",
            "required_inputs": [
                "reviewed candidate and exact build/config hash",
                "selectors/accessibility IDs and independent oracle",
                "synthetic accounts and exact device leases",
            ],
            "setup": [
                "Admit UI harness, app/window state, and device resources.",
                "Verify app readiness before interpreting empty screenshots.",
            ],
            "cleanup": [
                "Release UI/Appium/XCUITest scoped processes and devices.",
                "Archive raw logs, UI trees, screenshots, exit code, and cleanup.",
            ],
            "retest": [
                "Run the same functional path on every requested platform/device role.",
                "Do not substitute component or web-admin tests for native E2E.",
            ],
        },
        "VENDOR_PUSH_SIGNING": {
            "owner": "Owner-authorized signing/push operator",
            "required_inputs": [
                "formal credential reference handled by the credential helper",
                "registered APNs/FCM device and exact OS/architecture",
                "approved sample app and provider environment",
            ],
            "setup": [
                "Obtain explicit approval for signing/push scope outside this Worker.",
                "Use only an official credential-helper route; never expose key material.",
            ],
            "cleanup": [
                "Remove scoped test app/device registration data and generated artifacts.",
                "Record provider delivery receipt separately from mock behavior.",
            ],
            "retest": [
                "Deliver to the exact registered device and capture vendor receipt.",
                "Keep mock, signing, and vendor LIVE results separate.",
            ],
        },
        "PRODUCT_BUILD_REPRO": {
            "owner": "Project BOSS + build owner",
            "required_inputs": [
                "reviewed source tree and lockfiles",
                "pinned image/toolchain/dependency cache hashes",
                "first-build and changed-file build command",
            ],
            "setup": [
                "Verify cache/dependency digest before download or reuse.",
                "Use the exact architecture, SDK, PG major, and target role.",
            ],
            "cleanup": [
                "Remove per-attempt outputs and preserve scoped cache by ownership.",
                "Archive run IDs, logs, exit codes, hashes, and cleanup receipt.",
            ],
            "retest": [
                "Run first build, incremental one-file build, and resume after interruption.",
                "Repeat AMD64 and ARM64 gates independently.",
            ],
        },
    }


def _evidence_refs(
    receipts: Sequence[Mapping[str, Any]], names: Iterable[str]
) -> list[dict[str, Any]]:
    wanted = set(names)
    refs = []
    for receipt in receipts:
        if receipt.get("oracle") in wanted:
            refs.append(
                {
                    "evidence_class": receipt["evidence_class"],
                    "oracle": receipt["oracle"],
                    "status": receipt["status"],
                    "path": receipt["log_path"],
                    "sha256": receipt["log_sha256"],
                }
            )
    return refs


def build_coverage(
    matrix_path: str | Path,
    *,
    receipts: Sequence[Mapping[str, Any]],
    inventory_snapshot_path: str | Path,
    guide_path: str | Path,
) -> dict[str, Any]:
    try:
        matrix = json.loads(Path(matrix_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise PreflightError("MATRIX_UNREADABLE") from error
    if not isinstance(matrix, list):
        raise PreflightError("MATRIX_SHAPE")
    step_rows = [
        row
        for row in matrix
        if isinstance(row, dict) and "04" in str(row.get("step", ""))
    ]
    expected_ids = {row.get("id") for row in step_rows}
    missing_mapping = sorted(
        str(identifier)
        for identifier in expected_ids
        if identifier not in STEP04_COVERAGE
    )
    if missing_mapping:
        raise PreflightError(
            f"COVERAGE_MAPPING_MISSING:{','.join(missing_mapping)}"
        )
    device_evidence = _evidence_refs(
        receipts,
        {
            "host_readonly:xcodebuild:-version",
            "host_readonly:xcodebuild:-showsdks",
            "host_readonly:xcrun:simctl list runtimes --json",
            "host_readonly:xcrun:simctl list devices available --json",
            "host_readonly:adb:version",
            "host_readonly:adb:devices -l",
        },
    )
    device_evidence.extend(
        {
            "evidence_class": receipt["evidence_class"],
            "oracle": receipt["oracle"],
            "status": receipt["status"],
            "path": receipt["log_path"],
            "sha256": receipt["log_sha256"],
        }
        for receipt in receipts
        if str(receipt.get("oracle", "")).startswith(
            "host_readonly:adb:emulator-"
        )
    )
    media_evidence = _evidence_refs(
        receipts,
        {
            "media:audio-generate",
            "media:audio-probe",
            "media:av-generate",
            "media:audio_video-probe",
        },
    )
    tls_evidence = _evidence_refs(
        receipts,
        {
            "tls:openssl-version",
            "tls:synthetic-certificate",
            "tls:loopback-trust",
        },
    )
    inventory_ref = {
        "evidence_class": "legacy_inventory_snapshot",
        "oracle": "approved_inventory_snapshot",
        "status": "PASS",
        "path": str(Path(inventory_snapshot_path).resolve()),
        "sha256": file_sha256(inventory_snapshot_path),
    }
    guide_ref = {
        "evidence_class": "worker_synthetic",
        "oracle": "external_handoff_guide",
        "status": "PASS",
        "path": str(Path(guide_path).resolve()),
        "sha256": file_sha256(guide_path),
    }
    coverage_rows = []
    handoffs = external_handoffs()
    evidence_by_id = {
        "DR-07": [guide_ref, *device_evidence],
        "DR-08": device_evidence,
        "DR-09": tls_evidence,
        "DR-10": [guide_ref],
        "DR-12": [inventory_ref, *device_evidence],
        "DR-16": [guide_ref, *tls_evidence],
        "DR-18": [inventory_ref],
        "D03": [inventory_ref, *device_evidence],
        "D04": [inventory_ref, *device_evidence],
        "D05": [guide_ref],
        "D08": tls_evidence,
        "D09": media_evidence,
        "D10": [guide_ref, *device_evidence],
        "D13": [guide_ref],
        "D14": [guide_ref],
    }
    row_by_id = {row["id"]: row for row in step_rows}
    for identifier in sorted(expected_ids):
        mapping = STEP04_COVERAGE[identifier]
        coverage_rows.append(
            {
                "id": identifier,
                "step": row_by_id[identifier].get("step"),
                "matrix_status": row_by_id[identifier].get("reported_status"),
                "coverage_status": mapping["status"],
                "claim": mapping["claim"],
                "evidence": evidence_by_id[identifier],
                "handoff": handoffs[mapping["handoff"]],
                "product_live_claimed": False,
            }
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": utc_now(),
        "scope": "STEP 04",
        "evidence_classes": sorted(EVIDENCE_CLASSES),
        "product_live_claimed": False,
        "rows": coverage_rows,
    }


def run_preflight(
    *,
    inventory_path: str | Path,
    matrix_path: str | Path,
    guide_path: str | Path,
    output_dir: str | Path,
    coverage_path: str | Path,
    profile_path: str | Path | None = None,
    timeout: float = 20,
) -> dict[str, Any]:
    profile = load_profile(profile_path)
    inventory = load_approved_inventory(inventory_path)
    root = Path(output_dir)
    root.mkdir(parents=True, exist_ok=True)
    inventory_snapshot_path = root / "inventory-snapshot.json"
    atomic_write_json(inventory_snapshot_path, _safe_inventory_snapshot(inventory))
    device_roles = select_roles(
        inventory, profile["device_roles"], device_roles=True
    )
    service_roles = select_roles(
        inventory, profile["service_roles"], device_roles=False
    )
    _, host_receipts, adb_summary = collect_read_only_observations(
        root, timeout=min(timeout, 15)
    )
    attach_actor_readiness(
        device_roles, adb_summary=adb_summary, host_receipts=host_receipts
    )
    _, media_receipts, media_summary = run_media_oracle(root, timeout=timeout)
    _, tls_receipts, tls_summary = run_tls_loopback_oracle(root, timeout=timeout)
    receipts = [*host_receipts, *media_receipts, *tls_receipts]
    required_oracles = {
        "media:audio-generate",
        "media:audio-probe",
        "media:av-generate",
        "media:audio_video-probe",
        "tls:loopback-trust",
    }
    required_status = {
        receipt["oracle"]: receipt["status"]
        for receipt in receipts
        if receipt["oracle"] in required_oracles
    }
    core_ready = all(
        required_status.get(oracle) == "PASS" for oracle in required_oracles
    )
    preflight = {
        "schema_version": SCHEMA_VERSION,
        "kind": "devroom-native-lab-preflight-receipt",
        "generated_at": utc_now(),
        "profile": {
            "id": profile["profile_id"],
            "sha256": hashlib.sha256(
                json.dumps(profile, sort_keys=True).encode("utf-8")
            ).hexdigest(),
        },
        "source": inventory["source"],
        "safety": {
            "device_lifecycle_actions": [],
            "docker_lifecycle_actions": [],
            "microphone_or_camera_access": False,
            "external_network": False,
            "credential_or_auth_access": False,
            "product_source_read": False,
            "reservations_released": False,
        },
        "host": {
            "platform": platform.system().lower(),
            "arch": lab.canonical_arch(platform.machine()),
            "python": sys.version.split()[0],
            "adb_read_only": adb_summary,
        },
        "device_roles": device_roles,
        "service_roles": service_roles,
        "host_read_only": host_receipts,
        "oracles": {
            "media": {
                "status": media_summary["status"],
                "profiles": media_summary["profiles"],
                "receipts": media_receipts,
            },
            "tls": {
                "status": tls_summary["status"],
                "trusted_loopback": tls_summary["trusted_loopback"],
                "untrusted_rejected": tls_summary["untrusted_rejected"],
                "external_network": False,
                "receipts": tls_receipts,
            },
        },
        "status": "READY_FOR_REVIEW" if core_ready else "BLOCKED",
        "product_live_claimed": False,
        "external_handoffs": external_handoffs(),
    }
    preflight_path = root / "preflight.json"
    atomic_write_json(preflight_path, preflight)
    coverage = build_coverage(
        matrix_path,
        receipts=receipts,
        inventory_snapshot_path=inventory_snapshot_path,
        guide_path=guide_path,
    )
    coverage["preflight_receipt"] = {
        "path": str(preflight_path.resolve()),
        "sha256": file_sha256(preflight_path),
    }
    atomic_write_json(coverage_path, coverage)
    return {
        "preflight": preflight,
        "preflight_path": str(preflight_path.resolve()),
        "coverage_path": str(Path(coverage_path).resolve()),
        "core_ready": core_ready,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--matrix", required=True)
    parser.add_argument("--guide", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--coverage", required=True)
    parser.add_argument("--profile")
    parser.add_argument("--timeout", type=float, default=20)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = run_preflight(
            inventory_path=args.inventory,
            matrix_path=args.matrix,
            guide_path=args.guide,
            output_dir=args.output_dir,
            coverage_path=args.coverage,
            profile_path=args.profile,
            timeout=args.timeout,
        )
    except PreflightError as error:
        print(json.dumps({"status": "BLOCKED", "error": str(error)}, sort_keys=True))
        return 2
    print(
        json.dumps(
            {
                "status": result["preflight"]["status"],
                "preflight": result["preflight_path"],
                "coverage": result["coverage_path"],
            },
            sort_keys=True,
        )
    )
    return 0 if result["core_ready"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
