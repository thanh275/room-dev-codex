"""macOS dev-room adapter for the macos-xcode-gui recipe.

This module is OFFLINE. It is imported by the native Worker request path and
exposes a single entry point:

    execute(context) -> dict

The context MUST contain exactly these keys:
    packet       dict  - the immutable worker packet (task_id, attempt, role,
                         provider and vm_job recipe are validated).
    uuid         str   - the UTM VM UUID. The only accepted value is
                         00000003-1234-4ABC-8000-000000000003.
    attempt_dir  path  - writable private directory for host-side artifacts.
    inputs       dict  - exactly {"App.swift": path, "project.pbxproj": path};
                         these files are approved and snapshotted by core.
    run_utm      call  - UTM controller callable; run_utm(*argv, timeout=...).
    room_root    path  - project room root used only to locate the dedicated
                         Guest SSH identity below.

No key material is ever inspected. The SSH identity path is checked only for
regular-file status and private mode. SSH uses strict host-key pinning, public
key authentication, BatchMode and disabled forwarding. No user-supplied argv
is ever passed to a shell; every variable path is validated and shell-quoted.

Return shape:
    {
        "passed": bool,
        "cleanup": "PASS" | "PENDING",
        "actions": [{"case": str, "exit": int | None}, ...],
        "artifacts": {name: {"bytes": int, "sha256": hex}, ...},
        "inputs": {name: {"bytes": int, "sha256": hex}, ...},
        "gui_start_ns": int, "gui_end_ns": int,
        "capabilities": {
            "host-key": "PASS" | "FAIL_FINGERPRINT",
            "ssh": "PASS" | "BLOCKED_...",
            "guest_os": str, "arch": str, "xcode": [str], "sdk": str,
            "build": "PASS" | "FAIL", "codesign": "PASS" | "FAIL",
            "gui": "PASS" | "FAIL" | "PENDING_OWNERSHIP_UNKNOWN",
            "gui-observe": str, "gui-click": str, "gui-type": str,
            "gui-shortcut": str, "gui-cleanup": str,
            "capture": "PASS" | "MISSING" | str,
            "guest-cleanup": "PASS" | "PENDING",
            "shutdown-request": "requested" | "rejected" | "uncertain"
        },
        "response_shape": str
    }

The host artifact files are written directly under attempt_dir/name. The
adapter never weakens Gatekeeper or any macOS system policy and never infers
VM power state from SSH exit codes.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import tempfile
import time


UUID = "00000003-1234-4ABC-8000-000000000003"
RECIPE = "macos-xcode-gui"
ACCOUNT = "roomuser"
FINGERPRINT = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
IDENTITY_RELATIVE = "tasks/runtime/vm-keys/mac-lab/id_ed25519"
REMOTE_PREFIX = "/Users/Shared"
GUI_HELPER = "devroom_vm_macos_gui.py"
PROJECT_DIR = "GuestLAB.xcodeproj"
SCHEME = "GuestLAB"
CONFIGURATION = "Debug"
INPUT_NAMES = ("App.swift", "project.pbxproj")
PRIVATE_NETWORKS = (
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("10.0.0.0/8"),
)


class AdapterError(RuntimeError):
    """Scoped adapter error surfaced as a result error string."""


def _quote(text):
    """Shell-quote a validated, fixed-or-derived path for remote commands."""
    return shlex.quote(str(text))


def _validate_packet(packet):
    if not isinstance(packet, dict):
        raise AdapterError("INVALID_PACKET")
    vm_job = packet.get("vm_job")
    if not isinstance(vm_job, dict):
        raise AdapterError("VM_JOB_REQUIRED")
    recipe = vm_job.get("recipe", packet.get("recipe"))
    if recipe != RECIPE:
        raise AdapterError("RECIPE_MISMATCH")
    if packet.get("role") != "qa" or packet.get("provider") != "deepseek":
        raise AdapterError("SCOPE_NOT_QA_DEEPSEEK")
    if packet.get("task_id") is None or packet.get("attempt") is None:
        raise AdapterError("PACKET_IDENTITY_REQUIRED")


def _validate_context(context):
    if not isinstance(context, dict):
        raise AdapterError("CONTEXT_REQUIRED")
    missing = [key for key in ("packet", "uuid", "attempt_dir", "inputs", "run_utm", "room_root") if key not in context]
    if missing:
        raise AdapterError("MISSING_CONTEXT_KEYS_" + ",".join(missing))
    _validate_packet(context["packet"])
    if context["uuid"] != UUID:
        raise AdapterError("UUID_MISMATCH")
    if not callable(context["run_utm"]):
        raise AdapterError("RUN_UTM_NOT_CALLABLE")
    inputs = context["inputs"]
    if not isinstance(inputs, dict) or tuple(sorted(inputs)) != INPUT_NAMES:
        raise AdapterError("PINNED_INPUTS_REQUIRED")
    for name in INPUT_NAMES:
        path = Path(inputs[name])
        if not path.is_file() or path.is_symlink():
            raise AdapterError("INPUT_FILE_UNSAFE_" + name)
    attempt_dir = Path(context["attempt_dir"])
    if not attempt_dir.is_dir():
        raise AdapterError("ATTEMPT_DIR_REQUIRED")
    room_root = Path(context["room_root"])
    identity = room_root / IDENTITY_RELATIVE
    if not identity.is_file() or identity.resolve(strict=True) != identity:
        raise AdapterError("IDENTITY_FILE_UNSAFE")
    identity_stat = identity.stat()
    if identity_stat.st_uid != os.getuid() or identity_stat.st_mode & 0o077:
        raise AdapterError("IDENTITY_MODE_NOT_PRIVATE")
    return attempt_dir, identity


def _run_argv(argv, *, timeout, data=None):
    kwargs = {"capture_output": True, "timeout": timeout, "check": False}
    if data is not None:
        kwargs["input"] = data
    else:
        kwargs["stdin"] = subprocess.DEVNULL
    return subprocess.run(argv, **kwargs)


def _ssh_options(identity, known_hosts):
    return [
        "-F", "/dev/null",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "UserKnownHostsFile=" + str(known_hosts),
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", "HostKeyAlgorithms=ssh-ed25519",
        "-o", "ConnectTimeout=6",
        "-o", "NumberOfPasswordPrompts=0",
        "-o", "IdentitiesOnly=yes",
        "-o", "PreferredAuthentications=publickey",
        "-o", "BatchMode=yes",
        "-o", "ControlMaster=no",
        "-o", "ForwardAgent=no",
        "-o", "ForwardX11=no",
        "-o", "ForwardX11Trusted=no",
        "-o", "ClearAllForwardings=yes",
        "-i", str(identity),
    ]


def _private_ipv4(run_utm, uuid):
    proc = run_utm("ip-address", "--hide", uuid, timeout=20)
    if proc.returncode != 0:
        return None
    for token in proc.stdout.decode(errors="replace").split():
        token = token.strip(",[]")
        try:
            address = ipaddress.IPv4Address(token)
        except ipaddress.AddressValueError:
            continue
        if any(address in network for network in PRIVATE_NETWORKS):
            return str(address)
    return None


def _pinned_host_key(ip):
    scan = _run_argv(
        ["/usr/bin/ssh-keyscan", "-T", "3", "-t", "ed25519", ip],
        timeout=8,
    )
    if scan.returncode != 0 or not scan.stdout:
        return None
    check = _run_argv(
        ["/usr/bin/ssh-keygen", "-lf", "-"],
        timeout=8,
        data=scan.stdout,
    )
    decoded = check.stdout.decode(errors="replace")
    if check.returncode == 0 and FINGERPRINT in decoded.split():
        return scan.stdout
    return None


def _remote_uid(ssh):
    proc = ssh("guest-uid", "/usr/bin/id -u")
    if proc.returncode != 0:
        return None
    try:
        return int(proc.stdout.decode(errors="replace").strip())
    except ValueError:
        return None


def _workspace_path():
    return f"{REMOTE_PREFIX}/PDX-MAC-{secrets.token_hex(12)}"


def _status_value(record):
    if isinstance(record, dict):
        return record.get("status")
    if isinstance(record, str):
        return record
    return None


def _read_bounded_json(path, limit):
    path = Path(path)
    if not path.is_file() or path.is_symlink():
        raise AdapterError("JSON_FILE_UNSAFE")
    if path.stat().st_size > limit:
        raise AdapterError("JSON_TOO_LARGE")
    with path.open("rb") as stream:
        payload = stream.read(limit + 1)
    if len(payload) > limit:
        raise AdapterError("JSON_TOO_LARGE")
    value = json.loads(payload.decode("utf-8"))
    if not isinstance(value, dict):
        raise AdapterError("JSON_NOT_OBJECT")
    return value


def _sftp_quote(text):
    value = str(text).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{value}"'


def _atomic_write_json(path, value, *, exclusive=False):
    path = Path(path)
    if exclusive and path.exists():
        raise AdapterError("FILE_ALREADY_EXISTS")
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(value, stream, sort_keys=True, ensure_ascii=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_path, path)
    finally:
        try:
            os.unlink(tmp_path)
        except FileNotFoundError:
            pass


def _wait_owner_setup(attempt_dir, packet):
    end = time.monotonic() + 420
    marker = Path(attempt_dir) / "owner-setup.json"
    while time.monotonic() < end:
        if marker.is_file() and not marker.is_symlink():
            try:
                value = _read_bounded_json(marker, 64 * 1024)
            except (AdapterError, OSError, ValueError):
                value = None
            if (isinstance(value, dict)
                    and value.get("task_id") == packet["task_id"]
                    and value.get("attempt") == packet["attempt"]):
                return value
        time.sleep(0.5)
    return None


def _shutdown_verdict(proc):
    if proc.returncode == 0:
        return "requested"
    stderr = proc.stderr.decode(errors="replace").lower()
    if any(marker in stderr for marker in ("sudo", "password", "denied", "not allowed", "no tty")):
        return "rejected"
    return "uncertain"


def execute(context):
    """Run the macos-xcode-gui recipe and return the documented result shape."""
    recipe = (
        context.get("packet", {}).get("vm_job", {}).get("recipe")
        if isinstance(context, dict) and isinstance(context.get("packet"), dict)
        else None
    )
    if recipe in {"macos-electron-arm64", "macos-qt-arm64"}:
        from devroom_vm_product import execute_product
        return execute_product(context)
    result = {
        "passed": False,
        "cleanup": "PENDING",
        "actions": [],
        "artifacts": {},
        "inputs": {},
        "capabilities": {},
        "response_shape": "artifacts map to attempt_dir/name with {bytes,sha256}; gui_start_ns/gui_end_ns wrap the helper call; capabilities include host-key, ssh, guest_os, arch, xcode, sdk, optional owner-setup checks, build, codesign, gui sub-capabilities, capture, guest-cleanup, shutdown-request",
    }
    try:
        attempt_dir, identity = _validate_context(context)
    except (AdapterError, OSError, TypeError, ValueError) as error:
        result["error"] = str(error) if isinstance(error, AdapterError) else type(error).__name__
        result["cleanup"] = "PASS"
        result["capabilities"]["guest-cleanup"] = "NO_WORKSPACE_CREATED"
        return result

    packet = context["packet"]
    uuid = context["uuid"]
    run_utm = context["run_utm"]
    inputs = context["inputs"]
    deadline = time.monotonic() + 900
    state = {"ssh": None, "opts": None, "dest": None, "workspace": None, "skip_cleanup": False}

    def note(case, exit_code):
        result["actions"].append({"case": case, "exit": exit_code})

    def call(case, argv, *, timeout=20, data=None, cleanup=False):
        if not cleanup:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("guest execution deadline")
            timeout = min(timeout, remaining)
        try:
            proc = _run_argv(argv, timeout=timeout, data=data)
        except subprocess.TimeoutExpired:
            note(case, None)
            raise
        note(case, proc.returncode)
        return proc

    scratch = None
    try:
        scratch = tempfile.TemporaryDirectory(prefix=".ssh-mac-", dir=attempt_dir)
        scratch_dir = Path(scratch.name)
        known_hosts = scratch_dir / "known_hosts"
        destination = f"{ACCOUNT}@{{}}"
        opts = _ssh_options(identity, known_hosts)
        owner_setup = packet.get("vm_job", {}).get("owner_setup") is True
        if owner_setup:
            marker_payload = {"task_id": packet["task_id"], "attempt": packet["attempt"]}
            try:
                _atomic_write_json(attempt_dir / "owner-setup-needed.json", marker_payload, exclusive=True)
            except (AdapterError, OSError) as error:
                result["error"] = str(error) if isinstance(error, AdapterError) else type(error).__name__
                return result
            if _wait_owner_setup(attempt_dir, packet) is None:
                result["error"] = "OWNER_SETUP_TIMEOUT"
                return result
        key_data = None
        ip = None
        for _ in range(8):
            ip = _private_ipv4(run_utm, uuid)
            if not ip:
                time.sleep(4)
                continue
            key_data = _pinned_host_key(ip)
            if key_data:
                break
            time.sleep(4)
        if not key_data:
            result["capabilities"]["host-key"] = "FAIL_FINGERPRINT"
            result["error"] = "BLOCKED_REMOTE_LOGIN_OR_IDENTITY"
            return result
        known_hosts.write_bytes(key_data)
        result["capabilities"]["host-key"] = "PASS"
        dest = destination.format(ip)

        def ssh(case, script, *, timed=20):
            return call(case, ["/usr/bin/ssh", *opts, dest, script], timeout=timed)

        def scp(case, source, remote_path):
            return call(case, ["/usr/bin/scp", *opts, str(source), f"{dest}:{remote_path}"], timeout=90)
        state["ssh"] = ssh
        state["opts"] = opts
        state["dest"] = dest

        for retry in range(8):
            login = ssh("ssh-login-version", "/usr/bin/sw_vers -productVersion")
            if login.returncode == 0:
                break
            if retry < 7:
                time.sleep(3)
        if login.returncode != 0:
            result["capabilities"]["ssh"] = "BLOCKED_AUTHENTICATION"
            result["error"] = "BLOCKED_AUTHENTICATION"
            return result
        result["capabilities"]["ssh"] = "PASS"
        result["capabilities"]["guest_os"] = login.stdout.decode(errors="replace").strip()[:64]

        arch = ssh("guest-arch", "/usr/bin/uname -m")
        result["capabilities"]["arch"] = arch.stdout.decode(errors="replace").strip() if arch.returncode == 0 else "UNAVAILABLE"
        sdk = ssh("guest-sdk", "/usr/bin/xcrun --show-sdk-version")
        result["capabilities"]["sdk"] = sdk.stdout.decode(errors="replace").strip() if sdk.returncode == 0 else "UNAVAILABLE"
        xcode = ssh("guest-xcode", "/usr/bin/xcodebuild -version")
        result["capabilities"]["xcode"] = xcode.stdout.decode(errors="replace").splitlines()[:2] if xcode.returncode == 0 else "UNAVAILABLE"

        if owner_setup:
            console = ssh("guest-console-user", "/usr/bin/stat -f %Su /dev/console")
            result["capabilities"]["console-user"] = console.stdout.decode(errors="replace").strip() if console.returncode == 0 else "UNAVAILABLE"
            sudo_check = ssh("owner-setup-sudo-check", "/usr/bin/sudo -n -l /sbin/shutdown -h now")
            result["capabilities"]["owner-setup-sudo-check"] = "PASS" if sudo_check.returncode == 0 else "FAIL"

        uid = _remote_uid(ssh)
        if uid is None or uid == 0:
            result["error"] = "GUEST_UID_UNAVAILABLE_OR_ROOT"
            return result
        workspace = _workspace_path()
        nonce = secrets.token_hex(24)
        folder = _quote(workspace)
        marker = _quote(workspace + "/.pdx-lease")
        verified_workspace = (
            f"/bin/test ! -L {folder} && "
            f'/bin/test "$(/usr/bin/stat -f "%u %Lp" {folder})" = "{uid} 700" && '
            f"/usr/bin/grep -Fqx {nonce} {marker}"
        )
        _atomic_write_json(attempt_dir / "guest-workspace.json", {
            "task_id": packet["task_id"], "attempt": packet["attempt"],
            "path": workspace, "uid": uid, "nonce": nonce,
        }, exclusive=True)
        state.update(workspace_possible=True, workspace=workspace, workspace_proof=verified_workspace)
        workspace_proc = ssh(
            "workspace-create",
            f"/bin/mkdir -m 700 {folder} && /usr/bin/printf '%s\n' {nonce} > {marker}",
        )
        if workspace_proc.returncode != 0:
            result["error"] = "GUEST_DIRECTORY_CREATE_FAILED"
            return result
        if ssh("workspace-verify", verified_workspace).returncode != 0:
            result["error"] = "GUEST_DIRECTORY_OWNERSHIP_UNPROVEN"
            return result
        result["capabilities"]["workspace"] = workspace
        result["capabilities"]["guest-uid"] = uid

        project = f"{workspace}/{PROJECT_DIR}"
        mkdir = ssh("workspace-project", f"/bin/mkdir -m 700 {_quote(project)}")
        if mkdir.returncode != 0:
            result["error"] = "GUEST_PROJECT_CREATE_FAILED"
            return result

        input_digests = {}
        for name in INPUT_NAMES:
            local_path = Path(inputs[name])
            payload = local_path.read_bytes()
            remote_path = f"{project}/{name}" if name == "project.pbxproj" else f"{workspace}/{name}"
            sent = scp("scp-" + name, local_path, remote_path)
            checked = ssh("hash-" + name, f"/usr/bin/shasum -a 256 {_quote(remote_path)}")
            digest = hashlib.sha256(payload).hexdigest()
            ok = sent.returncode == 0 and checked.returncode == 0 and checked.stdout.decode(errors="replace").split()[:1] == [digest]
            if not ok:
                result["error"] = "INPUT_HASH_OR_TRANSFER_MISMATCH_" + name
                return result
            input_digests[name] = {"bytes": len(payload), "sha256": digest}
        result["inputs"] = input_digests

        try:
            build = ssh(
                "build-project",
                f"/usr/bin/xcodebuild -project {_quote(project)} -target {SCHEME} "
                f"-configuration {CONFIGURATION} -sdk macosx -arch arm64 "
                f"SYMROOT={_quote(workspace)}/Build OBJROOT={_quote(workspace)}/Intermediate "
                f"CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO build",
                timed=300,
            )
        except subprocess.TimeoutExpired:
            state["skip_cleanup"] = True
            raise
        if build.returncode == 255:
            state["skip_cleanup"] = True
        result["capabilities"]["build"] = "PASS" if build.returncode == 0 else "FAIL"
        if build.returncode != 0:
            result["error"] = "BUILD_FAILED"
            return result

        app_path = f"{workspace}/Build/{CONFIGURATION}/{SCHEME}.app"
        app_check = ssh(
            "verify-app-path",
            f"/bin/test -d {_quote(app_path)} && /bin/test -f {_quote(app_path)}/Contents/MacOS/{SCHEME}",
        )
        if app_check.returncode != 0:
            result["error"] = "SYNTHETIC_APP_NOT_FOUND"
            return result

        signed = ssh("codesign-app", f"/usr/bin/codesign --sign - --force {_quote(app_path)}")
        result["capabilities"]["codesign"] = "PASS" if signed.returncode == 0 else "FAIL"
        if signed.returncode != 0:
            result["error"] = "CODESIGN_FAILED"
            return result

        archive = f"{workspace}/app.zip"
        zipped = ssh("archive-app", f"/usr/bin/ditto -c -k --sequesterRsrc --keepParent {_quote(app_path)} {_quote(archive)}")
        if zipped.returncode != 0:
            result["error"] = "ARCHIVE_FAILED"
            return result

        def export_guest_file(name, remote_path, *, capture_identity=None):
            stat_proc = ssh("stat-" + name, f"/usr/bin/stat -f '%z %HT' {_quote(remote_path)}")
            if stat_proc.returncode != 0:
                return None
            fields = stat_proc.stdout.decode(errors="replace").strip().split(maxsplit=1)
            if len(fields) != 2:
                return None
            try:
                expected_size = int(fields[0])
            except ValueError:
                return None
            if expected_size <= 0 or expected_size > 8 * 1024 * 1024:
                return None
            if not fields[1].startswith("Regular File"):
                return None
            sha_proc = ssh("sha-" + name, f"/usr/bin/shasum -a 256 {_quote(remote_path)}")
            if sha_proc.returncode != 0:
                return None
            digest_tokens = sha_proc.stdout.decode(errors="replace").split()
            if not digest_tokens or not re.fullmatch(r"[0-9a-f]{64}", digest_tokens[0]):
                return None
            expected_sha = digest_tokens[0]
            if capture_identity is not None and (expected_size, expected_sha) != capture_identity:
                return None
            local = attempt_dir / name
            batch = f"get {_sftp_quote(remote_path)} {_sftp_quote(local)}\n".encode()
            pulled = call("sftp-" + name, ["/usr/bin/sftp", *opts, "-b", "-", dest], timeout=90, data=batch)
            observed = local.read_bytes() if pulled.returncode == 0 and local.is_file() else b""
            if len(observed) != expected_size or hashlib.sha256(observed).hexdigest() != expected_sha:
                return None
            result["artifacts"][name] = {"bytes": len(observed), "sha256": expected_sha}
            return True

        if export_guest_file("app.zip", archive) is not True:
            result["error"] = "ARCHIVE_EXPORT_MISMATCH"
            return result

        helper_host = Path(__file__).with_name(GUI_HELPER)
        if not helper_host.is_file() or helper_host.is_symlink():
            result["error"] = "GUI_HELPER_MISSING"
            return result
        helper_payload = helper_host.read_bytes()
        helper_sha = hashlib.sha256(helper_payload).hexdigest()
        helper_remote = f"{workspace}/{GUI_HELPER}"
        helper_sent = scp("scp-gui-helper", helper_host, helper_remote)
        helper_checked = ssh("hash-gui-helper", f"/usr/bin/shasum -a 256 {_quote(helper_remote)}")
        if helper_sent.returncode != 0 or helper_checked.returncode != 0 or helper_checked.stdout.decode(errors="replace").split()[:1] != [helper_sha]:
            result["error"] = "GUI_HELPER_TRANSFER_MISMATCH"
            return result

        oracle = f"{workspace}/oracle.json"
        gui_start_ns = time.monotonic_ns()
        try:
            gui = ssh(
                "gui-helper",
                f"/usr/bin/python3 {_quote(helper_remote)} {_quote(workspace)} {_quote(app_path)} {_quote(oracle)}",
                timed=240,
            )
        except subprocess.TimeoutExpired:
            gui_end_ns = time.monotonic_ns()
            result["gui_start_ns"] = gui_start_ns
            result["gui_end_ns"] = gui_end_ns
            state["skip_cleanup"] = True
            result["cleanup"] = "PENDING"
            result["error"] = "GUI_HELPER_TIMEOUT"
            result["capabilities"]["gui"] = "PENDING_OWNERSHIP_UNKNOWN"
            return result
        gui_end_ns = time.monotonic_ns()
        result["gui_start_ns"] = gui_start_ns
        result["gui_end_ns"] = gui_end_ns
        if gui.returncode == 255:
            state["skip_cleanup"] = True
            result["cleanup"] = "PENDING"
            result["error"] = "GUI_HELPER_LOST_OR_UNPROVEN_EXIT"
            result["capabilities"]["gui"] = "PENDING_OWNERSHIP_UNKNOWN"
            return result
        if gui.returncode != 0:
            state["skip_cleanup"] = True
            result["cleanup"] = "PENDING"
            result["error"] = "GUI_HELPER_FAILED"
            result["capabilities"]["gui"] = "FAILED_EXACT_EXIT"
            return result

        if export_guest_file("gui-summary.json", f"{workspace}/gui-summary.json") is not True:
            state["skip_cleanup"] = True
            result["cleanup"] = "PENDING"
            result["error"] = "GUI_SUMMARY_EXPORT_MISMATCH"
            result["capabilities"]["gui"] = "SUMMARY_MISSING"
            return result
        try:
            summary = _read_bounded_json(attempt_dir / "gui-summary.json", 1024 * 1024)
        except (AdapterError, OSError, ValueError):
            state["skip_cleanup"] = True
            result["cleanup"] = "PENDING"
            result["error"] = "GUI_SUMMARY_INVALID_JSON"
            result["capabilities"]["gui"] = "SUMMARY_INVALID"
            return result

        summary_cleanup = _status_value(summary.get("cleanup"))
        result["capabilities"]["gui-cleanup"] = summary_cleanup if summary_cleanup else "MISSING"
        if summary_cleanup != "PASS":
            state["skip_cleanup"] = True
            result["cleanup"] = "PENDING"
            result["error"] = "GUI_SUMMARY_CLEANUP_NOT_PASS"
            result["capabilities"]["gui"] = "SUMMARY_CLEANUP_NOT_PASS"
            return result

        core_gui_ok = True
        for capability in ("observe", "click", "type", "shortcut"):
            status = _status_value(summary.get(capability))
            result["capabilities"][f"gui-{capability}"] = status if status else "MISSING"
            if status != "PASS":
                core_gui_ok = False

        capture_record = summary.get("capture")
        capture_status = _status_value(capture_record)
        result["capabilities"]["capture"] = capture_status if capture_status else "MISSING"
        capture_ok = capture_status == "PASS"
        if capture_ok:
            expected_sha = capture_record.get("sha256") if isinstance(capture_record, dict) else None
            expected_size = capture_record.get("size", capture_record.get("bytes")) if isinstance(capture_record, dict) else None
            if (not isinstance(expected_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha)
                    or not isinstance(expected_size, int) or expected_size <= 0
                    or expected_size > 8 * 1024 * 1024):
                capture_ok = False
                result["capabilities"]["capture"] = "EXPECTED_DIGEST_SIZE_INVALID"
            elif export_guest_file(
                "capture.png", f"{workspace}/capture.png",
                capture_identity=(expected_size, expected_sha),
            ) is not True:
                capture_ok = False
                result["capabilities"]["capture"] = "EXPORT_MISMATCH"
            else:
                result["capabilities"]["capture"] = "PASS"

        if not core_gui_ok or not capture_ok:
            result["capabilities"]["gui"] = "FAIL"
            result["error"] = result.get("error") or ("GUI_CAPTURE_FAILED" if not capture_ok else "GUI_CAPABILITY_FAILED")
        else:
            result["capabilities"]["gui"] = "PASS"

        cleanup_rm = ssh("cleanup-files", f"{verified_workspace} && /bin/rm -rf {folder}")
        cleanup_verify = ssh("cleanup-verify", f"/bin/test ! -e {folder} && /bin/test ! -L {folder}")
        if cleanup_rm.returncode == 0 and cleanup_verify.returncode == 0:
            result["capabilities"]["guest-cleanup"] = "PASS"
            result["cleanup"] = "PASS"
        else:
            result["capabilities"]["guest-cleanup"] = "PENDING"
            result["cleanup"] = "PENDING"
            result["error"] = result.get("error") or "GUEST_CLEANUP_PENDING"
            return result

        shutdown_status = "uncertain"
        try:
            shutdown = ssh("guest-graceful-shutdown", "/usr/bin/sudo -n /sbin/shutdown -h now", timed=20)
            shutdown_status = _shutdown_verdict(shutdown)
        except (subprocess.TimeoutExpired, OSError):
            shutdown_status = "uncertain"
        result["capabilities"]["shutdown-request"] = shutdown_status

        required_artifacts = {"app.zip", "gui-summary.json"}
        if result["capabilities"].get("capture") == "PASS":
            required_artifacts.add("capture.png")
        result["passed"] = (
            result["capabilities"].get("build") == "PASS"
            and result["capabilities"].get("codesign") == "PASS"
            and result["capabilities"].get("gui") == "PASS"
            and required_artifacts.issubset(result["artifacts"])
            and result["cleanup"] == "PASS"
        )
        return result
    except (OSError, TypeError, ValueError, TimeoutError, subprocess.TimeoutExpired) as error:
        result["error"] = type(error).__name__
        return result
    finally:
        try:
            ssh = state.get("ssh")
            workspace = state.get("workspace")
            if not state.get("workspace_possible"):
                result["cleanup"] = "PASS"
                result["capabilities"]["guest-cleanup"] = "NO_WORKSPACE_CREATED"
            if ssh is not None and workspace and not state.get("skip_cleanup") and result.get("cleanup") != "PASS":
                def final_call(case, command):
                    return call(case, ["/usr/bin/ssh", *state["opts"], state["dest"], command],
                                timeout=20, cleanup=True)
                quoted = _quote(workspace)
                absent = f"/bin/test ! -e {quoted} && /bin/test ! -L {quoted}"
                if final_call("cleanup-check-final", absent).returncode != 0:
                    final_call("cleanup-files-final",
                               f'{state["workspace_proof"]} && /bin/rm -rf {quoted}')
                if final_call("cleanup-verify-final", absent).returncode == 0:
                    result["capabilities"]["guest-cleanup"] = "PASS"
                    result["cleanup"] = "PASS"
                    try:
                        shutdown = final_call("guest-graceful-shutdown-final", "/usr/bin/sudo -n /sbin/shutdown -h now")
                        result["capabilities"]["shutdown-request"] = _shutdown_verdict(shutdown)
                    except (subprocess.TimeoutExpired, OSError):
                        result["capabilities"]["shutdown-request"] = "uncertain"
        except (OSError, TypeError, ValueError, TimeoutError, subprocess.TimeoutExpired):
            pass
        if scratch is not None:
            scratch.cleanup()
