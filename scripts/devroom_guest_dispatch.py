"""Opt-in Guest VM workload bridge for the admission controller.

The Host controller owns admission.  This module only starts a bounded local
supervisor after a reservation exists.  That supervisor waits for the existing
reservation to become ``launched`` before it invokes the VM job with the same
absolute packet path.  No Host model process, thread, or turn is fabricated for
this route.
"""

from __future__ import annotations

import argparse
import hashlib

from devroom_process_identity import fingerprint_matches, ps_environment
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Mapping


UBUNTU_RUNNER = "00000001-1234-4ABC-8000-000000000001"
UBUNTU_ENVIRONMENT = "utm-ubuntu"
VM_JOB_RECIPE = "ubuntu-guest-workload-v1"
CAPABILITY_REGISTRY = "config/guest-worker-capabilities.json"
ROUTE_SPECS = {
    VM_JOB_RECIPE: (UBUNTU_RUNNER, UBUNTU_ENVIRONMENT, "linux"),
    "macos-guest-c-activation-v1": ("00000003-1234-4ABC-8000-000000000003", "utm-maclab", "macos"),
    "windows-guest-workload-v1": ("00000002-1234-4ABC-8000-000000000002", "utm-winlab", "windows"),
}
VM_JOB_PROTOCOL = "devroom-vm-job-v1"
LOGIN_QUALIFICATION_TASKS = frozenset({"ACT-UBUNTU-GUEST-LOGIN", "ACT-UBUNTU-GUEST-LOGIN-R2"})
SERVE_MODE = "serve-scheduled"
CONTROLLER_MODE = "guest_vm_job"
POLICY_SCHEMA_VERSION = 1
DEFAULT_WAIT_SECONDS = 30.0
MAX_WAIT_SECONDS = 300.0
SUPERVISOR_RECEIPT = "guest-supervisor-receipt.json"
SUPERVISOR_LOG = "guest-supervisor.log"
TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
RESERVATION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SECRET_ENV_NAMES = {
    "CODEX_API_KEY",
    "CODEX_ACCESS_TOKEN",
    "CODEX_SQLITE_HOME",
    "DEEPSEEK_API_KEY",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
}
_SUPERVISOR_PROCESSES: dict[int, subprocess.Popen[Any]] = {}


class GuestDispatchError(RuntimeError):
    """Expected Guest route denial or launch failure."""


def _object(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise GuestDispatchError(f"{label} must be an object")
    return value


def _nonempty(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise GuestDispatchError(f"{label} must be a non-empty string")
    return value.strip()


def _read_json_object(path: Path, label: str) -> dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
        value = json.loads(raw)
    except FileNotFoundError as exc:
        raise GuestDispatchError(f"{label} is missing") from exc
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise GuestDispatchError(f"{label} is unreadable") from exc
    return _object(value, label)


def _root_policy_file(root: Path, relative: str) -> dict[str, Any]:
    root = root.resolve(strict=False)
    path = root / relative
    try:
        root_stat = root.stat()
        path_stat = path.lstat()
    except OSError as exc:
        raise GuestDispatchError(f"Guest policy {relative} is unavailable") from exc
    if stat.S_ISLNK(path_stat.st_mode) or not stat.S_ISREG(path_stat.st_mode):
        raise GuestDispatchError(f"Guest policy {relative} must be a regular file")
    if path_stat.st_uid != root_stat.st_uid:
        raise GuestDispatchError(f"Guest policy {relative} is not room-owned")
    if path_stat.st_mode & 0o022:
        raise GuestDispatchError(f"Guest policy {relative} is writable by group/other")
    return _read_json_object(path, f"Guest policy {relative}")


def load_room_policy(root: Path) -> dict[str, Any]:
    """Load the explicit room-owned enable flag, denying by default."""

    room = _root_policy_file(root, "config/room.json")
    workers = _object(room.get("workers"), "config/room.json workers")
    raw = workers.get("guest_worker")
    if raw is None:
        try:
            raw = _root_policy_file(
                root, "config/guest-worker-policy.json"
            )
        except GuestDispatchError as exc:
            if "is missing" in str(exc):
                raise GuestDispatchError(
                    "Guest worker policy is not enabled for this room"
                ) from exc
            raise
    policy = _object(raw, "Guest worker room policy")
    if policy.get("schema_version") != POLICY_SCHEMA_VERSION:
        raise GuestDispatchError("Guest worker room policy schema_version must be 1")
    if policy.get("enabled") is not True:
        raise GuestDispatchError("Guest worker room policy is not enabled")
    if "capability_registry" in policy:
        if policy["capability_registry"] != CAPABILITY_REGISTRY:
            raise GuestDispatchError("Guest capability registry path is not approved")
        registry = _root_policy_file(root, CAPABILITY_REGISTRY)
        if registry.get("schema_version") != 1 or registry.get("guest_default_enabled") is not False:
            raise GuestDispatchError("Guest capability registry has an unsupported scope")
        routing = _object(registry.get("routing"), "Guest capability registry routing")
        return {"schema_version": 1, "enabled": True, "capability_registry": CAPABILITY_REGISTRY,
                "routes": routing}
    if policy.get("runner") != UBUNTU_RUNNER:
        raise GuestDispatchError("Guest worker room policy does not name Ubuntu exactly")
    if policy.get("recipe") != VM_JOB_RECIPE:
        raise GuestDispatchError("Guest worker room policy recipe is not approved")
    return {
        "schema_version": POLICY_SCHEMA_VERSION,
        "enabled": True,
        "runner": UBUNTU_RUNNER,
        "environment": UBUNTU_ENVIRONMENT,
        "recipe": VM_JOB_RECIPE,
    }


def _lab_runner(task: Any, expected_runner: str, environment: str, platform: str) -> None:
    lab = task.data.get("lab")
    if lab is None:
        requirements = task.data.get("requirements") or {}
        if isinstance(requirements, dict):
            lab = requirements.get("lab")
    if not isinstance(lab, dict):
        raise GuestDispatchError("Guest worker requires lab.runner")
    runner = lab.get("runner")
    if isinstance(runner, dict):
        runner = runner.get("id", runner.get("uuid"))
    if runner != expected_runner:
        raise GuestDispatchError("Guest worker requires the exact VM runner")
    platform_name = lab.get("platform")
    architecture = lab.get("arch")
    if platform_name not in (None, platform):
        raise GuestDispatchError("Guest worker lab platform does not match the route")
    if architecture not in (None, "arm64"):
        raise GuestDispatchError("Guest worker requires an arm64 runner")
    if lab.get("environment") not in (None, environment):
        raise GuestDispatchError("Guest worker environment does not match the route")
    if task.data.get("lab_environment") not in (None, environment):
        raise GuestDispatchError("Guest worker lab_environment does not match the route")


def _registry_capability(policy: dict, task: Any, recipe: str, runner: str, environment: str, provider: str) -> None:
    row = _object(policy["routes"].get(environment), "Guest capability for environment")
    if row.get("recipe") != recipe or row.get("runner") != runner:
        raise GuestDispatchError("Guest capability registry binding differs from the route")
    capability = _object(_object(row.get("providers"), "Guest capability providers").get(provider),
                         "Guest provider capability")
    allowed = capability.get("task_ids")
    if not isinstance(allowed, list) or not all(isinstance(value, str) for value in allowed):
        raise GuestDispatchError("Guest qualification task allowlist is invalid")
    if "oracle_ids" in capability:
        oracles = capability["oracle_ids"]
        vm_job = task.data["vm_job"]
        workload = _object(vm_job.get("workload", {}), "Guest workload")
        oracle = workload.get("oracle_id", workload.get("oracle", vm_job.get("oracle_id", vm_job.get("oracle"))))
        if not isinstance(oracles, list) or not isinstance(oracle, str) or oracle not in oracles:
            raise GuestDispatchError("Guest workload needs an oracle verified for this route")
    if capability.get("dispatch") == "QUALIFICATION_ONLY":
        if task.project_id == "room-demo-000000000001" and task.task_id in allowed:
            return
    elif capability.get("dispatch") == "VERIFIED_SCOPED" and (not allowed or task.task_id in allowed):
        return
    raise GuestDispatchError("Guest provider has no dispatch capability for this task")


def route_for_task(task: Any) -> dict[str, Any] | None:
    """Return the pinned Guest route or use the existing Host Codex path."""
    requested = task.data.get("guest_worker")
    if requested is None:
        vm_job = task.data.get("vm_job")
        if isinstance(vm_job, dict) and vm_job.get("recipe") == VM_JOB_RECIPE:
            raise GuestDispatchError("ubuntu-guest-workload-v1 requires the guest_worker marker")
        return None
    marker = _object({} if requested is True else requested, "Guest worker routing marker")
    allowed = {"enabled", "runner", "environment", "recipe", "transport"}
    unknown = sorted(set(marker) - allowed)
    if unknown:
        raise GuestDispatchError("Guest worker marker has unsupported fields: " + ", ".join(unknown))
    if marker.get("enabled", True) is not True:
        raise GuestDispatchError("Guest worker marker is not enabled")
    if marker.get("transport", "vm_job") not in {"vm_job", "vm-job"}:
        raise GuestDispatchError("Guest worker marker transport must be vm_job")
    vm_job = _object(task.data.get("vm_job"), "Guest worker vm_job")
    if vm_job.get("protocol") != VM_JOB_PROTOCOL:
        raise GuestDispatchError("Guest worker vm_job protocol is not trusted")
    recipe = vm_job.get("recipe")
    if not isinstance(recipe, str) or recipe not in ROUTE_SPECS:
        raise GuestDispatchError("Guest worker vm_job recipe is not approved")
    runner, environment, platform = ROUTE_SPECS[recipe]
    if recipe == VM_JOB_RECIPE and marker.get("runner", runner) != runner:
        raise GuestDispatchError("Guest worker marker does not name Ubuntu exactly")
    if any(marker.get(key, value) != value for key, value in
           (("runner", runner), ("environment", environment), ("recipe", recipe))):
        raise GuestDispatchError("Guest worker marker does not match the exact route")
    _lab_runner(task, runner, environment, platform)
    policy = load_room_policy(task.root)
    provider = getattr(task, "provider", task.data.get("provider"))
    if provider not in {"deepseek", "openai-login"}:
        raise GuestDispatchError("Guest worker route requires the admission provider")
    if "routes" in policy:
        _registry_capability(policy, task, recipe, runner, environment, provider)
        policy = {key: value for key, value in policy.items() if key != "routes"}
    elif recipe != VM_JOB_RECIPE or (
        provider == "openai-login" and task.task_id not in LOGIN_QUALIFICATION_TASKS
    ):
        raise GuestDispatchError("Guest worker route requires the legacy Ubuntu capability")
    return {
        "schema_version": 1, "transport": "vm_job", "mode": SERVE_MODE,
        "recipe": recipe, "protocol": VM_JOB_PROTOCOL, "runner": runner,
        "environment": environment, "packet": str(Path(task.path).resolve()), "policy": policy,
    }


def is_guest_runtime(runtime: Mapping[str, Any]) -> bool:
    marker = runtime.get("guest_worker")
    if runtime.get("controller_mode") != CONTROLLER_MODE or not isinstance(marker, Mapping):
        return False
    recipe = marker.get("recipe")
    if not isinstance(recipe, str) or recipe not in ROUTE_SPECS:
        return False
    runner, environment, _ = ROUTE_SPECS[recipe]
    return marker.get("runner") == runner and marker.get("environment", environment) == environment


def _packet_path(root: Path, packet: str | Path, task_id: str) -> Path:
    root = root.resolve(strict=False)
    path = Path(packet).expanduser().resolve(strict=False)
    expected = (root / "tasks" / task_id / "task.json").resolve(strict=False)
    if path != expected:
        raise GuestDispatchError("Guest packet must be the exact absolute task packet")
    try:
        path_stat = path.lstat()
    except OSError as exc:
        raise GuestDispatchError("Guest task packet is unavailable") from exc
    if stat.S_ISLNK(path_stat.st_mode) or not stat.S_ISREG(path_stat.st_mode):
        raise GuestDispatchError("Guest task packet must be a regular file")
    return path


def _vm_job_script(root: Path) -> Path:
    root = root.resolve(strict=False)
    path = (root / "scripts" / "devroom_vm_job.py").resolve(strict=False)
    try:
        root_stat = root.stat()
        path_stat = path.lstat()
    except OSError as exc:
        raise GuestDispatchError("scripts/devroom_vm_job.py is unavailable") from exc
    if stat.S_ISLNK(path_stat.st_mode) or not stat.S_ISREG(path_stat.st_mode):
        raise GuestDispatchError("scripts/devroom_vm_job.py must be a regular file")
    if path_stat.st_uid != root_stat.st_uid:
        raise GuestDispatchError("scripts/devroom_vm_job.py is not room-owned")
    if path_stat.st_mode & 0o022:
        raise GuestDispatchError("scripts/devroom_vm_job.py is writable by group/other")
    return path


def _clean_environment() -> dict[str, str]:
    environment = {
        key: value
        for key, value in os.environ.items()
        if key not in SECRET_ENV_NAMES
    }
    environment.update(
        {
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "LC_CTYPE": "C.UTF-8",
        }
    )
    return environment


def _process_fingerprint(pid: int) -> str:
    try:
        completed = subprocess.run(
            ["/bin/ps", "-ww", "-p", str(pid), "-o", "lstart=,command="],
            env=ps_environment(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        completed = None
    fingerprint = (
        completed.stdout.strip()
        if completed is not None and completed.returncode == 0
        else ""
    )
    if fingerprint:
        return fingerprint
    try:
        from devroom_tmux import _observe_process_libproc

        observed, complete = _observe_process_libproc(pid)
    except (ImportError, OSError, ValueError):
        return ""
    return observed if complete and isinstance(observed, str) else ""


def process_is_owned(pid: Any, fingerprint: Any) -> bool:
    return (
        isinstance(pid, int)
        and pid > 1
        and isinstance(fingerprint, str)
        and bool(fingerprint)
        and fingerprint_matches(fingerprint, _process_fingerprint(pid))
    )


def spawn_supervisor(
    task: Any,
    packet: str | Path,
    reservation_id: str,
    *,
    wait_seconds: float = DEFAULT_WAIT_SECONDS,
) -> dict[str, Any]:
    """Spawn the room-local supervisor and return its real process identity."""

    if not RESERVATION_ID_RE.fullmatch(reservation_id):
        raise GuestDispatchError("Guest reservation ID is invalid")
    if not 0 < wait_seconds <= MAX_WAIT_SECONDS:
        raise GuestDispatchError("Guest supervisor wait must be bounded")
    root = Path(task.root).resolve(strict=False)
    packet_path = _packet_path(root, packet, task.task_id)
    vm_job = _vm_job_script(root)
    route = route_for_task(task)
    if route is None:
        raise GuestDispatchError("Guest supervisor requires an enabled marker")
    helper = Path(__file__).resolve(strict=True)
    log_path = task.task_dir / SUPERVISOR_LOG
    command = [
        sys.executable,
        "-B",
        str(helper),
        "_supervise",
        "--root",
        str(root),
        "--packet",
        str(packet_path),
        "--reservation-id",
        reservation_id,
        "--wait-seconds",
        str(wait_seconds),
    ]
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("ab", buffering=0) as log:
            process = subprocess.Popen(
                command,
                cwd=str(task.cwd),
                env=_clean_environment(),
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=log,
                start_new_session=True,
                close_fds=True,
            )
    except OSError as exc:
        raise GuestDispatchError("Guest supervisor could not be started") from exc
    _SUPERVISOR_PROCESSES[process.pid] = process
    fingerprint = ""
    previous = ""
    stable = 0
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        current = _process_fingerprint(process.pid)
        if current and current == previous:
            stable += 1
            fingerprint = current
            if stable >= 3:
                break
        else:
            previous = current
            stable = 1 if current else 0
        if process.poll() is not None:
            break
        time.sleep(0.02)
    if not fingerprint:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)
        raise GuestDispatchError("Guest supervisor identity could not be proven")
    return {
        "pid": process.pid,
        "pid_fingerprint": fingerprint,
        "supervisor_argv": command,
        "vm_job_argv": [sys.executable, "-B", str(vm_job), SERVE_MODE, str(packet_path)],
        "log_path": str(log_path),
        "started_at": _utc_now(),
    }


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _atomic_json(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temp_path = Path(temporary)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        temp_path.chmod(0o600)
        os.replace(temp_path, path)
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        temp_path.unlink(missing_ok=True)


def job_key(task_id: str, attempt: int, reservation_id: str) -> str:
    value = f"{task_id}:{attempt}:{reservation_id}".encode("utf-8")
    return hashlib.sha256(value).hexdigest()


def receipt_for_runtime(task: Any, runtime: Mapping[str, Any]) -> dict[str, Any] | None:
    if not is_guest_runtime(runtime):
        return None
    reservation_id = runtime.get("reservation_id")
    if not isinstance(reservation_id, str):
        return None
    path = task.task_dir / SUPERVISOR_RECEIPT
    try:
        receipt = _read_json_object(path, "Guest supervisor receipt")
    except GuestDispatchError:
        return None
    expected = job_key(task.task_id, task.attempt, reservation_id)
    if (
        receipt.get("job_key") != expected
        or receipt.get("task_id") != task.task_id
        or receipt.get("project_id") != task.project_id
        or receipt.get("attempt") != task.attempt
        or receipt.get("reservation_id") != reservation_id
    ):
        return None
    return receipt


def _reservation_launched(
    root: Path,
    task_id: str,
    attempt: int,
    project_id: str,
    reservation_id: str,
    environment: str = UBUNTU_ENVIRONMENT,
) -> bool:
    path = root / "tasks" / "runtime" / "admission.json"
    try:
        state = _read_json_object(path, "Admission state")
    except GuestDispatchError:
        return False
    reservations = state.get("reservations")
    if not isinstance(reservations, dict):
        return False
    reservation = reservations.get(reservation_id)
    if not isinstance(reservation, dict):
        return False
    claims = reservation.get("resource_claims")
    return (
        reservation.get("state") == "launched"
        and reservation.get("task_id") == task_id
        and reservation.get("attempt") == attempt
        and reservation.get("project_id") == project_id
        and isinstance(claims, dict)
        and claims.get(f"lab:environment:{environment}") == "EXCLUSIVE"
    )


def _supervisor_receipt_path(root: Path, task_id: str) -> Path:
    return root / "tasks" / task_id / SUPERVISOR_RECEIPT


def supervise(
    *,
    root: Path,
    packet: Path,
    reservation_id: str,
    wait_seconds: float,
) -> int:
    root = Path(root).resolve(strict=True)
    packet = Path(packet).resolve(strict=True)
    if not TASK_ID_RE.fullmatch(packet.parent.name):
        raise GuestDispatchError("Guest task ID is invalid")
    packet = _packet_path(root, packet, packet.parent.name)
    task_data = _read_json_object(packet, "Guest task packet")

    class RouteTask:
        pass

    task = RouteTask()
    task.root = root
    task.path = packet
    task.task_dir = packet.parent
    task.task_id = _nonempty(task_data.get("task_id"), "task_id")
    task.attempt = task_data.get("attempt")
    task.project_id = _nonempty(task_data.get("project_id"), "project_id")
    task.provider = task_data.get("provider")
    task.cwd = Path(_nonempty(task_data.get("cwd"), "cwd"))
    task.data = task_data
    if not packet.parent.name == task.task_id:
        raise GuestDispatchError("Guest packet directory does not match task_id")
    if not isinstance(task.attempt, int) or isinstance(task.attempt, bool) or task.attempt < 1:
        raise GuestDispatchError("Guest attempt must be a positive integer")
    if not _path_is_under(task.cwd.resolve(strict=False), root):
        raise GuestDispatchError("Guest cwd escapes the room")
    route = route_for_task(task)
    if route is None:
        raise GuestDispatchError("Guest supervisor has no enabled route")
    vm_job = _vm_job_script(root)
    receipt_path = _supervisor_receipt_path(root, task.task_id)
    key = job_key(task.task_id, task.attempt, reservation_id)
    receipt: dict[str, Any] = {
        "schema_version": 1,
        "job_key": key,
        "task_id": task.task_id,
        "project_id": task.project_id,
        "attempt": task.attempt,
        "reservation_id": reservation_id,
        "state": "WAITING_FOR_LAUNCH",
        "supervisor_pid": os.getpid(),
        "started_at": _utc_now(),
        "wait_seconds": wait_seconds,
    }
    _atomic_json(receipt_path, receipt)
    deadline = time.monotonic() + wait_seconds
    while time.monotonic() < deadline:
        if _reservation_launched(
            root,
            task.task_id,
            task.attempt,
            task.project_id,
            reservation_id,
            route["environment"],
        ):
            break
        time.sleep(0.05)
    else:
        receipt.update(
            {
                "state": "WAIT_TIMEOUT",
                "finished_at": _utc_now(),
                "exit_code": 75,
            }
        )
        _atomic_json(receipt_path, receipt)
        return 75

    stop_signal: list[int] = []

    def on_signal(signum: int, _frame: Any) -> None:
        stop_signal.append(signum)

    previous_handlers = {
        signum: signal.signal(signum, on_signal)
        for signum in (signal.SIGTERM, signal.SIGINT)
    }
    command = [sys.executable, "-B", str(vm_job), SERVE_MODE, str(packet)]
    try:
        child = subprocess.Popen(
            command,
            cwd=str(task.cwd),
            env=_clean_environment(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
    except OSError as exc:
        for signum, handler in previous_handlers.items():
            signal.signal(signum, handler)
        receipt.update(
            {
                "state": "LAUNCH_FAILED",
                "finished_at": _utc_now(),
                "exit_code": 74,
                "error": type(exc).__name__,
                "vm_job_argv": command,
            }
        )
        _atomic_json(receipt_path, receipt)
        return 74
    receipt.update(
        {
            "state": "RUNNING",
            "launched_at": _utc_now(),
            "vm_job_pid": child.pid,
            "vm_job_argv": command,
        }
    )
    _atomic_json(receipt_path, receipt)
    try:
        while child.poll() is None:
            if stop_signal:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=2)
                break
            time.sleep(0.1)
        exit_code = child.wait()
    finally:
        for signum, handler in previous_handlers.items():
            signal.signal(signum, handler)
    receipt.update(
        {
            "state": "STOPPED" if stop_signal else "COMPLETED",
            "finished_at": _utc_now(),
            "exit_code": exit_code,
            "signal": stop_signal[0] if stop_signal else None,
        }
    )
    _atomic_json(receipt_path, receipt)
    return exit_code


def _path_is_under(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    supervise_parser = subparsers.add_parser("_supervise")
    supervise_parser.add_argument("--root", required=True)
    supervise_parser.add_argument("--packet", required=True)
    supervise_parser.add_argument("--reservation-id", required=True)
    supervise_parser.add_argument(
        "--wait-seconds", type=float, default=DEFAULT_WAIT_SECONDS
    )
    args = parser.parse_args(argv)
    try:
        if args.command == "_supervise":
            if not 0 < args.wait_seconds <= MAX_WAIT_SECONDS:
                raise GuestDispatchError("Guest supervisor wait must be bounded")
            return supervise(
                root=Path(args.root),
                packet=Path(args.packet),
                reservation_id=args.reservation_id,
                wait_seconds=args.wait_seconds,
            )
    except (GuestDispatchError, OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
