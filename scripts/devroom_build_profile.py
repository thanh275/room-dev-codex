"""Read-only build sizing within the existing GRM and reservation limits."""
from __future__ import annotations

import math
import subprocess
from pathlib import Path
from statistics import mean

from devroom_admission import ACTIVE_RESERVATION_STATES, AdmissionStore
from devroom_events import EventError


def add_profile_parser(commands):
    p = commands.add_parser("build-profile", help="Size a future build using current GRM headroom")
    p.add_argument("--profile", choices=("AUTO", "BALANCED", "PERFORMANCE", "MAXIMUM"))
    p.add_argument("--large-cpp", action="store_true", help="Prefer performance for a C++ or Qt build")
    p.add_argument("--reservation-id", help="Cap jobs to this active reservation owned by the project")
    p.add_argument("--jobs", type=int, help="Additional maximum for the project driver")
    p.add_argument("--guest-vcpu", type=int)
    p.add_argument("--guest-available-mib", type=int, help="Guest available memory before starting")
    p.add_argument("--guest-cpu-percent", type=float, help="Guest CPU utilization before starting")
    p.add_argument("--other-builds", type=int, help="Other builds sharing this same execution budget")
    p.add_argument("--compiler-mib", type=float, action="append", default=[], help="Observed RSS per job")
    p.add_argument("--peak-mib", type=float, help="Peak memory of a compiler job, in MiB")
    p.add_argument("--link-mib", type=float, help="Observed link peak, in MiB")
    p.add_argument("--disk-busy-percent", type=float)
    p.add_argument("--paging-out", action="store_true", help="Sustained paging was observed")


def ac_power():
    try:
        result = subprocess.run(["/usr/bin/pmset", "-g", "batt"], capture_output=True,
                                text=True, timeout=3, check=True)
    except (OSError, subprocess.SubprocessError):
        return None
    if "AC Power" in result.stdout:
        return True
    if "Battery Power" in result.stdout:
        return False
    return None


def calculate(policy, args, *, cpu, memory_mib, pressure, plugged):
    guest = args.guest_vcpu is not None
    if guest != (args.guest_available_mib is not None) or (not guest and args.guest_cpu_percent is not None):
        raise EventError("Provide guest vCPU and available RAM together for a VM build")
    if args.other_builds is not None and args.other_builds < 0:
        raise EventError("Other build count cannot be negative")
    for value in (args.jobs, args.guest_vcpu, args.peak_mib, args.link_mib, *args.compiler_mib):
        if value is not None and (not math.isfinite(value) or value <= 0):
            raise EventError("Build budgets and memory samples must be positive")
    for percent in (args.guest_cpu_percent, args.disk_busy_percent):
        if percent is not None and not 0 <= percent <= 100:
            raise EventError("Utilization must be in the range 0 to 100")
    if guest and args.guest_available_mib < 0:
        raise EventError("Available memory cannot be negative")
    peak = max([args.peak_mib or 0, *args.compiler_mib])
    job_mib = max(policy["compiler_min_budget_mib"], math.ceil(peak * policy["compiler_safety_factor"]))
    link_mib = max(policy["link_budget_mib"], math.ceil((args.link_mib or 0) * policy["compiler_safety_factor"]))
    requested = args.profile or policy["default"]
    reasons = []
    if pressure != "normal":
        reasons.append("HOST_PRESSURE_" + str(pressure or "UNKNOWN").upper())
    if plugged is not True:
        reasons.append("BATTERY_OR_POWER_UNKNOWN")
    if args.peak_mib is None:
        reasons.append("COMPILER_PEAK_UNKNOWN")
    if args.other_builds is None:
        reasons.append("BUILD_COUNT_UNKNOWN")
    if guest and args.guest_cpu_percent is None:
        reasons.append("GUEST_CPU_USAGE_UNKNOWN")
    if args.disk_busy_percent is not None and args.disk_busy_percent >= 90:
        reasons.append("DISK_BUSY")
    if args.paging_out:
        reasons.append("PAGING_OUT")
    selected = requested
    if requested == "AUTO":
        selected = policy["large_cpp_preference"] if args.large_cpp else "BALANCED"
    if reasons:
        selected = "BALANCED"
    profile = policy["profiles"][selected]
    if guest:
        guest_cores = args.guest_vcpu * (1 - (args.guest_cpu_percent or 0) / 100)
        cpu = min(cpu, guest_cores)
        memory_mib = min(memory_mib, max(0, args.guest_available_mib - policy["guest_reserve_mib"]))
    # 'other_builds' refers only to consumers inside this same budget.
    # Separate GRM reservations are already accounted for by the caller.
    shares = 1 + (args.other_builds or 0)
    cpu_limit = math.floor(cpu * profile["cpu_fraction"] / shares)
    if cpu >= shares:
        cpu_limit = max(1, cpu_limit)
    ram_limit = math.floor(memory_mib / shares / job_mib)
    jobs = min(cpu_limit, ram_limit)
    if args.jobs is not None:
        jobs = min(jobs, args.jobs)
    if pressure == "critical" or args.paging_out:
        jobs = 0
    links = min(jobs, profile["link_jobs"], math.floor(memory_mib / shares / link_mib))
    if not links:
        reasons.append("LINK_HEADROOM_INSUFFICIENT")
    return {
        "requested": requested, "selected": selected, "reasons": reasons,
        "cpu_budget": round(cpu, 2), "memory_budget_mib": math.floor(memory_mib),
        "other_builds_in_budget": args.other_builds, "pressure": pressure, "ac_power": plugged,
        "observed_mean_mib": round(mean(args.compiler_mib), 1) if args.compiler_mib else None,
        "observed_peak_mib": args.peak_mib, "job_budget_mib": job_mib, "link_budget_mib": link_mib,
        "compile_jobs": jobs, "link_jobs": links,
        "cmake_args": ["--parallel", str(jobs)] if jobs else [],
        "ninja_args": ["-j", str(jobs)] if jobs else [],
        "driver_args": ["--jobs", str(jobs)] if jobs else [],
        "new_tree_pool_args": [f"-DCMAKE_JOB_POOLS=compile={jobs};link={links}",
                               "-DCMAKE_JOB_POOL_COMPILE=compile", "-DCMAKE_JOB_POOL_LINK=link"] if links else [],
        "decision": "WAIT" if not jobs else "COMPILE_ONLY" if not links else "SIZED",
    }


def build_profile(root: Path, boss: dict, args):
    store = AdmissionStore(root)
    snapshot = store._resource_snapshot()
    with store._locked():
        state = store._read_state()
        account = store._resource_accounting(state, snapshot)
        policy = store._resource_policy()["build_profiles"]
        active = {key: row for key, row in state["reservations"].items()
                  if row["state"] in ACTIVE_RESERVATION_STATES}
    grant = None
    if args.reservation_id:
        grant = active.get(args.reservation_id)
        if not grant or grant["project_id"] != boss["project_id"]:
            raise EventError("Use an active reservation belonging to this project")

    def budget(key):
        dim = account["dimensions"][key]
        if dim["unknown"] or account["measurement_stale"]:
            return 0
        if grant:
            # A grant already consumes commitment headroom. Do not charge it twice.
            return min(dim["allocatable"], grant["requirements"].get(key, 0))
        return dim["available"] or 0

    output = calculate(policy, args, cpu=budget("cpu"), memory_mib=budget("memory_mb"),
                       pressure=account.get("memory_pressure_state"), plugged=ac_power())
    output.update(measured_at=account["measured_at"], owner_reserve=account["owner_reserve"],
                  active_reservations=len(active), scope="reservation" if grant else "planning",
                  grants_admission=False, changes_running_build=False)
    return output
