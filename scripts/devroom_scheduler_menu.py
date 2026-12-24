"""Interactive macOS menu. All mode changes use the Owner console gate."""

import json
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

from devroom_admission import ACTIVE_RESERVATION_STATES, AdmissionError
from devroom_boss import IDENTIFIER as ID
from devroom_events import EventError
from devroom_scheduler_control import LAUNCH_STATES, set_local_mode

ROOT = Path(__file__).resolve().parents[1]
CLI = [sys.executable, str(ROOT / "scripts/devroom.py")]


# Only read ordinary metadata, never key.txt, auth.json, raw sessions or logs.
def read_json(path):
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 4 * 1024 * 1024:
            return None
        path.resolve().relative_to(ROOT.resolve())
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError):
        return None


def run(args, timeout=15):
    try:
        p = subprocess.run(
            args,
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "Lệnh quá thời gian chờ."
    except OSError as e:
        return 125, "", str(e)


def controller(*args, timeout=15):
    return run(CLI + list(args), timeout)


def ask(message):
    print(message, end="", flush=True)
    line = sys.stdin.readline()
    return line.strip() if line else None


def parse_json(s):
    try:
        return json.loads(s)
    except (ValueError, TypeError):
        return None


def objects(node):
    if isinstance(node, dict):
        yield node
        for val in node.values():
            if isinstance(val, (dict, list)):
                yield from objects(val)
    elif isinstance(node, list):
        for val in node:
            yield from objects(val)


def first_string(d, keys):
    for k in keys:
        v = d.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return ""


def safe_text(s):
    return "".join(c for c in str(s) if c.isprintable())[:180]


def project_name(pid):
    return re.sub(r"-[0-9a-f]{10,}$", "", pid, flags=re.I).replace("-", " ").upper()


def read_projects():
    projects = {}
    base = ROOT / "PROJECTS"
    if base.is_dir() and not base.is_symlink():
        for folder in sorted(base.iterdir()):
            if folder.is_symlink() or not folder.is_dir() or not ID.fullmatch(folder.name):
                continue
            d = read_json(folder / "checkpoint.json")
            if not isinstance(d, dict):
                continue
            pid = first_string(d, ("project_id", "stable_id")) or folder.name
            if pid != folder.name or not ID.fullmatch(pid):
                continue
            name = first_string(d, ("project_name", "display_name", "name", "title")) or project_name(pid)
            path = first_string(d, ("canonical_path", "project_root", "root_path", "root"))
            projects[pid] = {"name": name, "path": path, "marks": set()}
    return projects


def boss_inventory():
    # Prefer official read-only list, when this installed version exposes one.
    rc, out, err = controller("boss", "--help")
    if rc:
        return "", False
    help_text = out + "\n" + err
    for sub in ("list", "projects", "status", "ls"):
        if not re.search(r"^\s+" + re.escape(sub) + r"\s{2,}", help_text, re.M):
            continue
        rc2, h, e = controller("boss", sub, "--help")
        if rc2:
            continue
        # Do not guess required arguments. Never run claim/recover/identity.
        usage = (h + "\n" + e).split("positional arguments:")[0]
        if not re.search(r"\bboss\s+" + sub + r"\b", usage):
            continue
        rc3, body, _ = controller("boss", sub)
        if not rc3 and body.strip():
            return body, True
    return "", False


def add_boss_records(projects, text):
    for row in objects(parse_json(text)):
        pid = first_string(row, ("project_id", "stable_id", "project"))
        if not ID.fullmatch(pid):
            continue
        project = projects.setdefault(pid, {"name": project_name(pid), "path": "", "marks": set()})
        name = first_string(row, ("project_name", "display_name", "name"))
        if name:
            project["name"] = name
        if not project["path"]:
            project["path"] = first_string(row, ("canonical_path", "project_root", "root_path"))
        state = first_string(
            row, ("presence", "native_presence", "boss_status", "state", "status")
        ).upper()
        if (
            row.get("loaded") is True
            or row.get("thread_loaded") is True
            or state in ("LOADED", "PRESENT", "ACTIVE_WAIT", "RUNNING", "ACTIVE")
        ):
            project["marks"].add(
                "Controller: " + safe_text(state or "LOADED") + " (không đồng nghĩa đang gọi API)"
            )
        elif state:
            project["marks"].add("Controller: " + safe_text(state))


def workload_marks(snapshot):
    """Keep reservations separate from runtime activity. Reject malformed rows."""
    if not isinstance(snapshot, dict) or not isinstance(snapshot.get("active_workloads"), list):
        return {}, True
    labels = defaultdict(set)
    running = 0
    for row in snapshot["active_workloads"]:
        if not isinstance(row, dict):
            return {}, True
        pid, reservation, state = row.get("project_id"), row.get("state"), row.get("runtime_state")
        if (
            not isinstance(pid, str)
            or not ID.fullmatch(pid)
            or not isinstance(reservation, str)
            or reservation not in ACTIVE_RESERVATION_STATES
            or (state is not None and not isinstance(state, str))
        ):
            return {}, True
        if state in LAUNCH_STATES:
            running += 1
            labels[pid].add("Scheduler: " + state)
        else:
            labels[pid].add("Scheduler: giữ chỗ (" + reservation + ")")
    total = snapshot.get("running")
    return dict(labels), type(total) is not int or total != running


def window_titles():
    if sys.platform != "darwin":
        return [], "Không chạy trên macOS; bỏ qua cửa sổ."
    # Window titles are optional evidence only. No GUI input or focus changes.
    # System Events can require Accessibility/Automation permission.
    code = """tell application "System Events"
set hits to {}
repeat with p in (application processes whose bundle identifier is "com.microsoft.VSCode" or bundle identifier is "com.microsoft.VSCodeInsiders")
try
repeat with w in windows of p
set end of hits to (name of w as text)
end repeat
end try
end repeat
set AppleScript's text item delimiters to linefeed
return hits as text
end tell"""
    rc, out, err = run(["/usr/bin/osascript", "-e", code], timeout=5)
    if rc:
        return (
            [],
            "Không đọc được tiêu đề VS Code (quyền macOS hoặc timeout); vẫn dùng controller/checkpoint.",
        )
    return [x.strip() for x in out.splitlines() if x.strip()], ""


def norm(s):
    return re.sub(r"[^\w]+", " ", s.casefold(), flags=re.UNICODE).strip()


def add_window_matches(projects, titles):
    aliases = defaultdict(set)
    for pid, p in projects.items():
        for v in (pid, p["name"], Path(p["path"]).name if p["path"] else ""):
            n = norm(v)
            if len(n) >= 4:
                aliases[n].add(pid)
    for title in titles:
        t = " " + norm(title) + " "
        hits = set()
        for alias, ids in aliases.items():
            if len(ids) == 1 and " " + alias + " " in t:
                hits.update(ids)
        if len(hits) == 1:
            projects[next(iter(hits))]["marks"].add("Khớp tiêu đề cửa sổ VS Code")
    return projects


def discover(status_text):
    projects = read_projects()
    body, ok = boss_inventory()
    if ok:
        add_boss_records(projects, body)
    labels, mismatch = workload_marks(status_text)
    if mismatch:
        print("Số liệu Scheduler không khớp. Đọc lại trạng thái trước khi chọn BOSS.")
        return []
    for pid, marks in labels.items():
        if pid in projects:
            projects[pid]["marks"].update(marks)
    titles, note = window_titles()
    add_window_matches(projects, titles)
    if note:
        print("Ghi chú:", note)
    if not ok:
        print(
            "Controller chưa cung cấp danh sách BOSS dạng đọc được qua CLI; dùng PROJECTS/*/checkpoint.json."
        )
    return sorted(
        projects.items(),
        key=lambda item: (
            not any(
                "Khớp tiêu đề" in m
                or "Scheduler:" in m
                or "Controller: ACTIVE" in m
                or "Controller: LOADED" in m
                or "Controller: RUNNING" in m
                for m in item[1]["marks"]
            ),
            item[1]["name"].casefold(),
            item[0],
        ),
    )


def confirmed(committed, observed, mode, pid):
    """A successful write and readback must describe the same live binding."""
    if mode not in ("SOLO", "MULTI_BOSS"):
        return False
    for row in (committed, observed):
        if not isinstance(row, dict) or row.get("scheduler_mode") != mode:
            return False
        if type(row.get("revision")) is not int or row["revision"] < 0:
            return False
        if mode == "SOLO":
            boss = row.get("solo_boss")
            if (
                row.get("solo_target_current") is not True
                or not isinstance(pid, str)
                or not ID.fullmatch(pid)
                or row.get("solo_project") != pid
                or not isinstance(boss, str)
                or not ID.fullmatch(boss)
                or type(row.get("generation")) is not int
                or row["generation"] < 1
            ):
                return False
        elif pid is not None or any(
            row.get(key) is not None for key in ("solo_project", "solo_boss", "generation")
        ):
            return False
    return all(committed.get(key) == observed.get(key) for key in ("solo_boss", "generation", "revision"))


def show_status():
    rc, out, err = controller("scheduler", "status")
    data = parse_json(out)
    if rc or not isinstance(data, dict):
        print("Không đọc được trạng thái Scheduler.", safe_text(err))
        return None
    print("\n--- Trạng thái Scheduler ---")
    print(json.dumps(data, ensure_ascii=False, indent=2))
    if data.get("scheduler_mode") == "SOLO" and data.get("solo_target_current") is not True:
        print("Chưa xác minh được liên kết SOLO. Hãy kiểm tra lại BOSS.")
    return data


def change(mode, pid=None):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print("Hãy mở menu trong Terminal tương tác của Owner để chuyển chế độ.")
        return
    try:
        result = set_local_mode(ROOT, mode, pid)
    except (OSError, ValueError, EventError, AdmissionError) as exc:
        print("Chưa xác nhận được thay đổi.", safe_text(exc))
        show_status()
        return
    status = show_status()
    if confirmed(result, status, mode, pid):
        print(
            "\nTHÀNH CÔNG: "
            + ("Scheduler ON — MULTI-BOSS" if pid is None else "Scheduler OFF — SOLO MODE cho " + pid)
        )
    else:
        print("Chưa xác nhận được chế độ và liên kết BOSS. Kiểm tra trạng thái trước khi thử lại.")


def main():
    print("\nROOM DEV CODEX | SCHEDULER CONTROL")
    print("Root:", ROOT)
    print("1 = ON / chia sẻ công bằng; 2 = OFF / chọn BOSS SOLO.")
    print("OFF không dừng Scheduler, Worker hoặc VM đang chạy.\n")
    while True:
        status = show_status()
        if status is None:
            print("Chưa thay đổi gì. Kiểm tra controller hoặc cập nhật BOSS.")
            return 1
        print("\n[1] ON  — MULTI-BOSS\n[2] OFF — SOLO MODE\n[0] Thoát")
        choice = ask("Chọn 1, 2 hoặc 0 rồi Enter: ")
        if choice in (None, "0"):
            return 0
        if choice == "1":
            change("MULTI_BOSS")
            if ask("\nEnter để về menu, 0 để thoát: ") in (None, "0"):
                return 0
        elif choice == "2":
            print("\nĐang dò danh sách BOSS / Project...")
            rows = discover(status)
            if not rows:
                print("Chưa có danh sách hợp lệ. Không chuyển chế độ.")
                continue
            print("\nDanh sách BOSS theo Project ID (tự cập nhật mỗi lần mở):")
            for i, (pid, p) in enumerate(rows, 1):
                marks = (
                    "; ".join(sorted(p["marks"])) or "Đã có checkpoint; chưa xác minh cửa sổ/hoạt động"
                )
                print(f"[{i}] {safe_text(p['name'])} — {pid}\n    {marks}")
            print("[0] Quay lại  |  [r] Quét lại")
            while True:
                n = ask("Chọn số BOSS rồi Enter: ")
                if n is None:
                    return 0
                if n == "0":
                    break
                if n.lower() == "r":
                    # Re-enter menu to obtain fresh scheduler status too.
                    break
                if n.isdecimal() and 1 <= int(n) <= len(rows):
                    pid, p = rows[int(n) - 1]
                    print("\nSOLO dành cho " + safe_text(p["name"]) + " — " + pid)
                    # Numeric selection is explicit consent to the official controller action.
                    change("SOLO", pid)
                    if ask("\nEnter để về menu, 0 để thoát: ") in (None, "0"):
                        return 0
                    break
                print("Số không hợp lệ.")
        else:
            print("Vui lòng chọn 1, 2 hoặc 0.")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nĐã thoát. Không tự dừng Scheduler hay Worker.")
        sys.exit(130)
