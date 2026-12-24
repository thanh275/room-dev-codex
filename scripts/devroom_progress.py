"""Validated, public task counters for the existing BOSS notification journal."""
from datetime import datetime, timedelta, timezone
from html import escape
import math
import json
import os
import re
import stat
from pathlib import Path

from devroom_boss import identifier, safe_text
from devroom_events import EventError, _read_json

DEFAULTS = {"card_seconds": 45, "quiet_seconds": 300, "max_attempts": 5, "history_seconds": 86400}
KINDS = {
    "build": "Biên dịch", "link": "Liên kết", "download": "Tải xuống",
    "upload": "Tải lên", "copy": "Sao chép", "install": "Cài đặt",
    "waiting": "Đang chờ", "done": "Hoàn tất", "failed": "Gặp lỗi",
}
LOCAL = timezone(timedelta(hours=7))


def settings(root):
    values = _read_json(Path(root) / "config/telegram-notifications.json", {})
    effective = dict(DEFAULTS)
    for key in DEFAULTS:
        limit = 10 if key == "max_attempts" else 604800
        if type(values.get(key)) is int and 0 < values[key] <= limit:
            effective[key] = values[key]
    return effective


def card_sample(sample):
    if not isinstance(sample, dict) or sample.get("kind") not in KINDS:
        raise EventError("Invalid progress kind")
    result = {"kind": sample["kind"], "run": identifier(sample.get("run"))}
    for key in ("phase", "target", "file", "route", "action", "blocker"):
        if sample.get(key):
            result[key] = safe_text(sample[key], 160)
    for key in ("completed", "total", "compilers", "at", "started"):
        value = sample.get(key)
        if value is None:
            continue
        if type(value) is not int or value < 0 or value > 2**63 - 1:
            raise EventError("Invalid numeric progress counter")
        result[key] = value
    if not 0 < result.get("started", 0) <= result.get("at", 0) <= 253402275599:
        raise EventError("Invalid progress timestamps")
    if "total" in result and (not result["total"] or result.get("completed", 0) > result["total"]):
        raise EventError("Invalid progress total")
    return result


def observed_path(root, boss, filename):
    path = Path(filename).resolve(strict=True)
    allowed = (root / "runtime/staging" / boss["project_id"],
               root / "PROJECTS" / boss["project_id"] / "reports",
               Path(boss["workspace"]) / "reports")
    if path.suffix not in {".jsonl", ".log"} or not any(path.is_relative_to(base) for base in allowed):
        raise EventError("Choose a project-local progress journal or build log")
    if not path.is_file():
        raise EventError("Progress input must be a regular file")
    return path


def read_sample(root, boss, filename, previous):
    """Bound the read and project only typed counters, never raw log text."""
    path = observed_path(root, boss, filename)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mtime < previous["started"]:
            return None
        stream.seek(max(0, info.st_size - 32768))
        lines = stream.read(32768).decode("utf-8", "replace").splitlines()
    if not lines:
        return None
    result = dict(previous, at=int(info.st_mtime))
    if path.suffix == ".jsonl":
        data = json.loads(lines[-1])
        if not isinstance(data, dict):
            return None
        if data.get("run") is not None and data["run"] != previous["run"]:
            return None
        if "completed" in data:
            if data.get("run") != previous["run"]:
                return None
            for field in ("completed", "total", "compilers"):
                if field in data:
                    result[field] = data[field]
            return card_sample(result)
        if type(data.get("cl")) is int:
            result["compilers"] = data["cl"]
        line = data.get("line")
        lines = [line.get("value") if isinstance(line, dict) else line]
    if previous["kind"] not in {"build", "link"}:
        return None
    for line in reversed(lines):
        if not isinstance(line, str):
            continue
        match = re.match(r"^\[(\d+)/(\d+)\]\s+(.+)$", line)
        if match:
            count, total = int(match[1]), int(match[2])
            if count < previous.get("completed", 0) or previous.get("total", total) != total:
                return None
            result.update(completed=count, total=total)
            result["kind"] = "link" if match[3].startswith("Linking ") else "build"
            name = re.search(r"(?:^|[\\/ ])([\w.+-]{1,120}\.(?:obj|o|exe|lib|dll|a))$", line)
            if name:
                result["file"] = name[1]
            return card_sample(result)
    return None


def render_card(project_name, task, sample, previous, now, redact):
    kind = sample["kind"]
    when = datetime.fromtimestamp(sample["at"], LOCAL)
    start = datetime.fromtimestamp(sample["started"], LOCAL)
    clean = lambda value: escape(redact(value), quote=False)
    lines = [f"🔵 <b>{clean(project_name)} · {clean(task)}</b>", KINDS[kind],
             f"Bắt đầu {start:%H:%M:%S} · đã qua {max(0, int(now - sample['started']))} giây"]
    for key, label in (("phase", "Giai đoạn"), ("target", "Mục tiêu"), ("file", "Tệp"),
                       ("route", "Tuyến"), ("blocker", "Đang vướng"), ("action", "Owner")):
        if key in sample:
            lines.append(f"{label} · {clean(sample[key])}")
    if "compilers" in sample:
        lines.append(f"Compiler · {sample['compilers']}")
    count, total = sample.get("completed"), sample.get("total")
    transfer = kind in {"download", "upload", "copy"}
    unit = "byte" if transfer else "bước"
    if count is not None:
        if total:
            lines.append(f"{count}/{total} {unit} · {count / total:.1%} · còn {total-count} {unit}")
        else:
            lines.append(f"{count} {unit} · tổng chưa đo được")
    previous = previous or {}
    same_scope = all(previous.get(k) == sample.get(k) for k in
                     ("run", "kind", "target", "phase", "total", "started", "route"))
    elapsed = sample["at"] - previous.get("at", sample["at"])
    if (same_scope and elapsed > 0 and count is not None
            and previous.get("completed") is not None and count > previous["completed"]):
        rate = (count - previous["completed"]) / elapsed
        lines.append(f"{rate/1e6:.2f} MB/s · {rate*8/1e6:.2f} Mbps" if transfer
                     else f"{rate*60:.1f} bước/phút")
        if total and count < total:
            lines.append(f"Ước tính còn {math.ceil((total - count) / rate)} giây theo tốc độ gần nhất")
    elif kind not in {"done", "failed"}:
        lines.append("Tốc độ và ETA chưa đủ dữ liệu")
    lines.append(f"Mẫu cuối {when:%d/%m %H:%M:%S} UTC+7")
    return "\n".join(lines)
