"""Exact native loaded-thread checks for a Dev Room.

The official app-server ``thread/read`` result is used only to obtain bounded
metadata. Presence is proven by the exact pinned IDE app-server holding the
thread rollout open for update. Rollout bytes, native history, credentials, and
config values are never rendered or returned.
"""
from __future__ import annotations

import datetime
import os

from devroom_process_identity import birth_matches
from pathlib import Path
import re
import stat
import subprocess
from typing import Any, Dict, List, Optional, Tuple

if __package__:
    from . import devroom_native_codex as native
else:
    import devroom_native_codex as native


MAX_PROCESS_TABLE_BYTES = 1_048_576
MAX_LSOF_OUTPUT_BYTES = 1_048_576
MAX_SERVER_CANDIDATES = 32
LSOF_TIMEOUT_SECONDS = native.PROCESS_TIMEOUT_SECONDS
_YEAR = re.compile(r"\d{4}\Z")
_MONTH_DAY = re.compile(r"\d{2}\Z")
_HELPER_NAME = "Code Helper (Plugin)"
_HELPER_SUFFIX = (
    "/Contents/Frameworks/"
    "Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)"
)
_VSCODE_BUNDLES = {
    "Visual Studio Code.app",
    "Visual Studio Code - Insiders.app",
}
_FORK_AGENT_MARKERS = (
    "forkedFromId",
    "agentType",
    "agentNickname",
)
_WRITABLE_FD_MODES = {"w", "u"}
_RECEIPT_FIELDS = frozenset(native._RECEIPT_FIELDS)


def loaded_thread(root: Any, receipt: Dict[str, Any], meta: Dict[str, Any]) -> bool:
    """Return whether ``meta`` is loaded by the exact nominated app-server.

    No fallback process search is performed here. Callers without an already
    trusted receipt must use :func:`discover_loaded`.
    """

    try:
        room = _room(root)
        normalized = _receipt(room, receipt)
        rollout = _rollout_path(room, normalized["thread_id"], meta)
        _process(room, normalized)
        return _single_writable_path(normalized["pid"], rollout)
    except Exception:
        return False


def discover_loaded(root: Any, thread_id: str) -> Optional[Dict[str, Any]]:
    """Read thread metadata, then find one uniquely loaded IDE app-server."""

    try:
        room = _room(root)
        thread = _thread_id(thread_id)
        boss_home = _boss_home(room)
        meta = _read_thread(room, boss_home, thread)
        _rollout_path(room, thread, meta)

        records = _pinned_server_records(room)
        if len(records) > MAX_SERVER_CANDIDATES:
            return None
        matches: List[Dict[str, Any]] = []
        for pid, parent_pid, pid_birth in records:
            receipt = {
                "schema_version": 1,
                "binary_path": str(_binary(room)),
                "pid": pid,
                "pid_birth": pid_birth,
                "parent_pid": parent_pid,
                "parent_name": _HELPER_NAME,
                "thread_id": thread,
                "codex_home": str(boss_home),
                "cwd": str(room),
                "caller_pid": os.getpid(),
            }
            if loaded_thread(room, receipt, meta):
                matches.append(receipt)

        if len(matches) != 1:
            return None
        return dict(matches[0])
    except Exception:
        return None


def _room(value: Any) -> Path:
    try:
        path = Path(value).expanduser()
        if not path.is_absolute():
            raise ValueError
        room = Path(os.path.realpath(str(path)))
    except (OSError, TypeError, ValueError):
        raise ValueError("Dev Room root is invalid") from None
    if not room.is_dir():
        raise ValueError("Dev Room root is unavailable")
    return room


def _binary(room: Path) -> Path:
    binary = room / native.OFFICIAL_BUNDLED_CODEX
    if (
        not binary.is_file()
        or binary.is_symlink()
        or Path(os.path.realpath(str(binary))) != binary
        or not os.access(str(binary), os.X_OK)
    ):
        raise ValueError("Official bundled Codex binary is unavailable")
    return binary


def _boss_home(room: Path) -> Path:
    boss_home = room
    for part in ("config", "codex", "boss"):
        boss_home /= part
        try:
            info = boss_home.lstat()
        except (OSError, ValueError):
            raise ValueError("Room BOSS home is unavailable") from None
        if not stat.S_ISDIR(info.st_mode) or boss_home.is_symlink():
            raise ValueError("Room BOSS home is not exact")
        if Path(os.path.realpath(str(boss_home))) != boss_home:
            raise ValueError("Room BOSS home is not exact")
    sessions = boss_home / "sessions"
    try:
        info = sessions.lstat()
    except (OSError, ValueError):
        raise ValueError("Room BOSS sessions are unavailable") from None
    if not stat.S_ISDIR(info.st_mode) or sessions.is_symlink():
        raise ValueError("Room BOSS sessions are not exact")
    return boss_home


def _thread_id(value: Any) -> str:
    return native._validate_thread_id(value)


def _receipt(room: Path, value: Any) -> Dict[str, Any]:
    if not isinstance(value, dict) or frozenset(value) != _RECEIPT_FIELDS:
        raise ValueError("Codex receipt shape is invalid")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise ValueError("Codex receipt version is invalid")
    for field in ("pid", "parent_pid", "caller_pid"):
        if type(value[field]) is not int or value[field] <= 1:
            raise ValueError("Codex receipt process identity is invalid")
    for field in (
        "binary_path",
        "pid_birth",
        "parent_name",
        "thread_id",
        "codex_home",
        "cwd",
    ):
        if (
            not isinstance(value[field], str)
            or not value[field]
            or "\x00" in value[field]
        ):
            raise ValueError("Codex receipt is invalid")

    thread = _thread_id(value["thread_id"])
    boss_home = _boss_home(room)
    if value["binary_path"] != str(_binary(room)):
        raise ValueError("Codex receipt binary is invalid")
    if value["cwd"] != str(room):
        raise ValueError("Codex receipt room is invalid")
    if value["codex_home"] != str(boss_home):
        raise ValueError("Codex receipt BOSS home is invalid")
    if value["parent_name"] != _HELPER_NAME:
        raise ValueError("Codex receipt parent is invalid")
    if value["thread_id"] != thread:
        raise ValueError("Codex receipt thread is invalid")
    return dict(value)


def _process(room: Path, receipt: Dict[str, Any]) -> None:
    process = native._read_process(receipt["pid"])
    if not birth_matches(receipt["pid_birth"], process["pid_birth"]):
        raise ValueError("Codex app-server birth changed")
    if process["ppid"] != receipt["parent_pid"]:
        raise ValueError("Codex app-server parent changed")
    if not _pinned_server_command(room, process["command"]):
        raise ValueError("Codex app-server command is invalid")

    parent = native._read_process(receipt["parent_pid"])
    if parent["pid"] != receipt["parent_pid"]:
        raise ValueError("Code Helper parent identity changed")
    if native._read_process_name(receipt["parent_pid"]) != _HELPER_NAME:
        raise ValueError("Code Helper parent is unavailable")
    if not _helper_command(parent["command"]):
        raise ValueError("Code Helper parent command is invalid")


def _pinned_server_command(room: Path, command: str) -> bool:
    if not isinstance(command, str) or "\x00" in command:
        return False
    executable = str(_binary(room))
    if not command.startswith(executable):
        return False
    remainder = command[len(executable) :]
    if not remainder or not remainder[0].isspace():
        return False

    tokens = remainder.split()
    candidates = [
        index
        for index, token in enumerate(tokens)
        if token == "app-server" and _valid_app_server_tail(tokens[index + 1 :])
    ]
    if len(candidates) != 1:
        return False
    prefix = tokens[: candidates[0]]
    return not any(
        token == "--listen" or token.startswith("--listen=")
        for token in prefix
    )


def _valid_app_server_tail(tokens: List[str]) -> bool:
    seen_analytics = False
    seen_listen = False
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token == "--analytics-default-enabled" and not seen_analytics:
            seen_analytics = True
            index += 1
            continue
        if token == "--listen" and not seen_listen:
            if index + 1 >= len(tokens) or tokens[index + 1] != "stdio://":
                return False
            seen_listen = True
            index += 2
            continue
        if token == "--listen=stdio://" and not seen_listen:
            seen_listen = True
            index += 1
            continue
        return False
    return True


def _helper_command(command: str) -> bool:
    if not isinstance(command, str) or "\x00" in command:
        return False
    end = command.find(_HELPER_SUFFIX)
    if end <= 0:
        return False
    trailing = command[end + len(_HELPER_SUFFIX) :]
    if trailing and not trailing[0].isspace():
        return False
    app_path = command[:end]
    try:
        executable = Path(app_path)
    except (OSError, ValueError):
        return False
    return executable.is_absolute() and executable.name in _VSCODE_BUNDLES


def _read_thread(room: Path, boss_home: Path, thread_id: str) -> Dict[str, Any]:
    with native._StdioObserver(_binary(room), room, boss_home) as observer:
        observer.initialize()
        response = observer.request(
            "thread/read",
            {"threadId": thread_id, "includeTurns": False},
        )
    result = response.get("result")
    if not isinstance(result, dict):
        raise ValueError("Native thread metadata is invalid")
    meta = result.get("thread")
    if not isinstance(meta, dict):
        raise ValueError("Native thread metadata is invalid")
    return meta


def _rollout_path(room: Path, thread_id: str, meta: Any) -> Path:
    if not isinstance(meta, dict):
        raise ValueError("Native thread metadata is invalid")
    if meta.get("id") != thread_id:
        raise ValueError("Native thread identity does not match")
    if meta.get("source") != "vscode":
        raise ValueError("Native thread source is not VS Code")
    if meta.get("ephemeral") is not False:
        raise ValueError("Native thread is not standalone")
    if any(
        field in meta and meta[field] not in (None, "")
        for field in _FORK_AGENT_MARKERS
    ):
        raise ValueError("Native thread is not standalone")

    value = meta.get("path")
    if (
        not isinstance(value, str)
        or not value
        or "\x00" in value
        or "\n" in value
        or "\r" in value
    ):
        raise ValueError("Native thread rollout path is invalid")
    try:
        path = Path(value)
        if not path.is_absolute():
            raise ValueError
        lexical = Path(os.path.normpath(str(path)))
        normalized = Path(os.path.realpath(str(path)))
        if lexical != normalized:
            raise ValueError
    except (OSError, TypeError, ValueError):
        raise ValueError("Native thread rollout path is invalid") from None

    sessions = _boss_home(room) / "sessions"
    try:
        if os.path.commonpath((str(sessions), str(normalized))) != str(sessions):
            raise ValueError
        relative = normalized.relative_to(sessions)
    except (OSError, TypeError, ValueError):
        raise ValueError("Native thread rollout is outside BOSS sessions") from None

    parts = relative.parts
    if len(parts) != 4:
        raise ValueError("Native thread rollout path is not canonical")
    year, month, day, filename = parts
    if (
        _YEAR.fullmatch(year) is None
        or _MONTH_DAY.fullmatch(month) is None
        or _MONTH_DAY.fullmatch(day) is None
        or not 1 <= int(month) <= 12
        or not 1 <= int(day) <= 31
    ):
        raise ValueError("Native thread rollout date is invalid")
    try:
        datetime.date(int(year), int(month), int(day))
    except ValueError:
        raise ValueError("Native thread rollout date is invalid") from None

    filename_pattern = re.compile(
        r"rollout-(\d{4})-(\d{2})-(\d{2})T"
        r"(?:[01]\d|2[0-3])-[0-5]\d-[0-5]\d-"
        + re.escape(thread_id)
        + r"\.jsonl\Z"
    )
    match = filename_pattern.fullmatch(filename)
    if match is None or match.groups() != (year, month, day):
        raise ValueError("Native thread rollout filename is invalid")
    try:
        info = normalized.lstat()
    except (OSError, ValueError):
        raise ValueError("Native thread rollout is unavailable") from None
    if not stat.S_ISREG(info.st_mode) or normalized.is_symlink():
        raise ValueError("Native thread rollout is not a regular file")
    return normalized


def _single_writable_path(pid: int, expected: Path) -> bool:
    matches = 0
    for descriptor, mode, value in _lsof_records(pid):
        if not descriptor or mode not in _WRITABLE_FD_MODES:
            continue
        try:
            lexical = Path(os.path.normpath(value))
            normalized = Path(os.path.realpath(value))
        except (OSError, TypeError, ValueError):
            continue
        if lexical != normalized or normalized != expected:
            continue
        matches += 1
    return matches == 1


def _lsof_records(pid: int) -> List[Tuple[str, str, str]]:
    try:
        completed = subprocess.run(
            [
                "/usr/sbin/lsof",
                "-nP",
                "-a",
                "-p",
                str(pid),
                "-Fan",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=LSOF_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired, ValueError):
        raise ValueError("Open-file metadata is unavailable") from None
    if (
        completed.returncode != 0
        or not completed.stdout
        or len(completed.stdout) > MAX_LSOF_OUTPUT_BYTES
    ):
        raise ValueError("Open-file metadata is unavailable")
    try:
        lines = completed.stdout.decode("utf-8").splitlines()
    except UnicodeError:
        raise ValueError("Open-file metadata is unavailable") from None

    records: List[Tuple[str, str, str]] = []
    descriptor: Optional[str] = None
    mode: Optional[str] = None
    for line in lines:
        if line.startswith("f"):
            descriptor = line[1:] or None
            mode = None
        elif line.startswith("a"):
            mode = line[1:] or None
        elif line.startswith("n") and len(line) > 1:
            value = line[1:]
            if (
                descriptor is None
                or mode is None
                or "\x00" in value
                or "\n" in value
                or "\r" in value
                or value.endswith(" (deleted)")
            ):
                continue
            records.append((descriptor, mode, value))
    return records


def _process_records() -> List[Tuple[int, int, str]]:
    try:
        completed = subprocess.run(
            [
                "/bin/ps",
                "-axo",
                "pid=,ppid=,comm=",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=native.PROCESS_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired, ValueError):
        raise ValueError("Process table is unavailable") from None
    if (
        completed.returncode != 0
        or not completed.stdout
        or len(completed.stdout) > MAX_PROCESS_TABLE_BYTES
    ):
        raise ValueError("Process table is unavailable")
    try:
        output = completed.stdout.decode("utf-8")
    except UnicodeError:
        raise ValueError("Process table is unavailable") from None

    records: List[Tuple[int, int, str]] = []
    for line in output.splitlines():
        parts = line.split(None, 2)
        if len(parts) != 3:
            continue
        try:
            pid = int(parts[0])
            parent_pid = int(parts[1])
        except ValueError:
            continue
        if pid > 1 and parent_pid > 1:
            records.append((pid, parent_pid, parts[2]))
    return records


def _pinned_server_records(room: Path) -> List[Tuple[int, int, str]]:
    binary = str(_binary(room))
    candidates: Dict[int, int] = {}
    for pid, parent_pid, command_name in _process_records():
        if command_name != binary:
            continue
        existing = candidates.get(pid)
        if existing is not None and existing != parent_pid:
            raise ValueError("Process inventory is ambiguous")
        candidates[pid] = parent_pid
    if len(candidates) > MAX_SERVER_CANDIDATES:
        raise ValueError("Too many app-server candidates")

    found: Dict[int, Tuple[int, str]] = {}
    for pid, parent_pid in candidates.items():
        try:
            current = native._read_process(pid)
        except Exception:
            continue
        if (
            current["pid"] == pid
            and current["ppid"] == parent_pid
            and _pinned_server_command(room, current["command"])
        ):
            found[pid] = (parent_pid, current["pid_birth"])
    return [(pid, parent, birth) for pid, (parent, birth) in found.items()]
