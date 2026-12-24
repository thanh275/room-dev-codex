"""Bounded native Codex transport for a Dev Room.

The module deliberately exposes only the official bundled Codex executable and
the official app-server RPC surface.  It does not read thread history or
credentials outside that surface, and it never renders native content.
"""
from __future__ import annotations

import json
import os

from devroom_process_identity import birth_matches, ps_environment
from pathlib import Path
import re
import selectors
import shlex
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
import uuid


PINNED_CODEX_VERSION = "0.177.4"
OFFICIAL_BUNDLED_CODEX = Path(
    "runtime/vscode-extensions/"
    "openai.chatgpt-26.1209.41427-darwin-arm64/"
    "bin/macos-aarch64/codex"
)

DEFAULT_TURN_LIMIT = 8
MAX_TURN_LIMIT = 50
MAX_QUEUE_TEXT_BYTES = 65_536
MAX_JSON_LINE_BYTES = 2 * 1024 * 1024
MAX_OBSERVER_MESSAGES = 256
MAX_STDERR_BYTES = 16_384
OBSERVER_TIMEOUT_SECONDS = 15.0
OBSERVER_CLOSE_SECONDS = 4.0
OBSERVER_KILL_SECONDS = 8.0
VERSION_TIMEOUT_SECONDS = 5.0
QUEUE_TIMEOUT_SECONDS = 25.0
PROCESS_TIMEOUT_SECONDS = 5.0
MAX_ANCESTRY_DEPTH = 64

_QUEUE_RECEIPT_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,512}\Z")
_VERSION_OUTPUT_PATTERN = re.compile(
    r"\A(?:codex-cli\s+)?"
    + re.escape(PINNED_CODEX_VERSION)
    + r"\Z"
)
_PROCESS_PARTS = 8
_INCOMPATIBLE_DAEMON_ENV = (
    "CODEX_APP_SERVER_SOCKET",
    "CODEX_APP_SERVER_URL",
    "CODEX_DAEMON_SOCKET",
    "CODEX_DAEMON_URL",
    "CODEX_QUEUE_ENDPOINT",
)
_SAFE_ENV_NAMES = {
    "HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LOGNAME",
    "PATH",
    "SHELL",
    "TERM",
    "TMPDIR",
    "TZ",
    "USER",
}
_RECEIPT_FIELDS = (
    "schema_version",
    "binary_path",
    "pid",
    "pid_birth",
    "parent_pid",
    "parent_name",
    "thread_id",
    "codex_home",
    "cwd",
    "caller_pid",
)


class NativeError(RuntimeError):
    """A sanitized native transport failure.

    Queue callers must treat ``submission_ambiguous`` as an instruction not to
    retry.  The transport intentionally never includes native output in errors.
    """

    def __init__(self, message: str, *, submission_ambiguous: bool = False) -> None:
        super().__init__(message)
        self.submission_ambiguous = bool(submission_ambiguous)
        self.ambiguous = self.submission_ambiguous


def _decode_jsonl_message(line: bytes) -> Dict[str, Any]:
    if not line or len(line) > MAX_JSON_LINE_BYTES:
        raise NativeError("Official observer returned an invalid message")
    try:
        value = json.loads(line.decode("utf-8"))
    except (UnicodeError, ValueError):
        raise NativeError("Official observer returned an invalid message") from None
    if not isinstance(value, dict):
        raise NativeError("Official observer returned an invalid message")
    return value


def _command_tokens(command: str) -> List[str]:
    try:
        return shlex.split(command)
    except ValueError:
        return []


def _read_process(pid: int) -> Dict[str, Any]:
    if type(pid) is not int or pid <= 0:
        raise NativeError("Process identity is invalid")
    try:
        completed = subprocess.run(
            [
                "/bin/ps",
                "-ww",
                "-p",
                str(pid),
                "-o",
                "pid=,ppid=,lstart=,command=",
            ],
            env=ps_environment(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=PROCESS_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise NativeError("Process identity is unavailable") from None
    if completed.returncode != 0 or not completed.stdout:
        raise NativeError("Process identity is unavailable")
    if len(completed.stdout) > MAX_STDERR_BYTES:
        raise NativeError("Process identity exceeded its bound")
    try:
        line = completed.stdout.decode("utf-8").strip()
    except UnicodeError:
        raise NativeError("Process identity is unavailable") from None
    parts = line.split(None, _PROCESS_PARTS - 1)
    if len(parts) != _PROCESS_PARTS:
        raise NativeError("Process identity is unavailable")
    try:
        process_pid = int(parts[0])
        parent_pid = int(parts[1])
    except ValueError:
        raise NativeError("Process identity is unavailable") from None
    if process_pid != pid:
        raise NativeError("Process identity is unavailable")
    return {
        "pid": process_pid,
        "ppid": parent_pid,
        "pid_birth": " ".join(parts[2:7]),
        "command": parts[7],
    }


def _read_process_name(pid: int) -> str:
    try:
        completed = subprocess.run(
            ["/bin/ps", "-ww", "-p", str(pid), "-o", "comm="],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=PROCESS_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise NativeError("Parent process identity is unavailable") from None
    if completed.returncode != 0 or not completed.stdout:
        raise NativeError("Parent process identity is unavailable")
    try:
        name = completed.stdout.decode("utf-8").strip()
    except UnicodeError:
        raise NativeError("Parent process identity is unavailable") from None
    if not name or len(name) > 1024 or "\x00" in name:
        raise NativeError("Parent process identity is unavailable")
    return Path(name).name


def _validate_thread_id(value: Any) -> str:
    if not isinstance(value, str):
        raise NativeError("Thread identity is invalid")
    try:
        parsed = uuid.UUID(value)
    except (AttributeError, TypeError, ValueError):
        raise NativeError("Thread identity is invalid") from None
    if str(parsed) != value:
        raise NativeError("Thread identity is invalid")
    return value


def _validate_client_message_id(value: Any) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str):
        raise NativeError("Client message identity is invalid")
    try:
        parsed = uuid.UUID(value)
    except (AttributeError, TypeError, ValueError):
        raise NativeError("Client message identity is invalid") from None
    if str(parsed) != value:
        raise NativeError("Client message identity is invalid")
    return value


def _validate_cursor(value: Any) -> Optional[str]:
    if value is None:
        return None
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 4096
        or "\x00" in value
        or "\n" in value
        or "\r" in value
    ):
        raise NativeError("Thread cursor is invalid")
    return value


class _StdioObserver:
    """One bounded, private stdio app-server connection."""

    def __init__(self, binary: Path, cwd: Path, codex_home: Path) -> None:
        self._binary = binary
        self._cwd = cwd
        self._codex_home = codex_home
        self._process: Optional[subprocess.Popen[bytes]] = None
        self._selector: Optional[selectors.BaseSelector] = None
        self._buffer = b""
        self._request_id = 0
        self._initialized = False
        self._experimental_api = False

    def __enter__(self) -> "_StdioObserver":
        self.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def start(self) -> None:
        if self._process is not None:
            return
        environment = _sanitized_environment(self._codex_home, self._cwd)
        try:
            process = subprocess.Popen(
                [
                    str(self._binary),
                    "app-server",
                    "--listen",
                    "stdio://",
                ],
                cwd=str(self._cwd),
                env=environment,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                close_fds=True,
            )
        except (OSError, ValueError):
            raise NativeError("Official observer could not be started") from None
        if process.stdin is None or process.stdout is None:
            try:
                process.kill()
            except OSError:
                pass
            raise NativeError("Official observer could not be started")
        try:
            selector = selectors.DefaultSelector()
            selector.register(process.stdout, selectors.EVENT_READ)
        except (OSError, ValueError):
            try:
                process.kill()
            except OSError:
                pass
            raise NativeError("Official observer could not be started") from None
        self._process = process
        self._selector = selector

    def initialize(self, experimental_api: bool = False) -> None:
        if self._initialized:
            if not experimental_api or self._experimental_api:
                return
            self.close()
        self.start()
        params: Dict[str, Any] = {
            "clientInfo": {
                "name": "devroom_native_observer",
                "title": "Dev Room native transport",
                "version": "1",
            }
        }
        if experimental_api:
            params["capabilities"] = {"experimentalApi": True}
        response = self.request(
            "initialize",
            params,
        )
        if not isinstance(response.get("result"), dict):
            raise NativeError("Native initialization failed")
        self._send({"method": "initialized", "params": {}})
        self._initialized = True
        self._experimental_api = bool(experimental_api)

    def request(self, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        self.start()
        if not isinstance(method, str) or not method or len(method) > 128:
            raise NativeError("Native request is invalid")
        self._request_id += 1
        request_id = self._request_id
        self._send({"id": request_id, "method": method, "params": params})
        return self._response(request_id)

    def _send(self, value: Dict[str, Any]) -> None:
        process = self._process
        if process is None or process.stdin is None:
            raise NativeError("Official observer is unavailable")
        try:
            encoded = (
                json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode(
                    "utf-8"
                )
                + b"\n"
            )
        except (TypeError, ValueError, UnicodeError):
            raise NativeError("Native request is invalid") from None
        if len(encoded) > MAX_JSON_LINE_BYTES:
            raise NativeError("Native request exceeded its bound")
        try:
            process.stdin.write(encoded)
            process.stdin.flush()
        except (BrokenPipeError, OSError, ValueError):
            raise NativeError("Official observer disconnected") from None

    def _response(self, request_id: int) -> Dict[str, Any]:
        deadline = time.monotonic() + OBSERVER_TIMEOUT_SECONDS
        messages = 0
        while time.monotonic() < deadline:
            if b"\n" in self._buffer:
                line, self._buffer = self._buffer.split(b"\n", 1)
                if len(line) > MAX_JSON_LINE_BYTES:
                    raise NativeError("Official observer exceeded its response bound")
                if not line.strip():
                    continue
                messages += 1
                if messages > MAX_OBSERVER_MESSAGES:
                    raise NativeError("Official observer exceeded its message bound")
                value = _decode_jsonl_message(line)
                if value.get("id") != request_id:
                    continue
                if "error" in value:
                    raise NativeError("Official observer rejected the request")
                if not isinstance(value.get("result"), dict):
                    raise NativeError("Official observer returned an invalid response")
                return value
            if len(self._buffer) > MAX_JSON_LINE_BYTES:
                raise NativeError("Official observer exceeded its response bound")
            if not self._wait_readable(deadline):
                raise NativeError("Official observer timed out")
            self._read_available()

        raise NativeError("Official observer timed out")

    def _wait_readable(self, deadline: float) -> bool:
        selector = self._selector
        if selector is None:
            raise NativeError("Official observer is unavailable")
        remaining = max(0.0, deadline - time.monotonic())
        try:
            return bool(selector.select(remaining))
        except (OSError, ValueError):
            raise NativeError("Official observer disconnected") from None

    def _read_available(self) -> None:
        process = self._process
        if process is None or process.stdout is None:
            raise NativeError("Official observer is unavailable")
        try:
            incoming = os.read(process.stdout.fileno(), 65_536)
        except (OSError, ValueError):
            raise NativeError("Official observer disconnected") from None
        if not incoming:
            raise NativeError("Official observer disconnected")
        self._buffer += incoming
        if len(self._buffer) > MAX_JSON_LINE_BYTES:
            raise NativeError("Official observer exceeded its response bound")

    def close(self) -> None:
        selector, self._selector = self._selector, None
        process, self._process = self._process, None
        self._buffer = b""
        self._initialized = False
        self._experimental_api = False
        if selector is not None:
            try:
                selector.close()
            except (OSError, ValueError):
                pass
        if process is None:
            return
        if process.stdin is not None:
            try:
                process.stdin.close()
            except (OSError, ValueError):
                pass
        try:
            process.wait(timeout=OBSERVER_CLOSE_SECONDS)
        except subprocess.TimeoutExpired:
            try:
                process.terminate()
                process.wait(timeout=OBSERVER_KILL_SECONDS)
            except (OSError, subprocess.TimeoutExpired):
                try:
                    process.kill()
                    process.wait(timeout=OBSERVER_KILL_SECONDS)
                except (OSError, subprocess.TimeoutExpired):
                    pass
        if process.stdout is not None:
            try:
                process.stdout.close()
            except (OSError, ValueError):
                pass


def _sanitized_environment(codex_home: Path, cwd: Path) -> Dict[str, str]:
    environment = {
        name: value
        for name, value in os.environ.items()
        if name in _SAFE_ENV_NAMES
        or name.startswith("LC_")
    }
    environment["CODEX_HOME"] = str(codex_home)
    environment["PWD"] = str(cwd)
    environment.pop("CODEX_API_KEY", None)
    environment.pop("OPENAI_API_KEY", None)
    return environment


class CodexNative:
    """Context-managed native transport bound to one Dev Room root."""

    def __init__(self, root: Any) -> None:
        try:
            root_path = Path(root).expanduser().absolute()
            self.root = Path(os.path.realpath(str(root_path)))
        except (OSError, TypeError, ValueError):
            raise NativeError("Dev Room root is invalid") from None
        self.binary = self.root / OFFICIAL_BUNDLED_CODEX
        self._receipt: Optional[Dict[str, Any]] = None
        self._observer: Optional[_StdioObserver] = None
        self._lock = threading.RLock()

    def __enter__(self) -> "CodexNative":
        self._lock.acquire()
        return self

    def __exit__(self, *_exc: Any) -> None:
        try:
            self.close()
        finally:
            self._lock.release()

    def close(self) -> None:
        with self._lock:
            observer, self._observer = self._observer, None
            if observer is not None:
                observer.close()

    def arm(self) -> Dict[str, Any]:
        """Bind a receipt to the caller's live official app-server ancestry."""

        with self._lock:
            self._validate_binary()
            thread_id = _validate_thread_id(os.environ.get("CODEX_THREAD_ID"))
            codex_home = self._validated_codex_home()
            caller_pid = os.getpid()
            found = self._find_app_server_ancestor(caller_pid)
            parent_pid = found["ppid"]
            if parent_pid <= 1:
                raise NativeError("Codex process parent is invalid")
            parent_name = _read_process_name(parent_pid)
            if parent_name != "Code Helper (Plugin)":
                raise NativeError("Codex process is not parented by Code Helper Plugin")
            receipt = {
                "schema_version": 1,
                "binary_path": str(self.binary),
                "pid": found["pid"],
                "pid_birth": found["pid_birth"],
                "parent_pid": parent_pid,
                "parent_name": parent_name,
                "thread_id": thread_id,
                "codex_home": str(codex_home),
                "cwd": str(self.root),
                "caller_pid": caller_pid,
            }
            self._receipt = dict(receipt)
            return receipt

    def live(self, receipt: Dict[str, Any]) -> bool:
        """Import and authenticate a saved receipt from any supervisor process.

        This method intentionally does not consult ``CODEX_THREAD_ID``,
        ``CODEX_HOME``, or the original caller PID.  The saved receipt is
        accepted only after the exact native process, bundled binary, room,
        BOSS home, and pinned version are re-authenticated.
        """

        with self._lock:
            self._receipt = None
            try:
                normalized = self._validate_receipt(receipt)
                self._validate_binary()
                if normalized["binary_path"] != str(self.binary):
                    raise NativeError("Codex receipt uses a different binary")
                if normalized["cwd"] != str(self.root):
                    raise NativeError(
                        "Codex receipt uses a different working directory"
                    )
                codex_home = self._validated_codex_home_path(
                    normalized["codex_home"]
                )
                if str(codex_home) != normalized["codex_home"]:
                    raise NativeError("Codex receipt uses a different CODEX_HOME")

                current = _read_process(normalized["pid"])
                if not birth_matches(normalized["pid_birth"], current["pid_birth"]):
                    raise NativeError("Codex process birth changed")
                if not self._is_app_server_command(current["command"]):
                    raise NativeError("Codex process identity changed")
                if current["ppid"] != normalized["parent_pid"]:
                    raise NativeError("Codex process parent changed")
                if (
                    _read_process_name(normalized["parent_pid"])
                    != "Code Helper (Plugin)"
                ):
                    raise NativeError(
                        "Codex process parent is no longer Code Helper Plugin"
                    )
                self._verify_binary_version(str(codex_home))
            except Exception:
                self._receipt = None
                raise
            self._receipt = dict(normalized)
            return True

    def thread(
        self,
        thread_id: str,
        limit: int = DEFAULT_TURN_LIMIT,
        cursor: Optional[str] = None,
    ) -> Tuple[Dict[str, Any], List[Dict[str, Any]], Optional[str]]:
        """Read bounded metadata and turns through the private observer.

        A metadata status of ``notLoaded`` is observer-local: this private
        read-only connection has not loaded the thread.  It is not a runtime
        liveness result; callers must use :meth:`live` for process identity.
        """

        with self._lock:
            receipt = self._require_live_receipt()
            requested_thread = _validate_thread_id(thread_id)
            if requested_thread != receipt["thread_id"]:
                raise NativeError("Thread does not match the armed native identity")
            if type(limit) is not int or not 1 <= limit <= MAX_TURN_LIMIT:
                raise NativeError("Turn limit is invalid")
            requested_cursor = _validate_cursor(cursor)
            observer = self._ensure_observer(receipt)
            observer.initialize()

            read = observer.request(
                "thread/read",
                {"threadId": requested_thread, "includeTurns": False},
            )
            meta = read.get("result", {}).get("thread")
            if not isinstance(meta, dict) or meta.get("id") != requested_thread:
                raise NativeError("Native thread metadata is invalid")

            params: Dict[str, Any] = {
                "threadId": requested_thread,
                "limit": limit,
                "sortDirection": "desc",
                "itemsView": "full",
            }
            if requested_cursor is not None:
                params["cursor"] = requested_cursor
            try:
                listed = observer.request("thread/turns/list", params)
            except NativeError:
                # A partial oversized response cannot be reused on the next page.
                self.close()
                raise
            result = listed.get("result")
            if not isinstance(result, dict):
                raise NativeError("Native turn list is invalid")
            turns = result.get("data")
            if not isinstance(turns, list) or len(turns) > limit:
                raise NativeError("Native turn list is invalid")
            if any(not isinstance(turn, dict) for turn in turns):
                raise NativeError("Native turn list is invalid")
            next_cursor = result.get("nextCursor")
            if next_cursor is not None:
                next_cursor = _validate_cursor(next_cursor)
            return meta, list(turns), next_cursor

    def queue(
        self,
        thread_id: str,
        text: str,
        *,
        client_message_id: Optional[str] = None,
    ) -> str:
        """Submit exactly once and optionally report an ambiguous submission.

        Without ``client_message_id`` this retains the one-shot official CLI
        path.  With a canonical UUID, the official experimental stdio RPC is
        used so the native user message can be correlated without putting the
        private text in OS argv.
        """

        with self._lock:
            receipt = self._require_live_receipt()
            requested_thread = _validate_thread_id(thread_id)
            requested_client_id = _validate_client_message_id(client_message_id)
            if requested_thread != receipt["thread_id"]:
                raise NativeError("Thread does not match the armed native identity")
            if (
                not isinstance(text, str)
                or not text
                or "\x00" in text
            ):
                raise NativeError("Queue message is invalid")
            try:
                encoded_text = text.encode("utf-8")
            except UnicodeError:
                raise NativeError("Queue message is invalid") from None
            if len(encoded_text) > MAX_QUEUE_TEXT_BYTES:
                raise NativeError("Queue message exceeded its bound")
            self._assert_compatible_daemon(receipt)
            if requested_client_id is not None:
                return self._queue_experimental(
                    receipt,
                    requested_thread,
                    text,
                    requested_client_id,
                )
            return self._queue_cli(receipt, requested_thread, text)

    def _queue_cli(
        self,
        receipt: Dict[str, Any],
        thread_id: str,
        text: str,
    ) -> str:
        with self._lock:

            command = [
                str(self.binary),
                "queue",
                "--thread",
                thread_id,
                "--message",
                text,
            ]
            try:
                completed = subprocess.run(
                    command,
                    cwd=str(self.root),
                    env=_sanitized_environment(
                        Path(receipt["codex_home"]), self.root
                    ),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                    timeout=QUEUE_TIMEOUT_SECONDS,
                )
            except subprocess.TimeoutExpired:
                raise NativeError(
                    "Native queue outcome is ambiguous",
                    submission_ambiguous=True,
                ) from None
            except (OSError, ValueError):
                raise NativeError(
                    "Native queue outcome is ambiguous",
                    submission_ambiguous=True,
                ) from None
            if completed.returncode != 0:
                raise NativeError(
                    "Native queue outcome is ambiguous",
                    submission_ambiguous=True,
                )
            if len(completed.stdout) > MAX_STDERR_BYTES:
                raise NativeError(
                    "Native queue outcome is ambiguous",
                    submission_ambiguous=True,
                )
            try:
                visible = completed.stdout.decode("utf-8").strip()
            except UnicodeError:
                raise NativeError(
                    "Native queue outcome is ambiguous",
                    submission_ambiguous=True,
                ) from None
            prefix = "Queued message "
            suffix = " for thread " + thread_id + "."
            if not visible.startswith(prefix) or not visible.endswith(suffix):
                raise NativeError(
                    "Native queue outcome is ambiguous",
                    submission_ambiguous=True,
                )
            receipt_id = visible[len(prefix) : -len(suffix)]
            if _QUEUE_RECEIPT_PATTERN.fullmatch(receipt_id) is None:
                raise NativeError(
                    "Native queue outcome is ambiguous",
                    submission_ambiguous=True,
                )
            return receipt_id

    def _queue_experimental(
        self,
        receipt: Dict[str, Any],
        thread_id: str,
        text: str,
        client_message_id: str,
    ) -> str:
        with self._lock:
            observer = self._ensure_observer(receipt)
            try:
                observer.initialize(experimental_api=True)
            except NativeError:
                self._discard_observer(observer)
                raise NativeError("Native queue initialization failed") from None

            params = {
                "threadId": thread_id,
                "input": [
                    {
                        "type": "text",
                        "text": text,
                        "text_elements": [],
                    }
                ],
                "clientUserMessageId": client_message_id,
            }
            try:
                response = observer.request("thread/queue/add", params)
            except NativeError:
                self._discard_observer(observer)
                raise NativeError(
                    "Native queue outcome is ambiguous",
                    submission_ambiguous=True,
                ) from None

            result = response.get("result")
            if not isinstance(result, dict):
                self._discard_observer(observer)
                raise NativeError(
                    "Native queue outcome is ambiguous",
                    submission_ambiguous=True,
                )
            submission = result.get("queuedSubmission")
            if not isinstance(submission, dict):
                self._discard_observer(observer)
                raise NativeError(
                    "Native queue outcome is ambiguous",
                    submission_ambiguous=True,
                )
            if submission.get("clientUserMessageId") != client_message_id:
                self._discard_observer(observer)
                raise NativeError(
                    "Native queue outcome is ambiguous",
                    submission_ambiguous=True,
                )
            queue_id = submission.get("id")
            if (
                not isinstance(queue_id, str)
                or _QUEUE_RECEIPT_PATTERN.fullmatch(queue_id) is None
            ):
                self._discard_observer(observer)
                raise NativeError(
                    "Native queue outcome is ambiguous",
                    submission_ambiguous=True,
                )
            echoed = submission.get("input")
            if echoed is not None:
                if not (
                    isinstance(echoed, list)
                    and len(echoed) == 1
                    and isinstance(echoed[0], dict)
                    and echoed[0].get("type") == "text"
                    and echoed[0].get("text") == text
                    and "textElements" not in echoed[0]
                    and (
                        "text_elements" not in echoed[0]
                        or echoed[0]["text_elements"] == []
                    )
                ):
                    self._discard_observer(observer)
                    raise NativeError(
                        "Native queue outcome is ambiguous",
                        submission_ambiguous=True,
                    )
            return queue_id

    def _validate_binary(self) -> None:
        if not self.root.is_dir():
            raise NativeError("Dev Room root is unavailable")
        if not self.binary.is_file() or self.binary.is_symlink():
            raise NativeError("Official bundled Codex binary is unavailable")
        if Path(os.path.realpath(str(self.binary))) != self.binary:
            raise NativeError("Official bundled Codex binary path is not exact")
        if not os.access(str(self.binary), os.X_OK):
            raise NativeError("Official bundled Codex binary is not executable")

    def _validated_codex_home(self) -> Path:
        value = os.environ.get("CODEX_HOME")
        return self._validated_codex_home_path(value)

    def _validated_codex_home_path(self, value: Any) -> Path:
        if not isinstance(value, str) or not value or "\x00" in value:
            raise NativeError("CODEX_HOME is unavailable")
        try:
            path = Path(value).expanduser()
            if not path.is_absolute():
                raise NativeError("CODEX_HOME is invalid")
            resolved = Path(os.path.realpath(str(path)))
        except (OSError, TypeError, ValueError):
            raise NativeError("CODEX_HOME is invalid") from None
        if not resolved.is_dir():
            raise NativeError("CODEX_HOME is unavailable")
        return resolved

    def _find_app_server_ancestor(self, caller_pid: int) -> Dict[str, Any]:
        pid = caller_pid
        seen = set()
        for _ in range(MAX_ANCESTRY_DEPTH):
            if pid in seen or pid <= 1:
                break
            seen.add(pid)
            process = _read_process(pid)
            if self._is_app_server_command(process["command"]):
                return process
            pid = process["ppid"]
        raise NativeError("No active official Codex app-server was found in ancestry")

    def _is_app_server_command(self, command: str) -> bool:
        tokens = _command_tokens(command)
        if not tokens:
            return False
        try:
            executable = Path(tokens[0])
        except (OSError, ValueError):
            return False
        return executable == self.binary and "app-server" in tokens[1:]

    def _validate_receipt(self, receipt: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(receipt, dict):
            raise NativeError("Codex receipt is invalid")
        snapshot = dict(receipt)
        if any(field not in snapshot for field in _RECEIPT_FIELDS):
            raise NativeError("Codex receipt is incomplete")
        if snapshot["schema_version"] != 1:
            raise NativeError("Codex receipt version is invalid")
        for field in ("pid", "parent_pid", "caller_pid"):
            if type(snapshot[field]) is not int or snapshot[field] <= 0:
                raise NativeError("Codex receipt process identity is invalid")
        for field in (
            "binary_path",
            "pid_birth",
            "parent_name",
            "codex_home",
            "cwd",
        ):
            if (
                not isinstance(snapshot[field], str)
                or not snapshot[field]
                or "\x00" in snapshot[field]
            ):
                raise NativeError("Codex receipt is invalid")
        _validate_thread_id(snapshot["thread_id"])
        if snapshot["parent_name"] != "Code Helper (Plugin)":
            raise NativeError("Codex receipt parent is invalid")
        return {field: snapshot[field] for field in _RECEIPT_FIELDS}

    def _verify_binary_version(self, codex_home: str) -> None:
        try:
            completed = subprocess.run(
                [str(self.binary), "--version"],
                cwd=str(self.root),
                env=_sanitized_environment(Path(codex_home), self.root),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                timeout=VERSION_TIMEOUT_SECONDS,
            )
        except (OSError, subprocess.TimeoutExpired, ValueError):
            raise NativeError("Pinned Codex version check failed") from None
        if completed.returncode != 0 or len(completed.stdout) > MAX_STDERR_BYTES:
            raise NativeError("Pinned Codex version check failed")
        try:
            visible = completed.stdout.decode("utf-8").strip()
        except UnicodeError:
            raise NativeError("Pinned Codex version check failed") from None
        if _VERSION_OUTPUT_PATTERN.fullmatch(visible) is None:
            raise NativeError("Pinned Codex version does not match")

    def _assert_compatible_daemon(self, receipt: Dict[str, Any]) -> None:
        if any(os.environ.get(name) for name in _INCOMPATIBLE_DAEMON_ENV):
            raise NativeError("Incompatible local Codex daemon configuration")
        if receipt.get("binary_path") != str(self.binary):
            raise NativeError("Incompatible local Codex daemon binary")

    def _require_live_receipt(self) -> Dict[str, Any]:
        receipt = self._receipt
        if receipt is None:
            raise NativeError("Codex transport has not been armed")
        self.live(receipt)
        installed = self._receipt
        if installed is None:
            raise NativeError("Codex receipt was not installed")
        return dict(installed)

    def _discard_observer(self, observer: _StdioObserver) -> None:
        if self._observer is observer:
            self._observer = None
        observer.close()

    def _ensure_observer(self, receipt: Dict[str, Any]) -> _StdioObserver:
        if self._observer is None:
            self._observer = _StdioObserver(
                self.binary,
                self.root,
                Path(receipt["codex_home"]),
            )
        return self._observer
