#!/usr/bin/env python3
"""Bounded one-turn qualification adapter for Codex app-server.

The adapter intentionally records only protocol metadata. It never serializes
prompt text, model output, process environment, or authentication material.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
import argparse
import json
import os
from pathlib import Path
import queue
import re
import signal
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Mapping


SCHEMA_VERSION = 1
RESULT_KIND = "codex_app_server_qualification"
EXPECTED_CLI_VERSION = "0.175.0"
EXPECTED_PROVIDER = "openai"
EXPECTED_APPROVAL_POLICY = "never"
EXPECTED_SANDBOX = "workspace-write"
MAX_PROMPT_BYTES = 1024 * 1024
MAX_LINE_BYTES = 256 * 1024
MAX_PROTOCOL_BYTES = 8 * 1024 * 1024
MAX_PROTOCOL_RECORDS = 4000
MAX_TOOL_CALLS = 2000
MAX_IDENTIFIER_BYTES = 512
MAX_MODEL_IDENTIFIER_BYTES = 128
DEFAULT_TIMEOUT_SECONDS = 180
MAX_TIMEOUT_SECONDS = 300
MODEL_CATALOG_METHOD = "model/list"
MODEL_CATALOG_PHASE = "model/list"
PREFERRED_CODING_MODELS = ("gpt-6.2-sol", "gpt-6.1-sol")
KNOWN_CODING_MODEL_RE = re.compile(
    r"gpt-[0-9]+(?:\.[0-9]+)*-codex(?:-[a-z0-9]+)*\Z"
)

_END = object()
_FATAL = object()
_RECORD = object()


class QualificationError(RuntimeError):
    """A stable failure with no untrusted text."""

    def __init__(self, code: str, phase: str) -> None:
        super().__init__(code)
        self.code = code
        self.phase = phase


@dataclass(frozen=True)
class QualificationConfig:
    codex_path: Path
    codex_home: Path
    home: Path
    workspace: Path
    temp_dir: Path
    prompt: str
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS
    require_model_catalog: bool = False

    @classmethod
    def create(
        cls,
        *,
        codex_path: str | os.PathLike[str],
        codex_home: str | os.PathLike[str],
        home: str | os.PathLike[str],
        workspace: str | os.PathLike[str],
        temp_dir: str | os.PathLike[str],
        prompt: str,
        timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
        require_model_catalog: bool = False,
    ) -> "QualificationConfig":
        return cls(
            codex_path=Path(codex_path),
            codex_home=Path(codex_home),
            home=Path(home),
            workspace=Path(workspace),
            temp_dir=Path(temp_dir),
            prompt=prompt,
            timeout_seconds=timeout_seconds,
            require_model_catalog=require_model_catalog,
        )


@dataclass
class ProtocolMetrics:
    requests: int = 0
    records: int = 0
    received_bytes: int = 0
    notifications: int = 0
    error_notifications: int = 0
    foreign_notifications: int = 0
    tool_calls: int = 0
    tool_calls_by_type: Counter[str] | None = None
    agent_message_ids: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        if self.tool_calls_by_type is None:
            self.tool_calls_by_type = Counter()

    def record_bytes(self, count: int) -> None:
        self.received_bytes += count
        if self.received_bytes > MAX_PROTOCOL_BYTES:
            raise QualificationError("OUTPUT_LIMIT_EXCEEDED", "protocol")

    def record_line(self) -> None:
        self.records += 1
        if self.records > MAX_PROTOCOL_RECORDS:
            raise QualificationError("OUTPUT_LIMIT_EXCEEDED", "protocol")


class _JsonLineReader:
    def __init__(self, stream: Any, metrics: ProtocolMetrics) -> None:
        self._stream = stream
        self._metrics = metrics
        self._events: queue.Queue[tuple[object, object]] = queue.Queue()
        self._thread = threading.Thread(target=self._read, daemon=True)
        self._thread.start()

    def _read(self) -> None:
        try:
            while True:
                raw = self._stream.readline(MAX_LINE_BYTES + 1)
                if not raw:
                    self._events.put((_END, None))
                    return
                self._metrics.record_bytes(len(raw))
                if len(raw) > MAX_LINE_BYTES or not raw.endswith(b"\n"):
                    raise QualificationError("OUTPUT_LIMIT_EXCEEDED", "protocol")
                self._metrics.record_line()
                try:
                    text = raw.decode("utf-8", "strict")
                    value = json.loads(text)
                except (UnicodeDecodeError, json.JSONDecodeError):
                    raise QualificationError("PROTOCOL_INVALID", "protocol")
                if not isinstance(value, dict):
                    raise QualificationError("PROTOCOL_INVALID", "protocol")
                self._events.put((_RECORD, value))
        except QualificationError as error:
            self._events.put((_FATAL, error))
        except Exception:
            self._events.put(
                (_FATAL, QualificationError("PROTOCOL_INVALID", "protocol"))
            )

    def get(self, deadline: float, phase: str) -> Mapping[str, Any]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise QualificationError(self._timeout_code(phase), phase)
        try:
            kind, payload = self._events.get(timeout=remaining)
        except queue.Empty:
            raise QualificationError(self._timeout_code(phase), phase)
        if kind is _END:
            raise QualificationError("APP_SERVER_EXITED", phase)
        if kind is _FATAL:
            if isinstance(payload, QualificationError):
                raise payload
            raise QualificationError("PROTOCOL_INVALID", phase)
        if kind is not _RECORD:
            raise QualificationError("PROTOCOL_INVALID", phase)
        if not isinstance(payload, dict):
            raise QualificationError("PROTOCOL_INVALID", phase)
        return payload

    def close(self) -> bool:
        try:
            self._stream.close()
        except (AttributeError, OSError):
            pass
        self._thread.join(timeout=1)
        return not self._thread.is_alive()

    @staticmethod
    def _timeout_code(phase: str) -> str:
        return {
            "initialize": "INITIALIZE_TIMEOUT",
            "model/list": "MODEL_CATALOG_TIMEOUT",
            "thread/start": "THREAD_START_TIMEOUT",
            "turn/start": "TURN_START_TIMEOUT",
            "turn/completed": "TURN_TIMEOUT",
        }.get(phase, "APP_SERVER_TIMEOUT")


class _ProtocolClient:
    def __init__(
        self,
        process: Any,
        reader: _JsonLineReader,
        metrics: ProtocolMetrics,
        deadline: float,
    ) -> None:
        self._process = process
        self._reader = reader
        self._metrics = metrics
        self._deadline = deadline
        self._next_id = 1

    def request(
        self,
        method: str,
        params: Mapping[str, Any],
        phase: str,
    ) -> Mapping[str, Any]:
        request_id = self._next_id
        self._next_id += 1
        self._write(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "method": method,
                "params": dict(params),
            }
        )
        while True:
            message = self._reader.get(self._deadline, phase)
            if "id" in message:
                if message.get("id") != request_id:
                    raise QualificationError("PROTOCOL_INVALID", phase)
                if "error" in message:
                    raise QualificationError(self._rejected_code(phase), phase)
                result = message.get("result")
                if not isinstance(result, dict):
                    raise QualificationError("PROTOCOL_INVALID", phase)
                return result
            self.observe_notification(message)

    def notify(self, method: str) -> None:
        self._write(
            {
                "jsonrpc": "2.0",
                "method": method,
                "params": {},
            }
        )

    def observe_notification(self, message: Mapping[str, Any]) -> None:
        if message.get("jsonrpc", "2.0") != "2.0" or not isinstance(
            message.get("method"), str
        ):
            raise QualificationError("PROTOCOL_INVALID", "protocol")
        self._metrics.notifications += 1
        if message.get("method") == "error":
            self._metrics.error_notifications += 1

    def _write(self, payload: Mapping[str, Any]) -> None:
        if self._process.stdin is None:
            raise QualificationError("APP_SERVER_STDIN_UNAVAILABLE", "transport")
        try:
            encoded = (
                json.dumps(payload, separators=(",", ":"), ensure_ascii=True) + "\n"
            ).encode("utf-8")
            self._process.stdin.write(encoded)
            self._process.stdin.flush()
        except (BrokenPipeError, OSError):
            raise QualificationError("APP_SERVER_EXITED", "transport")
        self._metrics.requests += 1

    @staticmethod
    def _rejected_code(phase: str) -> str:
        return {
            "initialize": "INITIALIZE_REJECTED",
            "model/list": "MODEL_CATALOG_REJECTED",
            "thread/start": "THREAD_START_REJECTED",
            "turn/start": "TURN_START_REJECTED",
            "turn/completed": "TURN_REJECTED",
        }.get(phase, "APP_SERVER_REJECTED")


def _is_regular(path: Path, *, directory: bool = False) -> bool:
    try:
        return (
            path.is_absolute()
            and not path.is_symlink()
            and (path.is_dir() if directory else path.is_file())
        )
    except OSError:
        return False


def _validate_config(config: QualificationConfig) -> None:
    if (
        not isinstance(config.prompt, str)
        or not config.prompt
        or len(config.prompt.encode("utf-8")) > MAX_PROMPT_BYTES
    ):
        raise QualificationError("INVALID_PROMPT", "configuration")
    if (
        type(config.timeout_seconds) is not int
        or not 1 <= config.timeout_seconds <= MAX_TIMEOUT_SECONDS
    ):
        raise QualificationError("INVALID_TIMEOUT", "configuration")
    if not _is_regular(config.codex_path):
        raise QualificationError("INVALID_CODEX_PATH", "configuration")
    if not _is_regular(config.codex_home, directory=True):
        raise QualificationError("INVALID_CODEX_HOME", "configuration")
    if not _is_regular(config.home, directory=True):
        raise QualificationError("INVALID_HOME", "configuration")
    if not _is_regular(config.workspace, directory=True):
        raise QualificationError("INVALID_WORKSPACE", "configuration")
    if not _is_regular(config.temp_dir, directory=True):
        raise QualificationError("INVALID_TMPDIR", "configuration")


def _scoped_environment(config: QualificationConfig) -> dict[str, str]:
    return {
        "HOME": str(config.home),
        "CODEX_HOME": str(config.codex_home),
        "PATH": "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "LC_CTYPE": "C.UTF-8",
        "TMPDIR": str(config.temp_dir),
        "TZ": "UTC",
    }


def _bounded_identifier(value: Any) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError:
        return None
    return value if size <= MAX_IDENTIFIER_BYTES else None


def _bounded_model(value: Any) -> str | None:
    identifier = _bounded_identifier(value)
    if (
        identifier is None
        or len(identifier.encode("utf-8")) > MAX_MODEL_IDENTIFIER_BYTES
        or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", identifier) is None
    ):
        return None
    return identifier


def _mapping(value: Any) -> Mapping[str, Any] | None:
    return value if isinstance(value, dict) else None


def _sandbox_value(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    mapping = _mapping(value)
    if mapping is None:
        return None
    kind = mapping.get("type")
    if kind == "workspaceWrite":
        return EXPECTED_SANDBOX
    return kind if isinstance(kind, str) else None


def select_model_from_catalog(
    result: Mapping[str, Any],
) -> dict[str, Any]:
    """Select one known coding model from bounded official catalog fields."""

    entries = result.get("data")
    if entries is None:
        entries = result.get("models")
    if not isinstance(entries, list) or len(entries) > MAX_PROTOCOL_RECORDS:
        raise QualificationError("MODEL_CATALOG_INVALID", MODEL_CATALOG_PHASE)

    normalized: list[tuple[str, Mapping[str, Any]]] = []
    defaults: list[str] = []
    for raw_entry in entries:
        entry = _mapping(raw_entry)
        if entry is None:
            raise QualificationError("MODEL_CATALOG_INVALID", MODEL_CATALOG_PHASE)
        model = _bounded_model(entry.get("model"))
        if model is None:
            model = _bounded_model(entry.get("id"))
        if model is None:
            continue
        normalized.append((model, entry))
        if entry.get("isDefault") is True:
            defaults.append(model)

    if len(defaults) > 1:
        raise QualificationError(
            "MODEL_CATALOG_DEFAULT_AMBIGUOUS", MODEL_CATALOG_PHASE
        )
    default_model = defaults[0] if defaults else None
    selection: dict[str, Any] = {
        "source": "catalog",
        "default_model": default_model,
        "requested_model": None,
        "actual_model": None,
        "status": "blocked",
        "reason": None,
    }
    if default_model is None:
        selection["reason"] = "MODEL_CATALOG_DEFAULT_UNKNOWN"
        return selection

    candidates: list[str] = []
    for model, entry in normalized:
        if (
            model == default_model
            or (
                model not in PREFERRED_CODING_MODELS
                and KNOWN_CODING_MODEL_RE.fullmatch(model) is None
            )
            or entry.get("available") is False
            or entry.get("hidden") is True
        ):
            continue
        candidates.append(model)
    if not candidates:
        selection["reason"] = "MODEL_CATALOG_NO_DISTINCT_CODING_MODEL"
        return selection

    requested_model = next(
        (name for name in PREFERRED_CODING_MODELS if name in candidates),
        min(candidates),
    )
    selection["requested_model"] = requested_model
    selection["status"] = "selected"
    return selection


def _scope_from_thread(
    result: Mapping[str, Any],
    config: QualificationConfig,
    *,
    model_selection: dict[str, Any] | None = None,
) -> dict[str, Any]:
    thread = _mapping(result.get("thread"))
    if thread is None:
        raise QualificationError("PROTOCOL_INVALID", "thread/start")
    thread_id = _bounded_identifier(thread.get("id"))
    if thread_id is None:
        raise QualificationError("PROTOCOL_INVALID", "thread/start")

    provider = result.get("modelProvider")
    if provider is None:
        provider = thread.get("modelProvider")
    if provider != EXPECTED_PROVIDER:
        raise QualificationError("PROFILE_SCOPE_MISMATCH", "thread/start")

    cwd = result.get("cwd")
    if cwd is None:
        cwd = thread.get("cwd")
    if not isinstance(cwd, str):
        raise QualificationError("PROFILE_SCOPE_MISMATCH", "thread/start")
    try:
        if Path(cwd).resolve(strict=True) != config.workspace.resolve(strict=True):
            raise QualificationError("PROFILE_SCOPE_MISMATCH", "thread/start")
    except OSError:
        raise QualificationError("PROFILE_SCOPE_MISMATCH", "thread/start")

    approval_policy = result.get("approvalPolicy")
    if approval_policy is None:
        approval_policy = thread.get("approvalPolicy")
    if (
        approval_policy is not None
        and approval_policy != EXPECTED_APPROVAL_POLICY
    ):
        raise QualificationError("PROFILE_SCOPE_MISMATCH", "thread/start")

    sandbox = result.get("sandbox")
    if sandbox is None:
        sandbox = thread.get("sandbox")
    if sandbox is not None and _sandbox_value(sandbox) != EXPECTED_SANDBOX:
        raise QualificationError("PROFILE_SCOPE_MISMATCH", "thread/start")

    reported_model = result.get("model")
    if reported_model is None:
        reported_model = thread.get("model")
    reported_model = _bounded_model(reported_model)

    if model_selection is not None:
        requested_model = model_selection.get("requested_model")
        if requested_model is None:
            raise QualificationError(
                "MODEL_CATALOG_NO_DISTINCT_CODING_MODEL", MODEL_CATALOG_PHASE
            )
        if reported_model is None:
            model_selection.update(
                actual_model=None,
                status="blocked",
                reason="MODEL_SELECTION_UNKNOWN",
            )
            raise QualificationError(
                "MODEL_SELECTION_UNKNOWN", "thread/start"
            )
        if reported_model != requested_model:
            model_selection.update(
                actual_model=reported_model,
                status="blocked",
                reason="MODEL_SELECTION_MISMATCH",
            )
            raise QualificationError(
                "MODEL_SELECTION_MISMATCH", "thread/start"
            )
        model = {
            **dict(model_selection),
            "actual_model": reported_model,
            "status": "confirmed",
            "reason": None,
        }
        model_source = "catalog"
    else:
        model = {
            "source": "account-default",
            "default_model": reported_model,
            "requested_model": None,
            "actual_model": reported_model,
            "status": "account-default",
            "reason": None,
        }
        model_source = "account-default"

    return {
        "thread_id": thread_id,
        "provider": EXPECTED_PROVIDER,
        "cwd": str(config.workspace),
        "approval_policy": EXPECTED_APPROVAL_POLICY,
        "sandbox": EXPECTED_SANDBOX,
        "model_source": model_source,
        "reported_model": reported_model,
        "model": model,
    }


def _turn_id_from_start(result: Mapping[str, Any]) -> str:
    turn = _mapping(result.get("turn"))
    turn_id = _bounded_identifier(turn.get("id")) if turn is not None else None
    if turn_id is None:
        raise QualificationError("PROTOCOL_INVALID", "turn/start")
    return turn_id


def _event_scope(
    params: Mapping[str, Any],
    thread_id: str,
    turn_id: str,
    metrics: ProtocolMetrics,
) -> bool:
    event_thread = params.get("threadId")
    event_turn = params.get("turnId")
    foreign = (
        (event_thread is not None and event_thread != thread_id)
        or (event_turn is not None and event_turn != turn_id)
    )
    if foreign:
        metrics.foreign_notifications += 1
    return not foreign


def _tool_type(item: Mapping[str, Any]) -> str | None:
    value = item.get("type")
    if not isinstance(value, str):
        return None
    return {
        "commandExecution": "command_execution",
        "command_execution": "command_execution",
        "command": "command_execution",
        "fileChange": "file_change",
        "file_change": "file_change",
        "mcpToolCall": "mcp_tool_call",
        "mcp_tool_call": "mcp_tool_call",
        "dynamicToolCall": "dynamic_tool_call",
        "dynamic_tool_call": "dynamic_tool_call",
        "webSearch": "web_search",
        "web_search": "web_search",
        "collaborationToolCall": "collaboration_tool_call",
        "collaboration_tool_call": "collaboration_tool_call",
        "toolCall": "generic_tool_call",
        "tool_call": "generic_tool_call",
        "functionCall": "generic_tool_call",
        "function_call": "generic_tool_call",
    }.get(value)


def _observe_turn_event(
    message: Mapping[str, Any],
    *,
    thread_id: str,
    turn_id: str,
    metrics: ProtocolMetrics,
    seen_tools: set[tuple[str, str]],
) -> tuple[bool, str | None]:
    method = message.get("method")
    params = _mapping(message.get("params"))
    if params is None:
        raise QualificationError("PROTOCOL_INVALID", "turn/completed")
    if not _event_scope(params, thread_id, turn_id, metrics):
        return False, None

    if method in {"item/started", "item/completed"}:
        item = _mapping(params.get("item"))
        if item is None:
            raise QualificationError("PROTOCOL_INVALID", "turn/completed")
        if item.get("type") == "agentMessage":
            if method == "item/completed" and params.get("threadId") == thread_id and params.get("turnId") == turn_id:
                item_id = _bounded_identifier(item.get("id"))
                if item_id is not None:
                    metrics.agent_message_ids.add(item_id)
                    if len(metrics.agent_message_ids) > MAX_TOOL_CALLS:
                        raise QualificationError("OUTPUT_LIMIT_EXCEEDED", "turn/completed")
            return False, None
        tool_type = _tool_type(item)
        if tool_type is None:
            return False, None
        item_id = _bounded_identifier(item.get("id"))
        if item_id is None:
            raise QualificationError("PROTOCOL_INVALID", "turn/completed")
        key = (item_id, tool_type)
        if key not in seen_tools:
            if len(seen_tools) >= MAX_TOOL_CALLS:
                raise QualificationError("OUTPUT_LIMIT_EXCEEDED", "turn/completed")
            seen_tools.add(key)
            metrics.tool_calls += 1
            assert metrics.tool_calls_by_type is not None
            metrics.tool_calls_by_type[tool_type] += 1
        return False, None

    if method == "turn/completed":
        turn = _mapping(params.get("turn"))
        if turn is not None and params.get("turnId") is None:
            turn_event_id = _bounded_identifier(turn.get("id"))
            if turn_event_id is None or turn_event_id != turn_id:
                metrics.foreign_notifications += 1
                return False, None
        status = turn.get("status") if turn is not None else params.get("status")
        if isinstance(status, dict):
            status = status.get("type")
        if status not in {"completed", "succeeded"}:
            return True, "TURN_FAILED"
        if metrics.error_notifications:
            return True, "TURN_FAILED"
        return True, None
    return False, None


def _wait_for_turn(
    client: _ProtocolClient,
    reader: _JsonLineReader,
    deadline: float,
    *,
    thread_id: str,
    turn_id: str,
    metrics: ProtocolMetrics,
) -> None:
    seen_tools: set[tuple[str, str]] = set()
    while True:
        message = reader.get(deadline, "turn/completed")
        if "id" in message:
            raise QualificationError("PROTOCOL_INVALID", "turn/completed")
        client.observe_notification(message)
        completed, error_code = _observe_turn_event(
            message,
            thread_id=thread_id,
            turn_id=turn_id,
            metrics=metrics,
            seen_tools=seen_tools,
        )
        if completed:
            if error_code is not None:
                raise QualificationError(error_code, "turn/completed")
            return


def _terminate_group(process: Any) -> None:
    try:
        if process.stdin is not None:
            process.stdin.close()
    except (AttributeError, OSError):
        pass
    try:
        process.wait(timeout=0.2)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except (AttributeError, OSError):
        try:
            process.terminate()
        except (AttributeError, OSError):
            pass
    try:
        process.wait(timeout=2)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (AttributeError, OSError):
        try:
            process.kill()
        except (AttributeError, OSError):
            pass
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def _result(
    *,
    state: str,
    scope: Mapping[str, Any],
    metrics: ProtocolMetrics,
    process: Any,
    cleanup: bool,
    error: QualificationError | None,
    thread_id: str | None,
    turn_id: str | None,
) -> dict[str, Any]:
    exit_code = getattr(process, "returncode", None) if process is not None else None
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": RESULT_KIND,
        "state": state,
        "error": (
            None if error is None else {"code": error.code, "phase": error.phase}
        ),
        "scope": {
            "cwd": scope.get("cwd"),
            "provider": scope.get("provider", EXPECTED_PROVIDER),
            "approval_policy": scope.get(
                "approval_policy", EXPECTED_APPROVAL_POLICY
            ),
            "sandbox": scope.get("sandbox", EXPECTED_SANDBOX),
            "model_source": scope.get("model_source", "account-default"),
            "reported_model": scope.get("reported_model"),
            "model": scope.get("model"),
        },
        "transport": {
            "kind": "stdio",
            "framing": "jsonl",
            "cli_version": EXPECTED_CLI_VERSION,
            "requests": metrics.requests,
            "records": metrics.records,
            "received_bytes": metrics.received_bytes,
        },
        "thread": {
            "id": thread_id,
            "turn_id": turn_id,
        },
        "activity": {
            "notifications": metrics.notifications,
            "error_notifications": metrics.error_notifications,
            "foreign_notifications": metrics.foreign_notifications,
            "tool_calls": metrics.tool_calls,
            "assistant_messages": len(metrics.agent_message_ids),
            "tool_calls_by_type": dict(
                sorted((metrics.tool_calls_by_type or {}).items())
            ),
        },
        "process": {
            "exit_code": exit_code if type(exit_code) is int else None,
            "exit_known": type(exit_code) is int,
            "cleanup": cleanup,
            "timed_out": bool(
                error is not None and error.code.endswith("_TIMEOUT")
            ),
        },
    }


def run_qualification(
    config: QualificationConfig,
    *,
    popen_factory: Callable[..., Any] = subprocess.Popen,
) -> dict[str, Any]:
    """Run exactly one bounded app-server turn and return sanitized metadata."""
    metrics = ProtocolMetrics()
    process: Any = None
    reader: _JsonLineReader | None = None
    cleanup = False
    thread_id: str | None = None
    turn_id: str | None = None
    scope: dict[str, Any] = {
        "cwd": str(config.workspace),
        "provider": EXPECTED_PROVIDER,
        "approval_policy": EXPECTED_APPROVAL_POLICY,
        "sandbox": EXPECTED_SANDBOX,
        "model_source": "account-default",
        "reported_model": None,
        "model": {
            "source": "account-default",
            "default_model": None,
            "requested_model": None,
            "actual_model": None,
            "status": "account-default",
            "reason": None,
        },
    }
    try:
        _validate_config(config)
        command = [
            str(config.codex_path),
            "app-server",
            "--listen",
            "stdio://",
        ]
        process = popen_factory(
            command,
            cwd=str(config.workspace),
            env=_scoped_environment(config),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
        if process.stdin is None or process.stdout is None:
            raise QualificationError("APP_SERVER_PIPE_UNAVAILABLE", "transport")

        deadline = time.monotonic() + config.timeout_seconds
        reader = _JsonLineReader(process.stdout, metrics)
        client = _ProtocolClient(process, reader, metrics, deadline)
        initialized = client.request(
            "initialize",
            {
                "clientInfo": {
                    "name": "devroom_pm_app_server_qualification",
                    "title": "Dev Room PM app-server qualification",
                    "version": EXPECTED_CLI_VERSION,
                }
            },
            "initialize",
        )
        reported_home = initialized.get("codexHome")
        if reported_home is not None and reported_home != str(config.codex_home):
            raise QualificationError("PROFILE_SCOPE_MISMATCH", "initialize")
        client.notify("initialized")

        model_selection = None
        if config.require_model_catalog:
            catalog_result = client.request(
                MODEL_CATALOG_METHOD,
                {},
                MODEL_CATALOG_PHASE,
            )
            model_selection = select_model_from_catalog(catalog_result)
            scope["model"] = model_selection
            scope["model_source"] = "catalog"
            if model_selection["requested_model"] is None:
                raise QualificationError(
                    model_selection["reason"], MODEL_CATALOG_PHASE
                )

        thread_params: dict[str, Any] = {
            "cwd": str(config.workspace),
            "approvalPolicy": EXPECTED_APPROVAL_POLICY,
            "sandbox": EXPECTED_SANDBOX,
            "modelProvider": EXPECTED_PROVIDER,
        }
        if model_selection is not None:
            thread_params["model"] = model_selection["requested_model"]
        thread_result = client.request(
            "thread/start",
            thread_params,
            "thread/start",
        )
        scope = _scope_from_thread(
            thread_result,
            config,
            model_selection=model_selection,
        )
        thread_id = scope["thread_id"]

        turn_result = client.request(
            "turn/start",
            {
                "threadId": thread_id,
                "input": [{"type": "text", "text": config.prompt}],
            },
            "turn/start",
        )
        turn_id = _turn_id_from_start(turn_result)
        _wait_for_turn(
            client,
            reader,
            deadline,
            thread_id=thread_id,
            turn_id=turn_id,
            metrics=metrics,
        )
        state = "succeeded"
        error = None
    except QualificationError as caught:
        state = "timed_out" if caught.code.endswith("_TIMEOUT") else "failed"
        error = caught
    except subprocess.TimeoutExpired:
        state = "timed_out"
        error = QualificationError("APP_SERVER_TIMEOUT", "process")
    except (OSError, ValueError):
        state = "failed"
        error = QualificationError("APP_SERVER_SPAWN_FAILED", "transport")
    finally:
        if process is not None:
            _terminate_group(process)
        reader_clean = reader.close() if reader is not None else True
        process_known = process is None or getattr(process, "returncode", None) is not None
        cleanup = reader_clean and process_known

    return _result(
        state=state,
        scope=scope,
        metrics=metrics,
        process=process,
        cleanup=cleanup,
        error=error,
        thread_id=thread_id,
        turn_id=turn_id,
    )


def _read_prompt_file(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise QualificationError("INVALID_PROMPT_FILE", "configuration")
    try:
        if path.stat().st_size > MAX_PROMPT_BYTES:
            raise QualificationError("INVALID_PROMPT_FILE", "configuration")
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        raise QualificationError("INVALID_PROMPT_FILE", "configuration")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--codex", required=True)
    parser.add_argument("--codex-home", required=True)
    parser.add_argument("--home", required=True)
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--tmpdir", required=True)
    parser.add_argument("--prompt-file", required=True)
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT_SECONDS,
    )
    args = parser.parse_args(argv)
    try:
        prompt = _read_prompt_file(Path(args.prompt_file))
        config = QualificationConfig.create(
            codex_path=args.codex,
            codex_home=args.codex_home,
            home=args.home,
            workspace=args.workspace,
            temp_dir=args.tmpdir,
            prompt=prompt,
            timeout_seconds=args.timeout,
        )
        result = run_qualification(config)
    except QualificationError as error:
        result = _result(
            state="failed",
            scope={},
            metrics=ProtocolMetrics(),
            process=None,
            cleanup=True,
            error=error,
            thread_id=None,
            turn_id=None,
        )
    json.dump(result, sys.stdout, sort_keys=True, separators=(",", ":"))
    sys.stdout.write("\n")
    return 0 if result["state"] == "succeeded" else 1


if __name__ == "__main__":
    raise SystemExit(main())
