#!/usr/bin/env python3
"""Bounded, dependency-free stdio MCP conformance probe."""

from __future__ import annotations

import hashlib
import json
import math
import sys
from typing import Any, BinaryIO, TextIO


JSONRPC_VERSION = "2.0"
SERVER_NAME = "devroom-worker-mcp-probe"
SERVER_VERSION = "1.0.0"
SUPPORTED_PROTOCOL_VERSIONS = (
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
)
MAX_REQUEST_BYTES = 65_536
MAX_MARKER_CHARACTERS = 256


class RequestError(Exception):
    """A JSON-RPC error that can be returned without terminating the server."""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


def _error_response(request_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": JSONRPC_VERSION, "id": request_id, "error": error}


def _result_response(request_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": JSONRPC_VERSION, "id": request_id, "result": result}


def _read_bounded_line(stream: BinaryIO) -> tuple[bytes | None, bool]:
    """Return one line, or `(None, True)` after discarding an oversized line."""

    line = stream.readline(MAX_REQUEST_BYTES + 1)
    if not line:
        return None, False
    if len(line) <= MAX_REQUEST_BYTES:
        return line, False

    while line and not line.endswith(b"\n"):
        line = stream.readline(MAX_REQUEST_BYTES + 1)
    return None, True


def _tool_definition() -> dict[str, Any]:
    return {
        "name": "echo_digest",
        "description": "Echo a short synthetic marker and its SHA-256 digest.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "marker": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_MARKER_CHARACTERS,
                }
            },
            "required": ["marker"],
            "additionalProperties": False,
        },
    }


def _valid_request_id(value: Any) -> bool:
    if isinstance(value, str):
        return _valid_text(value, 128)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return not isinstance(value, float) or math.isfinite(value)


def _valid_identifier(value: Any) -> bool:
    return isinstance(value, str) and _valid_text(value, 128)


def _valid_text(value: str, maximum_characters: int) -> bool:
    if not value or len(value) > maximum_characters:
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _reject_nonstandard_json(value: str) -> None:
    raise ValueError(f"non-standard JSON constant: {value}")


class ProbeServer:
    def __init__(self) -> None:
        self.initialized = False
        self.ready = False

    def handle(self, message: dict[str, Any]) -> dict[str, Any] | None:
        request_id = message.get("id")
        is_notification = "id" not in message

        if message.get("jsonrpc") != JSONRPC_VERSION:
            if is_notification:
                return None
            raise RequestError(-32600, "Invalid Request: jsonrpc must be '2.0'")
        if not is_notification and not _valid_request_id(request_id):
            raise RequestError(-32600, "Invalid Request: id must be a string or number")

        method = message.get("method")
        if not isinstance(method, str):
            if is_notification:
                return None
            raise RequestError(-32600, "Invalid Request: method must be a string")

        params = message.get("params", {})
        if params is None:
            params = {}
        if not isinstance(params, dict):
            if is_notification:
                return None
            raise RequestError(-32602, "Invalid params: params must be an object")

        if method == "notifications/initialized":
            if self.initialized:
                self.ready = True
            return None

        if is_notification:
            return None

        if method == "initialize":
            return self._initialize(request_id, params)
        if method == "ping":
            return _result_response(request_id, {})
        if method == "tools/list":
            self._require_ready()
            return _result_response(request_id, {"tools": [_tool_definition()]})
        if method == "tools/call":
            self._require_ready()
            return self._call_tool(request_id, params)

        raise RequestError(-32601, "Method not found")

    def _initialize(self, request_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        if self.initialized:
            raise RequestError(-32600, "Invalid Request: already initialized")

        protocol_version = params.get("protocolVersion")
        if not isinstance(protocol_version, str):
            raise RequestError(-32602, "Invalid params: protocolVersion must be a string")

        capabilities = params.get("capabilities")
        if capabilities is not None and not isinstance(capabilities, dict):
            raise RequestError(-32602, "Invalid params: capabilities must be an object")

        client_info = params.get("clientInfo")
        if client_info is not None:
            if not isinstance(client_info, dict):
                raise RequestError(-32602, "Invalid params: clientInfo must be an object")
            if not _valid_identifier(client_info.get("name")):
                raise RequestError(-32602, "Invalid params: clientInfo.name is invalid")
            if not _valid_identifier(client_info.get("version")):
                raise RequestError(-32602, "Invalid params: clientInfo.version is invalid")

        selected_version = (
            protocol_version
            if protocol_version in SUPPORTED_PROTOCOL_VERSIONS
            else SUPPORTED_PROTOCOL_VERSIONS[0]
        )
        self.initialized = True
        return _result_response(
            request_id,
            {
                "protocolVersion": selected_version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        )

    def _require_ready(self) -> None:
        if not self.initialized or not self.ready:
            raise RequestError(-32002, "Server not initialized")

    def _call_tool(self, request_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        name = params.get("name")
        if not isinstance(name, str):
            raise RequestError(-32602, "Invalid params: name must be a string")
        if name != "echo_digest":
            raise RequestError(-32602, "Unknown tool")

        arguments = params.get("arguments")
        if not isinstance(arguments, dict):
            raise RequestError(-32602, "Invalid params: arguments must be an object")
        if set(arguments) != {"marker"}:
            raise RequestError(-32602, "Invalid params: arguments must contain only marker")

        marker = arguments["marker"]
        if not isinstance(marker, str):
            raise RequestError(-32602, "Invalid params: marker must be a string")
        if not 1 <= len(marker) <= MAX_MARKER_CHARACTERS:
            raise RequestError(
                -32602,
                "Invalid params: marker length must be between 1 and "
                f"{MAX_MARKER_CHARACTERS} characters",
            )

        try:
            marker_bytes = marker.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise RequestError(-32602, "Invalid params: marker is not valid UTF-8") from exc
        digest = hashlib.sha256(marker_bytes).hexdigest()
        text = json.dumps(
            {"marker": marker, "sha256": digest},
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )
        return _result_response(
            request_id,
            {"content": [{"type": "text", "text": text}], "isError": False},
        )


def _write_response(stream: TextIO, response: dict[str, Any]) -> None:
    stream.write(json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n")
    stream.flush()


def main() -> int:
    raw_input = sys.stdin.buffer
    output = sys.stdout
    server = ProbeServer()

    while True:
        raw_line, oversized = _read_bounded_line(raw_input)
        if raw_line is None and not oversized:
            return 0
        if oversized:
            _write_response(
                output,
                _error_response(
                    None,
                    -32600,
                    "Invalid Request: line exceeds byte limit",
                    {"maxBytes": MAX_REQUEST_BYTES},
                ),
            )
            continue
        if not raw_line or not raw_line.strip():
            continue

        try:
            message = json.loads(raw_line, parse_constant=_reject_nonstandard_json)
        except (UnicodeDecodeError, ValueError, RecursionError):
            _write_response(output, _error_response(None, -32700, "Parse error"))
            continue

        try:
            if not isinstance(message, dict):
                raise RequestError(-32600, "Invalid Request: message must be an object")
            response = server.handle(message)
        except RequestError as exc:
            request_id = message.get("id") if isinstance(message, dict) else None
            if not _valid_request_id(request_id):
                request_id = None
            response = _error_response(request_id, exc.code, exc.message, exc.data)
        except Exception:
            request_id = message.get("id") if isinstance(message, dict) else None
            if not _valid_request_id(request_id):
                request_id = None
            response = _error_response(request_id, -32603, "Internal error")

        if response is not None:
            _write_response(output, response)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BrokenPipeError:
        raise SystemExit(0) from None
