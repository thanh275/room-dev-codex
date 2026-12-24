from __future__ import annotations

import hashlib
import json
import queue
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "devroom_worker_mcp_probe.py"
PROTOCOL_VERSION = "2025-06-18"


class ProbeClient:
    def __init__(self) -> None:
        self.process = subprocess.Popen(
            [sys.executable, str(SCRIPT)],
            cwd=ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        assert self.process.stdin is not None
        assert self.process.stdout is not None
        assert self.process.stderr is not None
        self._responses: queue.Queue[str | None] = queue.Queue()
        self._reader = threading.Thread(target=self._read_stdout, daemon=True)
        self._reader.start()

    def _read_stdout(self) -> None:
        assert self.process.stdout is not None
        for line in self.process.stdout:
            self._responses.put(line)
        self._responses.put(None)

    def send(self, message: dict[str, Any] | str) -> None:
        assert self.process.stdin is not None
        if isinstance(message, str):
            payload = message
        else:
            payload = json.dumps(message, ensure_ascii=False, separators=(",", ":"))
        self.process.stdin.write(payload + "\n")
        self.process.stdin.flush()

    def response(self, timeout: float = 3.0) -> dict[str, Any]:
        try:
            line = self._responses.get(timeout=timeout)
        except queue.Empty as exc:
            raise AssertionError("timed out waiting for probe response") from exc
        if line is None:
            raise AssertionError("probe closed stdout before returning a response")
        return json.loads(line)

    def initialize(self) -> dict[str, Any]:
        self.send(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "worker-probe-test", "version": "1.0.0"},
                },
            }
        )
        response = self.response()
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return response

    def close(self) -> tuple[int, str, list[str]]:
        assert self.process.stdin is not None
        self.process.stdin.close()
        try:
            exit_code = self.process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=3)
            raise AssertionError("probe did not exit after stdin reached EOF")
        self._reader.join(timeout=3)
        assert self.process.stderr is not None
        stderr = self.process.stderr.read()
        self.process.stderr.close()
        self.process.stdout.close()
        remaining: list[str] = []
        while True:
            try:
                value = self._responses.get_nowait()
            except queue.Empty:
                break
            if value is not None:
                remaining.append(value)
        return exit_code, stderr, remaining

    def __enter__(self) -> "ProbeClient":
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        if self.process.poll() is None:
            try:
                exit_code, stderr, remaining = self.close()
            except Exception:
                self.process.kill()
                self.process.wait(timeout=3)
                raise
            if exc_type is None:
                if exit_code != 0:
                    raise AssertionError(f"probe exited {exit_code}: {stderr}")
                if remaining:
                    raise AssertionError(f"unexpected stdout after test: {remaining}")


class WorkerMcpProbeTests(unittest.TestCase):
    def test_initialize_list_and_call_are_deterministic(self) -> None:
        with ProbeClient() as client:
            initialized = client.initialize()
            self.assertEqual(initialized["jsonrpc"], "2.0")
            self.assertEqual(initialized["id"], 1)
            self.assertEqual(initialized["result"]["protocolVersion"], PROTOCOL_VERSION)
            self.assertEqual(
                initialized["result"]["serverInfo"],
                {"name": "devroom-worker-mcp-probe", "version": "1.0.0"},
            )
            self.assertFalse(
                initialized["result"]["capabilities"]["tools"]["listChanged"]
            )

            client.send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            listed = client.response()
            self.assertEqual(listed["id"], 2)
            tools = listed["result"]["tools"]
            self.assertEqual([tool["name"] for tool in tools], ["echo_digest"])
            self.assertEqual(
                tools[0]["inputSchema"]["required"], ["marker"]
            )
            self.assertFalse(tools[0]["inputSchema"]["additionalProperties"])

            marker = "room-marker-\u0394"
            client.send(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "echo_digest",
                        "arguments": {"marker": marker},
                    },
                }
            )
            called = client.response()
            self.assertEqual(called["id"], 3)
            self.assertFalse(called["result"]["isError"])
            payload = json.loads(called["result"]["content"][0]["text"])
            self.assertEqual(payload["marker"], marker)
            self.assertEqual(
                payload["sha256"], hashlib.sha256(marker.encode("utf-8")).hexdigest()
            )

            exit_code, stderr, remaining = client.close()
            self.assertEqual(exit_code, 0)
            self.assertEqual(stderr, "")
            self.assertEqual(remaining, [])

    def test_invalid_params_method_and_oversized_input_are_bounded(self) -> None:
        with ProbeClient() as client:
            client.initialize()

            client.send(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "echo_digest", "arguments": {"marker": 7}},
                }
            )
            invalid_type = client.response()
            self.assertEqual(invalid_type["id"], 4)
            self.assertEqual(invalid_type["error"]["code"], -32602)

            client.send(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "echo_digest",
                        "arguments": {"marker": "x" * 257},
                    },
                }
            )
            invalid_size = client.response()
            self.assertEqual(invalid_size["id"], 5)
            self.assertEqual(invalid_size["error"]["code"], -32602)

            client.send({"jsonrpc": "2.0", "id": 6, "method": "unknown/method"})
            unknown_method = client.response()
            self.assertEqual(unknown_method["id"], 6)
            self.assertEqual(unknown_method["error"]["code"], -32601)

            client.send('{"jsonrpc":"2.0","id":7,"method":"ping","padding":"' + "x" * 70_000 + '"}')
            oversized = client.response()
            self.assertIsNone(oversized["id"])
            self.assertEqual(oversized["error"]["code"], -32600)

            client.send({"jsonrpc": "2.0", "id": 8, "method": "ping"})
            ping = client.response()
            self.assertEqual(ping, {"jsonrpc": "2.0", "id": 8, "result": {}})

            exit_code, stderr, remaining = client.close()
            self.assertEqual(exit_code, 0)
            self.assertEqual(stderr, "")
            self.assertEqual(remaining, [])

    def test_clean_eof_after_initialization(self) -> None:
        with ProbeClient() as client:
            initialized = client.initialize()
            self.assertEqual(initialized["result"]["protocolVersion"], PROTOCOL_VERSION)
            exit_code, stderr, remaining = client.close()
            self.assertEqual(exit_code, 0)
            self.assertEqual(stderr, "")
            self.assertEqual(remaining, [])


if __name__ == "__main__":
    unittest.main()
