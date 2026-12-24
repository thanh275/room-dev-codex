from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock
import importlib.util
import sys


ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "scripts" / "devroom_native_codex.py"
SPEC = importlib.util.spec_from_file_location("devroom_native_codex", MODULE_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("Could not load native transport module")
native = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = native
SPEC.loader.exec_module(native)


class FakeObserver:
    def __init__(self, responses):
        self.responses = list(responses)
        self.requests = []
        self.initializations = []
        self.closed = False

    def initialize(self, experimental_api=False):
        self.initializations.append(experimental_api)

    def request(self, method, params):
        self.requests.append((method, params))
        return self.responses.pop(0)

    def close(self):
        self.closed = True


class NativeTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.home = self.root / "room-home"
        self.home.mkdir()
        self.binary = self.root / native.OFFICIAL_BUNDLED_CODEX
        self.binary.parent.mkdir(parents=True)
        self.binary.write_bytes(b"# mock executable\n")
        self.binary.chmod(0o700)
        self.thread_id = "11111111-1111-4111-8111-111111111111"
        self.other_thread_id = "22222222-2222-4222-8222-222222222222"
        self.client_message_id = "33333333-3333-4333-8333-333333333333"
        self.identity_env = {
            "CODEX_HOME": str(self.home),
            "CODEX_THREAD_ID": self.thread_id,
            "HOME": str(self.root),
            "PATH": "/usr/bin:/bin",
            "OPENAI_API_KEY": "must-not-leak",
            "AWS_SECRET_ACCESS_KEY": "must-not-leak",
        }

    def process_map(self, caller_pid=None):
        caller_pid = os.getpid() if caller_pid is None else caller_pid
        return {
            caller_pid: {
                "pid": caller_pid,
                "ppid": 4321,
                "pid_birth": "Wed Dec 10 10:00:00 2026",
                "command": "/usr/bin/python3 worker.py",
            },
            4321: {
                "pid": 4321,
                "ppid": 4000,
                "pid_birth": "Wed Dec 10 09:00:00 2026",
                "command": str(self.binary) + " app-server --listen stdio://",
            },
            4000: {
                "pid": 4000,
                "ppid": 1,
                "pid_birth": "Wed Dec 10 08:00:00 2026",
                "command": "/Applications/Visual Studio Code.app/Contents/MacOS/Code",
            },
        }

    def armed_receipt(self, caller_pid=None):
        caller_pid = os.getpid() if caller_pid is None else caller_pid
        return {
            "schema_version": 1,
            "binary_path": str(self.binary),
            "pid": 4321,
            "pid_birth": "Wed Dec 10 09:00:00 2026",
            "parent_pid": 4000,
            "parent_name": "Code Helper (Plugin)",
            "thread_id": self.thread_id,
            "codex_home": str(self.home),
            "cwd": str(self.root),
            "caller_pid": caller_pid,
        }

    def test_arm_returns_exact_ancestry_receipt(self):
        processes = self.process_map()
        with mock.patch.dict(os.environ, self.identity_env, clear=True), mock.patch.object(
            native, "_read_process", side_effect=lambda pid: processes[pid]
        ), mock.patch.object(
            native, "_read_process_name", return_value="Code Helper (Plugin)"
        ):
            receipt = native.CodexNative(self.root).arm()

        self.assertEqual(receipt["schema_version"], 1)
        self.assertEqual(receipt["binary_path"], str(self.binary))
        self.assertEqual(receipt["pid"], 4321)
        self.assertEqual(receipt["pid_birth"], "Wed Dec 10 09:00:00 2026")
        self.assertEqual(receipt["parent_pid"], 4000)
        self.assertEqual(receipt["thread_id"], self.thread_id)
        self.assertEqual(receipt["codex_home"], str(self.home))
        self.assertEqual(receipt["caller_pid"], os.getpid())

    def test_arm_rejects_wrong_parent(self):
        processes = self.process_map()
        with mock.patch.dict(os.environ, self.identity_env, clear=True), mock.patch.object(
            native, "_read_process", side_effect=lambda pid: processes[pid]
        ), mock.patch.object(native, "_read_process_name", return_value="Terminal"):
            with self.assertRaisesRegex(
                native.NativeError, "Code Helper Plugin"
            ):
                native.CodexNative(self.root).arm()

    def test_live_reauthenticates_birth_parent_and_version(self):
        processes = self.process_map()
        transport = native.CodexNative(self.root)
        consumer_env = {"HOME": str(self.root), "PATH": "/usr/bin:/bin"}
        receipt = self.armed_receipt(caller_pid=999_999)
        with mock.patch.dict(os.environ, consumer_env, clear=True), mock.patch.object(
            native, "_read_process", side_effect=lambda pid: processes[pid]
        ), mock.patch.object(
            native, "_read_process_name", return_value="Code Helper (Plugin)"
        ), mock.patch.object(transport, "_verify_binary_version") as version_check:
            self.assertTrue(transport.live(receipt))

        version_check.assert_called_once_with(str(self.home))
        self.assertEqual(transport._receipt, receipt)
        self.assertIsNot(transport._receipt, receipt)

    def test_live_rejects_changed_process_birth(self):
        processes = self.process_map()
        processes[4321] = dict(processes[4321])
        processes[4321]["pid_birth"] = "Wed Dec 10 09:00:01 2026"
        transport = native.CodexNative(self.root)
        with mock.patch.dict(os.environ, self.identity_env, clear=True), mock.patch.object(
            native, "_read_process", side_effect=lambda pid: processes[pid]
        ), mock.patch.object(
            native, "_read_process_name", return_value="Code Helper (Plugin)"
        ), mock.patch.object(transport, "_verify_binary_version"):
            with self.assertRaisesRegex(native.NativeError, "birth changed"):
                transport.live(self.armed_receipt())
        self.assertIsNone(transport._receipt)

    def test_consumer_without_arm_reads_only_saved_thread(self):
        arm_caller_pid = 7000
        processes = self.process_map(caller_pid=arm_caller_pid)
        arm_transport = native.CodexNative(self.root)
        with mock.patch.dict(os.environ, self.identity_env, clear=True), mock.patch.object(
            native.os, "getpid", return_value=arm_caller_pid
        ), mock.patch.object(
            native, "_read_process", side_effect=lambda pid: processes[pid]
        ), mock.patch.object(
            native, "_read_process_name", return_value="Code Helper (Plugin)"
        ):
            saved_receipt = arm_transport.arm()

        observer = FakeObserver(
            [
                {
                    "result": {
                        "thread": {
                            "id": self.thread_id,
                            "status": {"type": "notLoaded"},
                        }
                    }
                },
                {"result": {"data": [], "nextCursor": None}},
            ]
        )
        consumer_env = {"HOME": str(self.root), "PATH": "/usr/bin:/bin"}
        with native.CodexNative(self.root) as consumer, mock.patch.dict(
            os.environ, consumer_env, clear=True
        ), mock.patch.object(
            native, "_read_process", side_effect=lambda pid: processes[pid]
        ), mock.patch.object(
            native, "_read_process_name", return_value="Code Helper (Plugin)"
        ), mock.patch.object(
            consumer, "_verify_binary_version"
        ):
            consumer._observer = observer
            self.assertTrue(consumer.live(saved_receipt))
            with self.assertRaisesRegex(
                native.NativeError, "armed native identity"
            ):
                consumer.thread(self.other_thread_id)
            meta, turns, next_cursor = consumer.thread(self.thread_id)

        self.assertEqual(meta["id"], self.thread_id)
        self.assertEqual(turns, [])
        self.assertIsNone(next_cursor)
        self.assertEqual(observer.initializations, [False])
        self.assertEqual(
            [method for method, _params in observer.requests],
            ["thread/read", "thread/turns/list"],
        )

    def test_live_failure_clears_previously_installed_receipt(self):
        transport = native.CodexNative(self.root)
        transport._receipt = self.armed_receipt()
        invalid = self.armed_receipt()
        invalid["thread_id"] = "not-a-uuid"
        with self.assertRaisesRegex(native.NativeError, "Thread identity"):
            transport.live(invalid)
        self.assertIsNone(transport._receipt)

    def test_thread_uses_bounded_read_and_turn_list(self):
        observer = FakeObserver(
            [
                {"result": {"thread": {"id": self.thread_id, "status": {"type": "notLoaded"}}}},
                {
                    "result": {
                        "data": [{"id": "turn-1"}],
                        "nextCursor": "next-page",
                    }
                },
            ]
        )
        transport = native.CodexNative(self.root)
        transport._receipt = self.armed_receipt()
        transport._observer = observer
        with mock.patch.object(transport, "live", return_value=True):
            meta, turns, next_cursor = transport.thread(
                self.thread_id, limit=8, cursor="page-1"
            )

        self.assertEqual(meta["status"]["type"], "notLoaded")
        self.assertEqual(turns, [{"id": "turn-1"}])
        self.assertEqual(next_cursor, "next-page")
        self.assertEqual(observer.initializations, [False])
        self.assertEqual(
            observer.requests,
            [
                (
                    "thread/read",
                    {"threadId": self.thread_id, "includeTurns": False},
                ),
                (
                    "thread/turns/list",
                    {
                        "threadId": self.thread_id,
                        "limit": 8,
                        "sortDirection": "desc",
                        "itemsView": "full",
                        "cursor": "page-1",
                    },
                ),
            ],
        )

    def test_thread_rejects_unbounded_limit(self):
        transport = native.CodexNative(self.root)
        transport._receipt = self.armed_receipt()
        with mock.patch.object(transport, "live", return_value=True):
            with self.assertRaisesRegex(native.NativeError, "Turn limit"):
                transport.thread(self.thread_id, limit=native.MAX_TURN_LIMIT + 1)

    def test_queue_invokes_once_with_sanitized_environment(self):
        transport = native.CodexNative(self.root)
        transport._receipt = self.armed_receipt()
        completed = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=(
                "Queued message queue-789 for thread "
                + self.thread_id
                + ".\n"
            ).encode(),
            stderr=b"",
        )
        with mock.patch.dict(os.environ, self.identity_env, clear=True), mock.patch.object(
            transport, "live", return_value=True
        ), mock.patch.object(
            native.subprocess, "run", return_value=completed
        ) as run:
            receipt_id = transport.queue(self.thread_id, "hello room")

        self.assertEqual(receipt_id, "queue-789")
        self.assertEqual(run.call_count, 1)
        command = run.call_args.args[0]
        self.assertEqual(
            command,
            [
                str(self.binary),
                "queue",
                "--thread",
                self.thread_id,
                "--message",
                "hello room",
            ],
        )
        environment = run.call_args.kwargs["env"]
        self.assertNotIn("OPENAI_API_KEY", environment)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", environment)
        self.assertEqual(environment["CODEX_HOME"], str(self.home))
        self.assertEqual(run.call_args.kwargs["timeout"], native.QUEUE_TIMEOUT_SECONDS)

    def test_queue_timeout_is_ambiguous_and_not_retried(self):
        transport = native.CodexNative(self.root)
        transport._receipt = self.armed_receipt()
        timeout = subprocess.TimeoutExpired(cmd="queue", timeout=1)
        with mock.patch.dict(os.environ, self.identity_env, clear=True), mock.patch.object(
            transport, "live", return_value=True
        ), mock.patch.object(
            native.subprocess, "run", side_effect=timeout
        ) as run:
            with self.assertRaises(native.NativeError) as caught:
                transport.queue(self.thread_id, "hello room")

        self.assertTrue(caught.exception.submission_ambiguous)
        self.assertEqual(run.call_count, 1)

    def test_queue_experimental_rpc_uses_uuid_correlation_without_argv_text(self):
        text = "private multilingual text: Xin chào"
        observer = FakeObserver(
            [
                {
                    "result": {
                        "queuedSubmission": {
                            "id": "queue-789",
                            "clientUserMessageId": self.client_message_id,
                            "input": [
                                {
                                    "type": "text",
                                    "text": text,
                                    "text_elements": [],
                                }
                            ],
                        }
                    }
                }
            ]
        )
        transport = native.CodexNative(self.root)
        transport._receipt = self.armed_receipt()
        transport._observer = observer
        with mock.patch.dict(os.environ, self.identity_env, clear=True), mock.patch.object(
            transport, "live", return_value=True
        ), mock.patch.object(native.subprocess, "run") as run:
            receipt_id = transport.queue(
                self.thread_id,
                text,
                client_message_id=self.client_message_id,
            )

        self.assertEqual(receipt_id, "queue-789")
        self.assertEqual(observer.initializations, [True])
        self.assertEqual(
            observer.requests,
            [
                (
                    "thread/queue/add",
                    {
                        "threadId": self.thread_id,
                        "input": [
                            {
                                "type": "text",
                                "text": text,
                                "text_elements": [],
                            }
                        ],
                        "clientUserMessageId": self.client_message_id,
                    },
                )
            ],
        )
        run.assert_not_called()

    def test_queue_experimental_accepts_absent_empty_text_elements(self):
        text = "exact response without empty annotation metadata"
        observer = FakeObserver(
            [
                {
                    "result": {
                        "queuedSubmission": {
                            "id": "queue-790",
                            "clientUserMessageId": self.client_message_id,
                            "input": [{"type": "text", "text": text}],
                        }
                    }
                }
            ]
        )
        transport = native.CodexNative(self.root)
        transport._receipt = self.armed_receipt()
        transport._observer = observer
        with mock.patch.dict(os.environ, self.identity_env, clear=True), mock.patch.object(
            transport, "live", return_value=True
        ):
            receipt_id = transport.queue(
                self.thread_id,
                text,
                client_message_id=self.client_message_id,
            )

        self.assertEqual(receipt_id, "queue-790")

    def test_queue_experimental_rejects_nonempty_text_elements(self):
        text = "response with malformed annotation metadata"
        observer = FakeObserver(
            [
                {
                    "result": {
                        "queuedSubmission": {
                            "id": "queue-791",
                            "clientUserMessageId": self.client_message_id,
                            "input": [
                                {
                                    "type": "text",
                                    "text": text,
                                    "text_elements": [{"type": "mention"}],
                                }
                            ],
                        }
                    }
                }
            ]
        )
        transport = native.CodexNative(self.root)
        transport._receipt = self.armed_receipt()
        transport._observer = observer
        with mock.patch.dict(os.environ, self.identity_env, clear=True), mock.patch.object(
            transport, "live", return_value=True
        ):
            with self.assertRaises(native.NativeError) as caught:
                transport.queue(
                    self.thread_id,
                    text,
                    client_message_id=self.client_message_id,
                )

        self.assertTrue(caught.exception.submission_ambiguous)

    def test_experimental_initialize_announces_capability(self):
        observer = native._StdioObserver(self.binary, self.root, self.home)
        with mock.patch.object(observer, "start"), mock.patch.object(
            observer, "request", return_value={"result": {}}
        ) as request, mock.patch.object(observer, "_send") as send:
            observer.initialize(experimental_api=True)

        request.assert_called_once_with(
            "initialize",
            {
                "clientInfo": {
                    "name": "devroom_native_observer",
                    "title": "Dev Room native transport",
                    "version": "1",
                },
                "capabilities": {"experimentalApi": True},
            },
        )
        send.assert_called_once_with({"method": "initialized", "params": {}})

    def test_queue_experimental_correlation_mismatch_is_ambiguous(self):
        observer = FakeObserver(
            [
                {
                    "result": {
                        "queuedSubmission": {
                            "id": "queue-789",
                            "clientUserMessageId": (
                                "44444444-4444-4444-8444-444444444444"
                            ),
                        }
                    }
                }
            ]
        )
        transport = native.CodexNative(self.root)
        transport._receipt = self.armed_receipt()
        transport._observer = observer
        with mock.patch.dict(os.environ, self.identity_env, clear=True), mock.patch.object(
            transport, "live", return_value=True
        ), mock.patch.object(native.subprocess, "run") as run:
            with self.assertRaises(native.NativeError) as caught:
                transport.queue(
                    self.thread_id,
                    "hello room",
                    client_message_id=self.client_message_id,
                )

        self.assertTrue(caught.exception.submission_ambiguous)
        self.assertEqual(len(observer.requests), 1)
        run.assert_not_called()

    def test_queue_experimental_timeout_is_ambiguous_without_fallback(self):
        observer = FakeObserver([])
        observer.request = mock.Mock(
            side_effect=native.NativeError("Official observer timed out")
        )
        transport = native.CodexNative(self.root)
        transport._receipt = self.armed_receipt()
        transport._observer = observer
        with mock.patch.dict(os.environ, self.identity_env, clear=True), mock.patch.object(
            transport, "live", return_value=True
        ), mock.patch.object(native.subprocess, "run") as run:
            with self.assertRaises(native.NativeError) as caught:
                transport.queue(
                    self.thread_id,
                    "hello room",
                    client_message_id=self.client_message_id,
                )

        self.assertTrue(caught.exception.submission_ambiguous)
        self.assertEqual(observer.request.call_count, 1)
        run.assert_not_called()

    def test_queue_rejects_daemon_endpoint_before_invocation(self):
        transport = native.CodexNative(self.root)
        transport._receipt = self.armed_receipt()
        environment = dict(self.identity_env)
        environment["CODEX_DAEMON_SOCKET"] = "/tmp/foreign.sock"
        with mock.patch.dict(os.environ, environment, clear=True), mock.patch.object(
            transport, "live", return_value=True
        ), mock.patch.object(native.subprocess, "run") as run:
            with self.assertRaisesRegex(native.NativeError, "daemon"):
                transport.queue(self.thread_id, "hello room")

        run.assert_not_called()

    def test_queue_rejects_non_uuid_client_message_id_before_invocation(self):
        transport = native.CodexNative(self.root)
        transport._receipt = self.armed_receipt()
        with mock.patch.object(transport, "live", return_value=True):
            with self.assertRaisesRegex(
                native.NativeError, "Client message identity"
            ):
                transport.queue(
                    self.thread_id,
                    "hello room",
                    client_message_id="not-a-uuid",
                )

    def test_version_output_must_match_exactly(self):
        transport = native.CodexNative(self.root)
        exact = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=("codex-cli " + native.PINNED_CODEX_VERSION + "\n").encode(),
            stderr=b"",
        )
        extended = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=(
                "codex-cli "
                + native.PINNED_CODEX_VERSION
                + " unexpected\n"
            ).encode(),
            stderr=b"",
        )
        with mock.patch.dict(os.environ, self.identity_env, clear=True), mock.patch.object(
            native.subprocess, "run", return_value=exact
        ):
            transport._verify_binary_version(str(self.home))
        with mock.patch.dict(os.environ, self.identity_env, clear=True), mock.patch.object(
            native.subprocess, "run", return_value=extended
        ):
            with self.assertRaisesRegex(
                native.NativeError, "does not match"
            ):
                transport._verify_binary_version(str(self.home))

    def test_leaf_symlink_binary_is_rejected(self):
        target = self.root / "other-codex"
        target.write_bytes(b"# other executable\n")
        target.chmod(0o700)
        self.binary.unlink()
        self.binary.symlink_to(target)
        with self.assertRaisesRegex(
            native.NativeError, "binary is unavailable"
        ):
            native.CodexNative(self.root)._validate_binary()

    def test_observer_read_timeout_is_bounded_and_sanitized(self):
        class EmptySelector:
            def select(self, _timeout):
                return []

            def close(self):
                pass

        observer = native._StdioObserver(self.binary, self.root, self.home)
        observer._selector = EmptySelector()
        with mock.patch.object(native, "OBSERVER_TIMEOUT_SECONDS", 0.001):
            with self.assertRaisesRegex(
                native.NativeError, "Official observer timed out"
            ):
                observer._response(1)

    def test_message_decoder_rejects_malformed_and_oversized_messages(self):
        with self.assertRaises(native.NativeError):
            native._decode_jsonl_message(b"{not-json}\n")
        with mock.patch.object(native, "MAX_JSON_LINE_BYTES", 4):
            with self.assertRaisesRegex(native.NativeError, "invalid message"):
                native._decode_jsonl_message(b"12345")

    def test_context_manager_closes_observer(self):
        observer = FakeObserver([])
        with native.CodexNative(self.root) as transport:
            transport._observer = observer
        self.assertTrue(observer.closed)


if __name__ == "__main__":
    unittest.main()
