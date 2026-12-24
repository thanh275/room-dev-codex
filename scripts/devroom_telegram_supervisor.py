"""Keep the room's Telegram receiver alive while explicitly enabled."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time

from devroom_events import EventError, _atomic_write_json, _read_json
from devroom_process_identity import birth_matches


SUPERVISOR_SHA256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
PROCESS_ENV = {"PATH", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TMPDIR",
               "SSL_CERT_FILE", "SSL_CERT_DIR", "TELEGRAM_ATTACHMENT_MAX_BYTES"}


class ReceiverSupervisor:
    poll_interval = 0.2
    startup_timeout = 5
    graceful_timeout = 55
    stable_seconds = 60
    first_retry = 1
    maximum_retry = 16
    failure_limit = 6

    def __init__(self, gateway, source, source_sha256, receiver_running, receiver_receipt,
                 receiver_matches, process_birth):
        self.gateway = gateway
        self.source = Path(source)
        self.source_sha256 = source_sha256
        self.receiver_running = receiver_running
        self.receiver_receipt = receiver_receipt
        self.receiver_matches = receiver_matches
        self.process_birth = process_birth
        self.intent_path = gateway.directory / "supervisor-intent.json"
        self.receipt_path = gateway.directory / "supervisor.json"

    def _desired(self):
        desired = _read_json(self.intent_path, {}).get("enabled")
        if desired is not None and type(desired) is not bool:
            raise EventError("Invalid Telegram supervisor intent")
        return desired

    def _set_desired(self, enabled):
        with self.gateway.registry.lock("telegram-supervisor-intent"):
            _atomic_write_json(self.intent_path, {"enabled": enabled})

    def _running(self):
        try:
            with self.gateway.registry.lock("telegram-supervisor", nonblocking=True):
                return False
        except EventError:
            return True

    def _matches(self, receipt):
        pid, birth = receipt.get("pid"), receipt.get("birth")
        if type(pid) is not int or pid <= 0 or not birth_matches(birth, self.process_birth(pid)):
            return False
        result = subprocess.run(["ps", "-ww", "-p", str(pid), "-o", "command="], text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5)
        return result.returncode == 0 and result.stdout.strip().endswith(f"{self.source} supervise")

    def status(self):
        desired = self._desired()
        running = self._running()
        receipt = _read_json(self.receipt_path, {})
        verified = running and self._matches(receipt)
        state = receipt.get("state")
        if running and not verified:
            state = "UNVERIFIED"
        elif not running and desired is False and state != "STOP_TIMEOUT":
            state = "STOPPED"
        elif not running and state not in {"CIRCUIT_OPEN", "NEEDS_RESTART", "STOP_TIMEOUT"}:
            state = "SUPERVISOR_LOST" if desired else "STOPPED"
        return dict(receipt, desired={None: "UNSET", True: "ON", False: "OFF"}[desired],
                    running=running, verified=verified, state=state)

    def _spawn(self, command, *, detach=False):
        environment = {name: os.environ[name] for name in PROCESS_ENV if name in os.environ}
        return subprocess.Popen([sys.executable, str(self.source), command], cwd=self.gateway.root,
                                env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, start_new_session=detach)

    def _exact_receiver(self, *, pid=None):
        receipt = self.receiver_receipt(self.gateway)
        if (pid is not None and receipt.get("pid") != pid
                or receipt.get("source_sha256") != self.source_sha256
                or not self.receiver_matches(receipt)):
            return None
        return receipt

    def start(self, *, automatic=False):
        """Called while the controller holds the room's Telegram control lock."""
        status = self.status()
        requires_restart = {"CIRCUIT_OPEN", "NEEDS_RESTART", "STOP_TIMEOUT"}
        if automatic and (status["desired"] == "OFF" or status["state"] in requires_restart):
            return
        if status["running"]:
            if (not status["verified"] or status.get("source_sha256") != self.source_sha256
                    or status.get("supervisor_sha256") != SUPERVISOR_SHA256):
                raise EventError("The Telegram supervisor needs an exact STOP before START")
            if status["desired"] == "OFF":
                raise EventError("Wait for the previous Telegram STOP to finish")
            return
        if self.receiver_running(self.gateway) and self._exact_receiver() is None:
            raise EventError("The running receiver needs an exact STOP before START")
        previous_desired = self._desired()
        self._set_desired(True)
        try:
            child = self._spawn("supervise", detach=True)
        except OSError:
            self._set_desired(previous_desired)
            raise
        deadline = time.monotonic() + self.startup_timeout + 2
        while time.monotonic() < deadline and child.poll() is None:
            state = self.status()
            if state.get("pid") == child.pid and state["verified"] and state["state"] == "RUNNING":
                return
            time.sleep(self.poll_interval)
        state = self.status()["state"]
        if state in {"BACKOFF", *requires_restart}:
            raise EventError(f"Telegram receiver not ready after START ({state})")
        raise EventError("Telegram receiver did not publish an exact supervised startup receipt")

    def stop(self):
        """Persist OFF before the controller stops a legacy or orphan receiver."""
        self._set_desired(False)
        deadline = time.monotonic() + self.graceful_timeout + 2
        while self._running():
            if time.monotonic() >= deadline:
                raise EventError("Telegram supervisor did not stop within the graceful timeout")
            time.sleep(self.poll_interval)

    def run(self):
        quit_requested = threading.Event()
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, lambda *_: quit_requested.set())

        def enabled():
            return not quit_requested.is_set() and self._desired() is True

        with self.gateway.registry.lock("telegram-supervisor", nonblocking=True):
            birth = self.process_birth(os.getpid())
            if not birth or not enabled():
                raise EventError("Start the Telegram supervisor with the room controller")
            receipt = {"pid": os.getpid(), "birth": birth, "source_sha256": self.source_sha256,
                       "supervisor_sha256": SUPERVISOR_SHA256}

            def publish(state, **details):
                _atomic_write_json(self.receipt_path, dict(receipt, state=state, **details))

            child = None
            failures = 0
            try:
                while enabled():
                    if (hashlib.sha256(self.source.read_bytes()).hexdigest() != self.source_sha256
                            or hashlib.sha256(Path(__file__).read_bytes()).hexdigest() != SUPERVISOR_SHA256):
                        publish("NEEDS_RESTART")
                        return
                    publish("STARTING", failures=failures)
                    startup = time.monotonic()
                    if self.receiver_running(self.gateway):
                        receiver = self._exact_receiver()
                        if receiver is None:
                            publish("NEEDS_RESTART")
                            return
                    else:
                        with self.gateway.registry.lock("telegram-supervisor-intent"):
                            if not enabled():
                                break
                            try:
                                child = self._spawn("run")
                            except OSError:
                                child = None
                        receiver = None
                        if child is not None:
                            receiver = self._await_receiver(child, startup, enabled, quit_requested)
                    if receiver is not None:
                        publish("RUNNING", failures=failures, receiver_pid=receiver["pid"])
                        ready = time.monotonic()
                        while enabled() and self._receiver_alive(receiver, child):
                            quit_requested.wait(self.poll_interval)
                        if time.monotonic() - ready >= self.stable_seconds:
                            failures = 0
                    if not enabled():
                        break
                    previous, child = child, None
                    try:
                        last_exit = self._terminate(previous)
                    except EventError:
                        publish("STOP_TIMEOUT", receiver_pid=previous.pid)
                        raise
                    failures += 1
                    if failures >= self.failure_limit:
                        publish("CIRCUIT_OPEN", failures=failures, last_exit=last_exit)
                        return
                    delay = min(self.maximum_retry, self.first_retry * 2 ** (failures - 1))
                    publish("BACKOFF", failures=failures, last_exit=last_exit, retry_at=time.time() + delay)
                    retry = time.monotonic() + delay
                    while enabled() and time.monotonic() < retry:
                        quit_requested.wait(min(self.poll_interval, max(0, retry - time.monotonic())))
                publish("STOPPING")
            finally:
                if child is not None:
                    try:
                        self._terminate(child)
                    except EventError:
                        publish("STOP_TIMEOUT", receiver_pid=child.pid)
                        raise
            publish("STOPPED")

    def _await_receiver(self, child, startup, enabled, quit_requested):
        while child.poll() is None and enabled() and time.monotonic() < startup + self.startup_timeout:
            if self.receiver_running(self.gateway):
                receipt = self._exact_receiver(pid=child.pid)
                if receipt is not None:
                    return receipt
            quit_requested.wait(self.poll_interval)
        return None

    def _receiver_alive(self, receiver, child):
        if child is not None:
            return child.poll() is None
        current = self.receiver_receipt(self.gateway)
        return (current.get("pid") == receiver["pid"] and birth_matches(receiver["birth"], current.get("birth"))
                and self.receiver_running(self.gateway))

    def _terminate(self, child):
        if child is None:
            return None
        if child.poll() is None:
            child.terminate()
        try:
            return child.wait(timeout=self.graceful_timeout)
        except subprocess.TimeoutExpired:
            raise EventError("Telegram receiver did not stop within the graceful timeout") from None
