"""Local process fixtures for the receiver supervisor without Telegram access."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
FIXTURE = """
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
from types import SimpleNamespace

sys.path.insert(0, {scripts!r})
from devroom_boss import BossRegistry
from devroom_events import EventError, _atomic_write_json, _read_json
from devroom_telegram_supervisor import ReceiverSupervisor

source = Path(__file__).resolve()
root = source.parent
directory = root / 'runtime' / 'telegram'
directory.mkdir(parents=True, exist_ok=True)
gateway = SimpleNamespace(root=root, directory=directory, registry=BossRegistry(root))
digest = hashlib.sha256(source.read_bytes()).hexdigest()

def receipt(gateway):
    return _read_json(gateway.directory / 'receiver.json', {{}})

def running(gateway):
    try:
        with gateway.registry.lock('telegram-receiver', nonblocking=True):
            return False
    except EventError:
        return True

def birth(pid):
    result = subprocess.run(['ps', '-p', str(pid), '-o', 'lstart='], text=True, capture_output=True)
    return result.stdout.strip()

def matches(data):
    return bool(data.get('pid') and data.get('birth') and birth(data['pid']) == data['birth'])

class FixtureSupervisor(ReceiverSupervisor):
    poll_interval = 0.04
    startup_timeout = 2
    graceful_timeout = 2
    first_retry = 1 if (root / 'slow-retry').is_file() else 0.3
    maximum_retry = max(first_retry, 0.45)
    failure_limit = 3

def receiver():
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    with gateway.registry.lock('telegram-receiver', nonblocking=True):
        with (root / 'launches').open('a') as handle:
            handle.write(f'{{os.getpid()}}\\n')
        if (root / 'fail').exists():
            return 13
        _atomic_write_json(directory / 'receiver.json', {{
            'pid': os.getpid(), 'birth': birth(os.getpid()), 'source_sha256': digest,
        }})
        stop.wait()
        (root / 'graceful').write_text(str(os.getpid()))
    return 0

command = sys.argv[1]
supervisor = FixtureSupervisor(gateway, source, digest, running, receipt, matches, birth)
try:
    if command == 'run':
        raise SystemExit(receiver())
    if command == 'supervise':
        supervisor.run()
    else:
        with gateway.registry.lock('telegram-control'):
            if command == 'status':
                print(json.dumps(dict(supervisor.status(), receiver_running=running(gateway))))
            elif command == 'stop':
                supervisor.stop()
            else:
                supervisor.start(automatic=command == 'ensure')
except EventError as exc:
    print(str(exc), file=sys.stderr)
    raise SystemExit(2)
"""


class ReceiverSupervisorTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        # Include spaces to verify the script path survives process identity checks.
        self.script = self.root / "receiver fixture.py"
        self.script.write_text(FIXTURE.format(scripts=str(SCRIPTS)))
        self.addCleanup(self.call, "stop")

    def call(self, command, *, expected=0):
        result = subprocess.run([sys.executable, str(self.script), command], cwd=self.root,
                                timeout=10, text=True, capture_output=True)
        self.assertEqual(result.returncode, expected, result.stderr)
        return result.stdout

    def status(self):
        return json.loads(self.call("status"))

    def await_status(self, predicate, timeout=8):
        until = time.monotonic() + timeout
        while time.monotonic() < until:
            status = self.status()
            if predicate(status):
                return status
            time.sleep(0.04)
        self.fail(f"Expected supervisor state; last status was {status}")

    def test_singleton_crash_recovers_and_explicit_stop_persists(self):
        directory = self.root / "runtime" / "telegram"
        directory.mkdir(parents=True)
        database = directory / "fixture.sqlite3"
        with sqlite3.connect(database) as db:
            db.execute("CREATE TABLE gateway (name TEXT, value INTEGER)")
            records = [("pairing", 1), ("offset", 987), ("queued", 2)]
            db.executemany("INSERT INTO gateway VALUES (?, ?)", records)

        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(self.call, ["start", "start"]))
        initial = self.status()
        self.assertEqual(initial["state"], "RUNNING")
        self.assertTrue(initial["verified"])
        first = initial["receiver_pid"]
        os.kill(first, signal.SIGKILL)
        recovered = self.await_status(lambda s: s["state"] == "RUNNING" and s["receiver_pid"] != first)
        self.assertEqual(recovered["pid"], initial["pid"])
        self.assertEqual(recovered["failures"], 1)
        self.assertTrue(recovered["receiver_running"])
        self.assertEqual((self.root / "launches").read_text().splitlines(),
                         [str(first), str(recovered["receiver_pid"])])
        with sqlite3.connect(database) as db:
            self.assertEqual(db.execute("SELECT * FROM gateway").fetchall(), records)

        self.call("stop")
        self.assertEqual((self.root / "graceful").read_text(), str(recovered["receiver_pid"]))
        self.call("ensure")
        stopped = self.status()
        self.assertEqual((stopped["desired"], stopped["state"], stopped["receiver_running"]),
                         ("OFF", "STOPPED", False))
        self.call("start")
        restarted = self.status()
        self.assertEqual(restarted["state"], "RUNNING")
        self.assertNotEqual(restarted["pid"], initial["pid"])

    def test_crash_loop_circuit_requires_explicit_start(self):
        fail = self.root / "fail"
        fail.touch()
        self.call("start", expected=2)
        circuit = self.await_status(lambda s: s["state"] == "CIRCUIT_OPEN" and not s["running"])
        self.assertEqual((circuit["failures"], circuit["last_exit"]), (3, 13))
        attempts = (self.root / "launches").read_text().splitlines()
        self.assertEqual(len(attempts), 3)
        fail.unlink()
        self.call("ensure")
        self.assertEqual((self.root / "launches").read_text().splitlines(), attempts)
        self.call("start")
        self.assertEqual(self.status()["state"], "RUNNING")

    def test_stop_before_any_start_disables_automatic_launch(self):
        self.call("stop")
        self.call("ensure")
        self.assertEqual(self.status()["desired"], "OFF")
        self.assertFalse((self.root / "launches").exists())

    def test_stop_during_backoff_prevents_retry(self):
        (self.root / "slow-retry").touch()
        self.call("start")
        initial = self.status()["receiver_pid"]
        os.kill(initial, signal.SIGKILL)
        waiting = self.await_status(lambda s: s["state"] == "BACKOFF")
        self.call("stop")
        time.sleep(max(0, waiting["retry_at"] - time.time()) + 0.1)
        self.call("ensure")
        self.assertFalse(self.status()["receiver_running"])
        self.assertEqual((self.root / "launches").read_text().splitlines(), [str(initial)])


if __name__ == "__main__":
    unittest.main()
