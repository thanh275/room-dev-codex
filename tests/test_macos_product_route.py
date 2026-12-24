from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile


ROOT = Path(__file__).resolve().parents[1]
if (ROOT / "scripts" / "devroom_vm_macos_product.py").is_file():
    sys.path.insert(0, str(ROOT / "scripts"))

import devroom_vm_macos_product as product
try:
    import devroom_vm_product as generic_product
except ModuleNotFoundError:
    generic_product = None


def completed(argv, code=0, stdout=b"", stderr=b""):
    return subprocess.CompletedProcess(argv, code, stdout, stderr)


def _sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                return digest.hexdigest()
            digest.update(chunk)


def add_regular(archive, name, payload=b"x"):
    archive.writestr(name, payload)


def add_symlink(archive, name, target):
    info = zipfile.ZipInfo(name)
    info.create_system = 3
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    archive.writestr(info, target)


class Fixture:
    def __init__(self, root):
        self.root = Path(root)
        self.runtime = self.root / "runtime.zip"
        self.assets = self.root / "assets.zip"
        self.manifest = self.root / "manifest.json"
        self.mock = self.root / "mock.py"
        self.wrapper = self.root / "package.json"
        self.create_runtime(14)
        self.create_assets()
        self.wrapper.write_text(json.dumps({
            "name": "demo-desktop-r4d-dev-smoke",
            "version": "1.0.0",
            "private": True,
            "main": "dist-electron/main.js",
            "exampleR4DDev": {
                "enabled": True,
                "apiOrigin": "http://127.0.0.1:3001/api",
                "loginPath": "/example-local/login",
                "desktopServerPort": 0,
                "productionProvidersEnabled": False,
            },
        }), encoding="utf-8")
        self.mock.write_text(
            "import http.server\n"
            'class ApiMockHandler(http.server.BaseHTTPRequestHandler):\n'
            "    def _handle(self):\n"
            '        self.wfile.write(b\'{"ok": True}\')\n'
            "    do_GET = _handle\n"
            "def main():\n"
            '    with http.server.ThreadingHTTPServer(("127.0.0.1", 3001), ApiMockHandler) as server:\n'
            "        server.serve_forever()\n",
            encoding="utf-8",
        )
        self.write_manifest()
        self.pins = {
            name: product.Pin(path.stat().st_size, hashlib.sha256(path.read_bytes()).hexdigest())
            for name, path in self.paths().items()
        }

    def paths(self):
        return {
            "runnable_manifest": self.manifest,
            "mock": self.mock,
            "package_wrapper": self.wrapper,
            "assets_zip": self.assets,
            "runtime_zip": self.runtime,
        }

    def create_runtime(self, link_count):
        with zipfile.ZipFile(self.runtime, "w") as archive:
            add_regular(archive, "Electron.app/Contents/MacOS/Electron", b"electron")
            add_regular(archive, "Electron.app/Contents/Resources/icudtl.dat")
            add_regular(archive, "Electron.app/Contents/Frameworks/base")
            for index in range(link_count):
                add_symlink(
                    archive,
                    f"Electron.app/Contents/Frameworks/Test.framework/link-{index:02d}",
                    "Versions/Current/link",
                )

    def create_assets(self, prefix="payload"):
        with zipfile.ZipFile(self.assets, "w") as archive:
            add_regular(archive, f"{prefix}/dist/index.html", b"<div id=root></div>")
            add_regular(archive, f"{prefix}/dist-electron/main.js", b"main")
            add_regular(archive, f"{prefix}/dist-electron/preload.js", b"preload")
            add_regular(archive, f"{prefix}/dist-electron/package.json", b'{"type":"commonjs"}')

    def write_manifest(self, **overrides):
        value = {
            "schema_version": 1,
            "project_id": "sample-app-000000000002",
            "revision": product.REVISION,
            "ack": "APPROVED_RUNNABLE_INPUTS_ONLY",
            "case_r4d_macos": {
                "mock": {
                    "bytes": self.pins["mock"].bytes if hasattr(self, "pins") else self.mock.stat().st_size,
                    "sha256": (
                        self.pins["mock"].sha256
                        if hasattr(self, "pins")
                        else hashlib.sha256(self.mock.read_bytes()).hexdigest()
                    ),
                    "bind_host": "127.0.0.1",
                    "bind_port": 3001,
                    "backend_api_origin": "http://127.0.0.1:3001/api",
                    "scope": (
                        "Canned JSON only. Use synthetic fixture inputs, "
                        "no authenticated login assertion."
                    ),
                },
                "inputs": {
                    "unsigned_assets": {
                        "bytes": self.assets.stat().st_size,
                        "sha256": hashlib.sha256(self.assets.read_bytes()).hexdigest(),
                    },
                    "stock_electron_43_2_0": {
                        "bytes": self.runtime.stat().st_size,
                        "sha256": hashlib.sha256(self.runtime.read_bytes()).hexdigest(),
                    },
                    "stock_executable": "Electron.app/Contents/MacOS/Electron",
                    "task_local_resources_app_package_wrapper": {
                        "bytes": self.wrapper.stat().st_size,
                        "sha256": hashlib.sha256(self.wrapper.read_bytes()).hexdigest(),
                    },
                },
                "assembly": {
                    "product_assets_under": "Electron.app/Contents/Resources/app/",
                    "required_asset_subpaths": ["dist", "dist-electron"],
                    "entrypoint": "dist-electron/main.js",
                    "preload": "dist-electron/preload.js",
                },
                "launch_contract": {
                    "env": {
                        "ELECTRON_USER_DATA_DIR": "<task-owned-fresh-profile>",
                        "ELECTRON_DESKTOP_SERVER_PORT": "0",
                    },
                    "leave_unset": ["DESKTOP_API_TARGET", "ELECTRON_RENDERER_URL"],
                    "runtime_flags": [
                        "--disable-background-networking",
                        "--disable-component-update",
                        "--disable-breakpad",
                        "--no-first-run",
                    ],
                    "provider_scope": (
                        "productionProvidersEnabled=false in the verified wrapper; "
                        "enforce loopback isolation"
                    ),
                },
                "oracle": {
                    "route": "/example-local/login",
                    "http_status": 200,
                    "dom_root_id": "root",
                    "accepted_run_status": "UI_ONLY_CASE_APPROVED",
                    "synthetic_authentication_outcome": "NOT_CLAIMED",
                },
            },
        }
        value["case_r4d_macos"].update(overrides)
        self.manifest.write_text(json.dumps(value), encoding="utf-8")


def controller():
    return {
        "task_id": "MAC-PRODUCT",
        "project_id": "room-test",
        "attempt": 1,
        "runner": product.RUNNER_UUID,
        "lab_environment": product.LAB_ENVIRONMENT,
        "reservation_id": "lease-product-1",
        "resource_claims": {
            f"lab:environment:{product.LAB_ENVIRONMENT}": "EXCLUSIVE",
        },
        "vm_started_by_task": True,
        "secondary_enabled": True,
    }


def attached_controller():
    value = controller()
    value.update(
        {
            "vm_started_by_task": False,
            "execution_mode": product.ATTACHED_R4D_MODE,
        }
    )
    return value


def packet(expired=False, pins=None):
    expires = datetime.now(timezone.utc) + timedelta(minutes=15)
    if expired:
        expires = datetime.now(timezone.utc) - timedelta(seconds=1)
    pins = pins or product.INPUT_PINS
    return {
        "task_id": "MAC-PRODUCT",
        "project_id": "room-test",
        "attempt": 1,
        "role": "qa",
        "provider": "deepseek",
        "lab": {"runner": product.RUNNER_UUID},
        "vm_job": {
            "protocol": product.PROTOCOL,
            "recipe": product.RECIPE,
            "expires_at": expires.isoformat(),
            "outputs": ["product-summary.json", "capture.png"],
            "secondary_enabled": True,
            "pinned_inputs": [
                {
                    "name": name,
                    "path": product.PIN_PATHS[name],
                    "bytes": pins[name].bytes,
                    "sha256": pins[name].sha256,
                }
                for name in product.INPUT_NAMES
            ],
        },
    }


def passing_summary():
    return {
        "case_id": product.CASE_ID,
        "status": "READY",
        "error_code": None,
        "startup_complete": True,
        "renderer_did_finish_load": True,
        "login_route_http_status": 200,
        "login_root_present": True,
        "login_route_loaded": True,
        "product_pid": 4321,
        "product_start_fingerprint": "e" * 64,
        "window_id": 77,
        "window_visible": True,
        "window_visibility": {
            "schema_version": 1,
            "source": product.CUA_WINDOW_VISIBILITY_SOURCE,
            "status": "YES",
            "reason": "CUA_BOOLEAN_POSITIVE",
            "pid": 4321,
            "window_id": 77,
            "pid_match": True,
            "window_match": True,
            "on_screen": True,
        },
        "interactive_ui": True,
        "accessibility_status": "PASS",
        "accessibility_readiness": {
            "schema_version": 1,
            "source": "cua_get_window_state_elements_readiness_v1",
            "status": "PASS",
            "reason": "ACCESSIBILITY_ELEMENTS_READY",
            "pid": 4321,
            "window_id": 77,
            "pid_match": True,
            "window_match": True,
            "attempts": 1,
            "element_count": 2,
        },
        "synthetic_authentication_outcome": "NOT_CLAIMED",
        "authenticated_login": False,
        "capture": {
            "status": "PASS",
            "bytes": 4,
            "sha256": "a" * 64,
        },
        "cleanup": "PASS",
        "permissions": {
            "accessibility": True,
            "screen_recording": True,
            "prompted": False,
        },
        "privacy": {
            "payload_logs_exported": False,
            "credentials_used": False,
            "external_services_used": False,
        },
    }


def approved_mock_health_payload(**overrides):
    value = {
        "ok": True,
        "service": product.MOCK_HEALTH_SERVICE,
        "path": product.MOCK_HEALTH_PATH,
        "method": product.MOCK_HEALTH_METHOD,
    }
    value.update(overrides)
    return value


def mock_health_stdout(payload=None):
    return json.dumps(payload or approved_mock_health_payload()).encode("utf-8") + (
        b"\nPDX_MOCK_HTTP=200"
    )


class FakeTransport:
    def __init__(self, failure=None):
        self.failure = failure
        self.capabilities = {
            "host-key": "PASS",
            "host-only": "PASS",
            "ssh": "PASS",
            "guest-uid": 501,
            "logged-in-uid": "PASS",
        }
        self.actions = []
        self.guest_cleanup = "PASS"
        self.shutdown_request = "requested"
        self.cleanup_receipt = {
            "status": "PASS",
            "workspace_preserved": False,
            "process_scan": "PROVEN_ABSENT",
        }
        self.cleaned = 0
        self.closed = False
        self.prepared = False
        self.connection_ready = False
        self.readiness_receipt = {
            "outcome": "NOT_STARTED",
            "attempts": 0,
            "stderr_classes": [],
        }
        self.workspace_creation_attempted = False
        self.workspace_created = False

    def connect(self):
        if self.failure == "connect":
            self.workspace_creation_attempted = True
            self.actions.append(
                {
                    "case": "workspace-create",
                    "phase": "workspace",
                    "exit": 255,
                    "classification": "TRANSIENT_CONNECTION",
                    "stderr_classes": ["CONNECTION_RESET"],
                }
            )
            raise product.ProductRouteError("GUEST_WORKSPACE_OWNERSHIP_UNPROVEN")
        self.connection_ready = True
        self.workspace_creation_attempted = True
        self.workspace_created = True
        self.readiness_receipt = {
            "outcome": "PASS",
            "attempts": 1,
            "stderr_classes": [],
        }
        return self

    def prepare(self, paths):
        self.prepared = True
        return {
            "stock-runtime": "PASS",
            "framework-links": 14,
            "product-assets": "PASS",
            "package-wrapper": "PASS",
        }

    def start_mock(self):
        if self.failure == "mock":
            raise product.ProductRouteError("MOCK_PORT_3001_OCCUPIED")
        return {"pid": 100, "bind": "127.0.0.1:3001", "health": "PASS"}

    def run_profile(self, index):
        if self.failure == "profile":
            return {
                "profile": "primary" if index == 1 else "secondary",
                "case_id": product.CASE_ID,
                "status": "BLOCKED",
                "passed": False,
                "error": "UI_GATE_BLOCKED_SCREEN_RECORDING",
                "summary": {
                    **passing_summary(),
                    "capture": {"status": "BLOCKED_SCREEN_RECORDING"},
                },
                "capture": None,
                "summary_record": {"bytes": 10, "sha256": "b" * 64},
                "permissions": {},
                "privacy": {
                    "payload_logs_exported": False,
                    "credentials_used": False,
                    "external_services_used": False,
                },
            }
        return {
            "profile": "primary" if index == 1 else "secondary",
            "case_id": product.CASE_ID,
            "status": "READY",
            "passed": True,
            "error": None,
            "summary": passing_summary(),
            "capture": {"bytes": 4, "sha256": "a" * 64},
            "summary_record": {"bytes": 10, "sha256": "b" * 64},
            "permissions": {"accessibility": True, "screen_recording": True, "prompted": False},
            "product_process": {"pid": 4321, "start_fingerprint": "e" * 64},
            "privacy": {
                "payload_logs_exported": False,
                "credentials_used": False,
                "external_services_used": False,
            },
        }

    def cleanup(self):
        self.cleaned += 1
        if self.failure == "connect":
            self.guest_cleanup = "PENDING"
            self.cleanup_receipt = {
                "status": "PENDING",
                "workspace_preserved": True,
                "workspace_attempted": True,
                "workspace_created": False,
                "workspace_state": "UNKNOWN",
                "reason": "WORKSPACE_STATE_UNPROVEN",
            }
            return "PENDING"
        return "PASS"

    def close(self):
        self.closed = True


class MacOSProductRouteTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.fixture = Fixture(self.root)
        self.pin_patch = patch.object(product, "INPUT_PINS", self.fixture.pins)
        self.pin_patch.start()
        self.addCleanup(self.pin_patch.stop)

    def context(self, fake=None):
        return {
            "packet": packet(),
            "uuid": product.RUNNER_UUID,
            "task_dir": self.root,
            "room_root": self.root,
            "lab_environment": product.LAB_ENVIRONMENT,
            "attempt_dir": self.root,
            "inputs": self.fixture.paths(),
            "run_utm": lambda *args, **_kwargs: completed(
                ["utmctl", *args],
                stdout=b"started\n",
            ),
            "controller_context": controller(),
        }

    def test_exact_inputs_manifest_wrapper_mock_and_archives(self):
        records, case = product.inspect_inputs(self.context())
        self.assertEqual(set(records), set(product.INPUT_NAMES))
        self.assertEqual(len(case["framework_links"]), 14)
        self.assertEqual(case["asset_prefix"], "payload")
        self.assertEqual(case["runtime_root"], "Electron.app")

    def test_dedicated_recipe_is_not_the_generic_product_runner(self):
        self.assertEqual(product.RECIPE, "macos-electron-r4d-ui-v1")
        if generic_product is not None:
            self.assertNotIn(product.RECIPE, generic_product.PRODUCT_RECIPE_IDS)
            self.assertNotIn("capability_contract", product._empty_result())
            contract = generic_product.query_product_capability({
                "vm_job": {"recipe": product.RECIPE},
            })
            self.assertEqual(contract["recipe"]["platform"], "macos")
            self.assertEqual(contract["recipe"]["framework"], "electron")
            self.assertEqual(
                contract["constraints"]["gui-session"],
                "logged-in-lab-desktop",
            )
            self.assertEqual(contract["capabilities"]["startup"], "EXACT_CASE_ONLY")
            self.assertEqual(contract["capabilities"]["renderer"], "EXACT_CASE_ONLY")
            self.assertEqual(contract["capabilities"]["gui-input"], "NOT_CLAIMED")
            self.assertEqual(
                contract["capabilities"]["synthetic-login"],
                "NOT_CLAIMED",
            )
            self.assertEqual(contract["capabilities"]["e2e"], "NOT_CLAIMED")

    def connect_transport(self, handler, run_utm=None):
        identity = self.root / product.macos.IDENTITY_RELATIVE
        identity.parent.mkdir(parents=True, exist_ok=True)
        identity.write_bytes(b"test-only identity marker")
        identity.chmod(0o600)
        context = self.context()
        if run_utm is not None:
            context["run_utm"] = run_utm
        transport = product.GuestTransport(
            context,
            {"paths": self.fixture.paths()},
            {},
            run_argv=handler,
        )
        self.addCleanup(transport.close)
        return transport

    def connect_with_handler(self, handler, run_utm=None):
        transport = self.connect_transport(handler, run_utm=run_utm)
        with patch.object(product.macos, "_private_ipv4", return_value="192.0.2.1"), patch.object(
            product.macos, "_pinned_host_key", return_value=b"192.0.2.1 ssh-ed25519 pinned\n"
        ), patch.object(product.macos, "_remote_uid", return_value=501), patch.object(
            product.time, "sleep"
        ):
            transport.connect()
        return transport

    def test_connect_settles_and_rechecks_power_address_and_pin_before_auth(self):
        events = []

        def run_utm(*args, **_kwargs):
            events.append(("power", *args))
            return completed(["utmctl", *args], stdout=b"started\n")

        def private_ipv4(*_args, **_kwargs):
            events.append(("address",))
            return "192.0.2.1"

        pinned_key = b"192.0.2.1 ssh-ed25519 pinned\n"

        def host_key(*_args, **_kwargs):
            events.append(("pin",))
            return pinned_key

        def handler(argv, **_kwargs):
            script = argv[-1]
            if script == "/usr/bin/sw_vers -productVersion":
                events.append(("auth",))
                return completed(argv, 0, b"26.6.2\n")
            if script == "/usr/bin/uname -m":
                return completed(argv, 0, b"arm64\n")
            if script == "/usr/bin/id -un":
                return completed(argv, 0, b"roomuser\n")
            if script == "/usr/bin/stat -f %u /dev/console":
                return completed(argv, 0, b"501\n")
            if "PDX_WORKSPACE_OWNED" in script:
                return completed(argv, 0, b"PDX_WORKSPACE_OWNED\n")
            return completed(argv, 0)

        transport = self.connect_transport(handler, run_utm=run_utm)
        with patch.object(product.macos, "_private_ipv4", side_effect=private_ipv4), patch.object(
            product.macos, "_pinned_host_key", side_effect=host_key
        ), patch.object(product.macos, "_remote_uid", return_value=501), patch.object(
            product.time, "sleep", side_effect=lambda seconds: events.append(("settle", seconds))
        ):
            transport.connect()

        first_auth = events.index(("auth",))
        before_auth = events[:first_auth]
        self.assertIn(("address",), before_auth)
        self.assertIn(("pin",), before_auth)
        settle = [event for event in before_auth if event[0] == "settle"]
        self.assertEqual(len(settle), 1)
        self.assertGreater(settle[0][1], 0)
        self.assertLessEqual(settle[0][1], product.COLD_PROFILE_SETTLE_SECONDS)
        power_before_auth = [
            event for event in before_auth if event[0] == "power"
        ]
        self.assertTrue(power_before_auth)
        self.assertEqual(power_before_auth[-1][1], "status")
        self.assertEqual(power_before_auth[-1][2], product.RUNNER_UUID)
        self.assertGreaterEqual(before_auth.count(("address",)), 2)
        self.assertGreaterEqual(before_auth.count(("pin",)), 2)
        self.assertEqual(transport.readiness_receipt["outcome"], "PASS")
        self.assertEqual(transport.readiness_receipt["classification"], "OK")
        self.assertTrue(transport.readiness_receipt["host_key_stable"])
        self.assertEqual(transport.readiness_receipt["host_only_address"], "PASS")
        self.assertEqual(
            transport.readiness_receipt["phase_order"],
            [
                "power",
                "host-only-address",
                "pinned-host-key",
                "cold-profile-settle",
                "pin-stability-recheck",
                "ssh-auth",
            ],
        )
        self.assertIn("auth_start_elapsed_ms", transport.readiness_receipt)
        self.assertIn("elapsed_ms", transport.readiness_receipt)

    def test_connect_refuses_changed_pin_before_any_auth(self):
        auth_calls = 0
        keys = iter(
            [
                b"192.0.2.1 ssh-ed25519 initial\n",
                b"192.0.2.1 ssh-ed25519 changed\n",
            ]
        )

        def handler(argv, **_kwargs):
            nonlocal auth_calls
            auth_calls += 1
            return completed(argv, 0)

        transport = self.connect_transport(handler)
        with patch.object(
            product.macos, "_private_ipv4", return_value="192.0.2.1"
        ), patch.object(
            product.macos, "_pinned_host_key", side_effect=lambda *_args: next(keys)
        ), patch.object(product.time, "sleep"):
            with self.assertRaisesRegex(product.ProductRouteError, "HOST_KEY_PIN_UNSTABLE"):
                transport.connect()
        self.assertEqual(auth_calls, 0)
        self.assertFalse(transport.readiness_receipt["host_key_stable"])

    def test_connect_requires_task_started_power_before_any_auth(self):
        auth_calls = 0

        def run_utm(*args, **_kwargs):
            return completed(["utmctl", *args], stdout=b"starting\n")

        def handler(argv, **_kwargs):
            nonlocal auth_calls
            auth_calls += 1
            return completed(argv, 0)

        transport = self.connect_transport(handler, run_utm=run_utm)
        with patch.object(
            product.macos, "_private_ipv4", return_value="192.0.2.1"
        ), patch.object(
            product.macos,
            "_pinned_host_key",
            return_value=b"192.0.2.1 ssh-ed25519 pinned\n",
        ), patch.object(product.time, "sleep"):
            with self.assertRaisesRegex(product.ProductRouteError, "VM_POWER_NOT_READY"):
                transport.connect()
        self.assertEqual(auth_calls, 0)
        self.assertEqual(transport.readiness_receipt["power"], "STARTING")
        self.assertEqual(
            transport.readiness_receipt["classification"],
            "VM_POWER_NOT_READY",
        )

    def test_connect_requires_controller_scope_for_task_started_vm(self):
        auth_calls = 0

        def handler(argv, **_kwargs):
            nonlocal auth_calls
            auth_calls += 1
            return completed(argv, 0)

        transport = self.connect_transport(handler)
        transport.controller = {**transport.controller, "vm_started_by_task": False}
        with self.assertRaisesRegex(product.ProductRouteError, "TASK_STARTED_VM_REQUIRED"):
            transport.connect()
        self.assertEqual(auth_calls, 0)

    def test_attach_requires_explicit_controller_mode(self):
        transport = self.connect_transport(
            lambda argv, **_kwargs: completed(argv, 0)
        )
        transport.controller = {
            **transport.controller,
            "vm_started_by_task": False,
            "execution_mode": "not-attached-r4d",
        }
        with self.assertRaisesRegex(
            product.ProductRouteError,
            "ATTACHED_R4D_MODE_INVALID",
        ):
            transport.connect()

    def test_attach_connect_requires_started_power_without_cold_settle(self):
        identity = self.root / product.macos.IDENTITY_RELATIVE
        identity.parent.mkdir(parents=True, exist_ok=True)
        identity.write_bytes(b"test-only identity marker")
        identity.chmod(0o600)
        context = self.context()
        context["controller_context"] = attached_controller()
        power_calls = []

        def run_utm(*args, **_kwargs):
            power_calls.append(args)
            return completed(["utmctl", *args], stdout=b"started\n")

        context["run_utm"] = run_utm

        def handler(argv, **_kwargs):
            script = argv[-1]
            if script == "/usr/bin/sw_vers -productVersion":
                return completed(argv, 0, b"26.6.2\n")
            if script == "/usr/bin/uname -m":
                return completed(argv, 0, b"arm64\n")
            if script == "/usr/bin/id -un":
                return completed(argv, 0, b"roomuser\n")
            if script == "/usr/bin/stat -f %u /dev/console":
                return completed(argv, 0, b"501\n")
            if "PDX_WORKSPACE_OWNED" in script:
                return completed(argv, 0, b"PDX_WORKSPACE_OWNED\n")
            return completed(argv, 0)

        transport = product.GuestTransport(
            context,
            {"paths": self.fixture.paths()},
            {},
            run_argv=handler,
        )
        self.addCleanup(transport.close)
        sleeps = []
        with patch.object(
            product.macos,
            "_private_ipv4",
            return_value="192.0.2.1",
        ), patch.object(
            product.macos,
            "_pinned_host_key",
            return_value=b"192.0.2.1 ssh-ed25519 pinned\n",
        ), patch.object(product.macos, "_remote_uid", return_value=501), patch.object(
            product.time,
            "sleep",
            side_effect=sleeps.append,
        ):
            transport.connect()
        self.assertEqual(sleeps, [])
        self.assertEqual(
            transport.readiness_receipt["policy"],
            product.ATTACHED_R4D_READINESS_POLICY,
        )
        self.assertNotIn(
            "cold-profile-settle",
            transport.readiness_receipt["phase_order"],
        )
        self.assertTrue(power_calls)
        self.assertTrue(all(call[0] == "status" for call in power_calls))
        self.assertEqual(
            transport.request_task_owned_shutdown(),
            "NOT_APPLICABLE",
        )

    def test_connect_retries_transient_readiness_and_keeps_receipts_sanitized(self):
        login_calls = 0

        def handler(argv, **_kwargs):
            nonlocal login_calls
            script = argv[-1]
            if script == "/usr/bin/sw_vers -productVersion":
                login_calls += 1
                if login_calls == 1:
                    return completed(
                        argv,
                        255,
                        stderr=b"ssh: connect to host 192.0.2.1 port 22: Connection refused\nsecret-value\n",
                    )
                return completed(argv, 0, b"26.6.2\n")
            if script == "/usr/bin/uname -m":
                return completed(argv, 0, b"arm64\n")
            if script == "/usr/bin/id -un":
                return completed(argv, 0, b"roomuser\n")
            if script == "/usr/bin/stat -f %u /dev/console":
                return completed(argv, 0, b"501\n")
            if "/bin/mkdir -m 700" in script:
                return completed(argv, 0)
            if "PDX_WORKSPACE_OWNED" in script:
                return completed(argv, 0, b"PDX_WORKSPACE_OWNED\n")
            return completed(argv, 0)

        transport = self.connect_with_handler(handler)
        self.assertEqual(login_calls, 2)
        self.assertTrue(transport.connection_ready)
        self.assertTrue(transport.workspace_created)
        self.assertEqual(transport.readiness_receipt["outcome"], "PASS")
        self.assertEqual(transport.readiness_receipt["attempts"], 2)
        self.assertEqual(
            transport.readiness_receipt["stderr_classes"],
            ["CONNECTION_REFUSED"],
        )
        failed = [
            action
            for action in transport.actions
            if action["case"] == "ssh-login-readiness-1"
        ]
        self.assertEqual(failed[0]["classification"], "TRANSIENT_CONNECTION")
        self.assertNotIn("secret-value", json.dumps(transport.actions))

    def test_connect_stops_immediately_on_explicit_authentication_denial(self):
        login_calls = 0

        def handler(argv, **_kwargs):
            nonlocal login_calls
            login_calls += 1
            return completed(
                argv,
                255,
                stderr=b"roomuser@192.0.2.1: Permission denied (publickey).\n",
            )

        transport = self.connect_transport(handler)
        with patch.object(
            product.macos, "_private_ipv4", return_value="192.0.2.1"
        ), patch.object(
            product.macos,
            "_pinned_host_key",
            return_value=b"192.0.2.1 ssh-ed25519 pinned\n",
        ), patch.object(product.time, "sleep"):
            with self.assertRaisesRegex(product.ProductRouteError, "SSH_AUTHENTICATION_DENIED"):
                transport.connect()
        self.assertEqual(login_calls, 1)
        self.assertEqual(transport.readiness_receipt["attempts"], 1)
        self.assertEqual(
            transport.readiness_receipt["classification"],
            "AUTHENTICATION_DENIED",
        )
        self.assertFalse(transport.workspace_creation_attempted)

    def test_connect_does_not_relabel_remote_command_exit_as_authentication(self):
        def handler(argv, **_kwargs):
            return completed(argv, 1, stderr=b"sw_vers: operation not permitted\n")

        with self.assertRaisesRegex(
            product.ProductRouteError,
            "SSH_VERSION_PROBE_COMMAND_FAILED",
        ):
            self.connect_with_handler(handler)

    def test_failed_workspace_creation_tracks_attempt_and_cleanup_proves_absence(self):
        workspace_create_calls = 0
        rm_calls = 0

        def handler(argv, **_kwargs):
            nonlocal rm_calls, workspace_create_calls
            script = argv[-1]
            if script == "/usr/bin/sw_vers -productVersion":
                return completed(argv, 0, b"26.6.2\n")
            if script == "/usr/bin/uname -m":
                return completed(argv, 0, b"arm64\n")
            if script == "/usr/bin/id -un":
                return completed(argv, 0, b"roomuser\n")
            if script == "/usr/bin/stat -f %u /dev/console":
                return completed(argv, 0, b"501\n")
            if "/bin/mkdir -m 700" in script:
                workspace_create_calls += 1
                return completed(argv, 255, stderr=b"Connection reset by peer\n")
            if "PDX_WORKSPACE_ABSENT" in script:
                return completed(argv, 0, b"PDX_WORKSPACE_ABSENT\n")
            if "/bin/rm -rf" in script:
                rm_calls += 1
                return completed(argv, 0)
            if "/usr/bin/sudo -n /sbin/shutdown" in script:
                return completed(argv, 0)
            return completed(argv, 0)

        transport = self.connect_transport(handler)
        with patch.object(product.macos, "_private_ipv4", return_value="192.0.2.1"), patch.object(
            product.macos, "_pinned_host_key", return_value=b"192.0.2.1 ssh-ed25519 pinned\n"
        ), patch.object(product.macos, "_remote_uid", return_value=501), patch.object(
            product.time, "sleep"
        ):
            with self.assertRaisesRegex(product.ProductRouteError, "GUEST_DIRECTORY_CREATE_FAILED"):
                transport.connect()
        self.assertTrue(transport.workspace_creation_attempted)
        self.assertFalse(transport.workspace_created)
        self.assertEqual(workspace_create_calls, 1)
        self.assertEqual(transport.cleanup(), "PASS")
        self.assertEqual(transport.cleanup_receipt["reason"], "WORKSPACE_ABSENCE_PROVEN")
        self.assertEqual(transport.shutdown_request, "requested")
        self.assertEqual(rm_calls, 0)

    def test_input_pin_change_fails_before_guest_transport(self):
        self.fixture.mock.write_text(self.fixture.mock.read_text() + "\n# changed\n")
        with self.assertRaisesRegex(product.ProductRouteError, "INPUT_SIZE_MISMATCH_mock"):
            product.inspect_inputs(self.context())

    def test_stock_runtime_requires_exactly_fourteen_safe_framework_links(self):
        self.fixture.create_runtime(13)
        with self.assertRaisesRegex(product.ProductRouteError, "LINK_COUNT_13_EXPECTED_14"):
            product.analyze_archives(self.fixture.runtime, self.fixture.assets)
        self.fixture.create_runtime(14)
        with zipfile.ZipFile(self.fixture.runtime, "a") as archive:
            pass
        with zipfile.ZipFile(self.fixture.runtime, "w") as archive:
            add_regular(archive, "Electron.app/Contents/MacOS/Electron", b"electron")
            add_regular(archive, "Electron.app/Contents/Resources/icudtl.dat")
            add_regular(archive, "Electron.app/Contents/Frameworks/base")
            for index in range(13):
                add_symlink(
                    archive,
                    f"Electron.app/Contents/Frameworks/Test.framework/link-{index:02d}",
                    "Versions/Current/link",
                )
            add_symlink(
                archive,
                "Electron.app/Contents/Frameworks/Test.framework/escape",
                "../../../../outside",
            )
        with self.assertRaisesRegex(product.ProductRouteError, "UNSAFE_FRAMEWORK_LINK"):
            product.analyze_archives(self.fixture.runtime, self.fixture.assets)

    def test_controller_requires_exact_vm_logged_in_lab_and_exclusive_lease(self):
        product.validate_for_start(packet(), controller())
        product.validate_for_start(packet(), attached_controller())
        mode_alias = attached_controller()
        mode_alias["mode"] = mode_alias.pop("execution_mode")
        product.validate_for_start(packet(), mode_alias)
        for mutate in (
            lambda value: value.update(runner="wrong"),
            lambda value: value.update(lab_environment="wrong"),
            lambda value: value.update(project_id="other"),
            lambda value: value.update(resource_claims={}),
        ):
            value = controller()
            mutate(value)
            with self.assertRaises(product.ProductRouteError):
                product.validate_controller(packet(), value)
        missing_mode = attached_controller()
        missing_mode.pop("execution_mode")
        with self.assertRaisesRegex(
            product.ProductRouteError,
            "ATTACHED_R4D_MODE_REQUIRED",
        ):
            product.validate_controller(packet(), missing_mode)
        invalid_mode = attached_controller()
        invalid_mode["execution_mode"] = "wrong"
        with self.assertRaisesRegex(
            product.ProductRouteError,
            "CONTROLLER_EXECUTION_MODE_INVALID",
        ):
            product.validate_controller(packet(), invalid_mode)
        duplicate_mode = attached_controller()
        duplicate_mode["mode"] = product.ATTACHED_R4D_MODE
        with self.assertRaisesRegex(
            product.ProductRouteError,
            "CONTROLLER_CONTEXT_SHAPE",
        ):
            product.validate_controller(packet(), duplicate_mode)

    def test_packet_scope_and_expiry_fail_closed(self):
        with self.assertRaisesRegex(product.ProductRouteError, "PRODUCT_EXPIRED"):
            product.validate_for_start(packet(expired=True), controller())
        product.validate_packet(packet(expired=True), require_fresh=False)
        value = packet()
        value["role"] = "developer"
        with self.assertRaisesRegex(product.ProductRouteError, "PACKET_SCOPE_NOT_APPROVED"):
            product.validate_packet(value)
        value = packet()
        value["lab"]["runner"] = "wrong"
        with self.assertRaisesRegex(product.ProductRouteError, "PACKET_SCOPE_NOT_APPROVED"):
            product.validate_packet(value)
        value = packet()
        value["vm_job"]["product_manifest"] = {}
        with self.assertRaisesRegex(product.ProductRouteError, "GENERIC_PRODUCT_MANIFEST_FORBIDDEN"):
            product.validate_packet(value)
        value = packet()
        value["vm_job"]["pinned_inputs"][4]["sha256"] = "0" * 64
        with self.assertRaisesRegex(product.ProductRouteError, "R4D_PINNED_INPUT_MISMATCH_runtime_zip"):
            product.validate_packet(value)
        value = packet()
        value["vm_job"]["outputs"] = ["product-summary.json"]
        with self.assertRaisesRegex(product.ProductRouteError, "UNAPPROVED_PRODUCT_OUTPUT"):
            product.validate_packet(value)

    def test_snapshot_streams_all_five_pins_including_runtime_over_32_mib(self):
        task_dir = self.root / "tasks" / "MAC-PRODUCT"
        pins = {}
        for name, source in self.fixture.paths().items():
            destination = task_dir / product.PIN_PATHS[name]
            destination.parent.mkdir(parents=True, exist_ok=True)
            if name == "runtime_zip":
                with destination.open("wb") as stream:
                    stream.truncate(33 * 1024 * 1024)
            else:
                destination.write_bytes(source.read_bytes())
            pins[name] = product.Pin(
                destination.stat().st_size,
                hashlib.sha256(destination.read_bytes()).hexdigest()
                if destination.stat().st_size < 1024 * 1024
                else _sha256_file(destination),
            )
        private = self.root / "private"
        private.mkdir(mode=0o700)
        job = SimpleNamespace(packet=packet(pins=pins), task_dir=task_dir)
        with patch.object(product, "INPUT_PINS", pins):
            snapshot = product.snapshot_inputs(job, private)
        self.assertEqual(set(snapshot), set(product.INPUT_NAMES))
        self.assertEqual(snapshot["runtime_zip"].stat().st_size, 33 * 1024 * 1024)
        self.assertFalse(any(path.name.startswith(".input-") for path in private.iterdir()))
        private_fd_dir = self.root / "private-fd"
        private_fd_dir.mkdir(mode=0o700)
        fd_job = SimpleNamespace(
            packet=packet(pins=pins),
            task_dir=task_dir,
            private=private_fd_dir,
        )
        descriptor = os.open(private_fd_dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with patch.object(product, "INPUT_PINS", pins):
                fd_snapshot = product.snapshot_inputs(fd_job, descriptor)
        finally:
            os.close(descriptor)
        self.assertEqual(fd_snapshot["runtime_zip"], private_fd_dir / "input-runtime_zip")
        self.assertEqual(fd_snapshot["runtime_zip"].stat().st_size, 33 * 1024 * 1024)

    def test_collision_fails_without_terminating_existing_listener(self):
        calls = []

        def ssh(case, script):
            calls.append((case, script))
            return completed(
                ["ssh"],
                0,
                b"p123\ncmock-existing\nn127.0.0.1:3001\n",
            )

        with self.assertRaisesRegex(product.ProductRouteError, "MOCK_PORT_3001_OCCUPIED"):
            product.check_mock_port(ssh)
        self.assertEqual(len(calls), 1)
        self.assertNotIn("kill", calls[0][1])

    def test_mock_health_accepts_approved_wire_response(self):
        response = (
            b'{"ok": true, "service": "example-r4d-dev-smoke-mock", '
            b'"path": "/api/audit-health", "method": "GET"}\nPDX_MOCK_HTTP=200'
        )
        self.assertEqual(
            product._mock_health_response(response),
            approved_mock_health_payload(),
        )

    def mock_health_transport(
        self,
        responses,
        listeners=None,
        discovery=None,
        process_states=None,
    ):
        transport = object.__new__(product.GuestTransport)
        transport.workspace = "/Users/Shared/PDX-MAC-health"
        transport.processes = []
        transport.actions = []
        calls = []
        responses = list(responses)
        process_states = list(process_states or [])
        mock_path = transport.workspace + "/inputs/mock"
        discovered_python = (
            "/Library/Developer/CommandLineTools/usr/bin/python3"
        )
        default_process = (
            1,
            "Thu Dec 11 10:00:00 2026",
            f"{discovered_python} {mock_path}",
        )
        listeners = list(
            listeners
            or [b"p100\ncPython\nn127.0.0.1:3001\n"] * len(responses)
        )

        def ssh(case, script, **_kwargs):
            calls.append((case, script))
            if case == "mock-port-check":
                return completed(["ssh"], 0)
            if case == "mock-python-discovery":
                return completed(
                    ["ssh"],
                    0,
                    (discovery or discovered_python).encode("utf-8"),
                )
            if case == "mock-prepare":
                return completed(["ssh"], 0)
            if case == "mock-start":
                return completed(["ssh"], 0, b"100\n")
            if case.startswith("mock-process-"):
                ppid, started, command = (
                    process_states.pop(0)
                    if process_states
                    else default_process
                )
                return completed(
                    ["ssh"],
                    0,
                    f"100 {ppid} {started} {command}\n".encode(),
                )
            if case == "mock-health" or case.startswith("mock-health-retry-"):
                return responses.pop(0)
            if case.startswith("mock-listener-check-"):
                return completed(["ssh"], 0, listeners.pop(0))
            self.fail(f"unexpected ssh case: {case}")

        transport.ssh = ssh
        return transport, calls

    def test_mock_health_retries_transport_refusal_then_requires_exact_identity(self):
        good = completed(
            ["ssh"],
            0,
            mock_health_stdout(),
        )
        transport, calls = self.mock_health_transport(
            [completed(["ssh"], 7, stderr=b"connection refused"), good]
        )
        with patch.object(product.time, "sleep") as sleep:
            record = transport.start_mock()
        self.assertEqual(
            record,
            {
                "pid": 100,
                "start_fingerprint": hashlib.sha256(
                    b"100\x00Thu Dec 11 10:00:00 2026"
                    b"\x00/Library/Developer/CommandLineTools/usr/bin/python3 "
                    b"/Users/Shared/PDX-MAC-health/inputs/mock"
                ).hexdigest(),
                "initial_fingerprint": hashlib.sha256(
                    b"100\x00Thu Dec 11 10:00:00 2026"
                    b"\x00/Library/Developer/CommandLineTools/usr/bin/python3 "
                    b"/Users/Shared/PDX-MAC-health/inputs/mock"
                ).hexdigest(),
                "startup_transitions": 0,
                "startup_identity": "STABLE",
                "python_source": "XCRUN",
                "bind": "127.0.0.1:3001",
                "health": "PASS",
            },
        )
        self.assertEqual(sleep.call_count, 1)
        health_scripts = [
            script
            for case, script in calls
            if case == "mock-health" or case.startswith("mock-health-retry-")
        ]
        self.assertEqual(len(health_scripts), 2)
        for script in health_scripts:
            self.assertIn("--disable", script)
            self.assertIn("--noproxy '*'", script)
            self.assertIn("--request GET", script)
            self.assertIn(product.MOCK_HEALTH_URL, script)
        self.assertTrue(
            any(case.startswith("mock-process-response-") for case, _script in calls)
        )
        self.assertTrue(
            any(case.startswith("mock-process-final-") for case, _script in calls)
        )
        listener_script = next(
            script
            for case, script in calls
            if case == "mock-listener-check-2"
        )
        self.assertIn("-Fpcn", listener_script)
        discovery_script = next(
            script
            for case, script in calls
            if case == "mock-python-discovery"
        )
        self.assertEqual(discovery_script, "/usr/bin/xcrun --find python3")
        start_script = next(
            script
            for case, script in calls
            if case == "mock-start"
        )
        self.assertIn(
            "/Library/Developer/CommandLineTools/usr/bin/python3",
            start_script,
        )

    def test_mock_identity_accepts_observed_xcode_framework_argv(self):
        mock_path = "/Users/Shared/PDX-MAC-health/inputs/mock"
        discovered = "/Applications/Xcode.app/Contents/Developer/usr/bin/python3"
        selected = f"{discovered} {mock_path}"
        observed = f"{product.MOCK_PYTHON_OBSERVED_FRAMEWORK_IMAGE} {mock_path}"
        started = "Thu Dec 11 10:00:00 2026"
        transport, calls = self.mock_health_transport(
            [completed(["ssh"], 0, mock_health_stdout())],
            discovery=discovered,
            process_states=[
                (1, started, selected),
                (2, started, selected),
                (2, started, observed),
                (99, started, observed),
            ],
        )
        record = transport.start_mock()
        self.assertEqual(record["pid"], 100)
        self.assertEqual(record["startup_transitions"], 1)
        self.assertEqual(record["startup_identity"], "SAME_PID_APPROVED_EXEC")
        self.assertEqual(record["python_source"], "XCRUN")
        self.assertEqual(
            record["start_fingerprint"],
            product._process_fingerprint(
                100,
                started,
                observed,
            ),
        )
        self.assertNotEqual(
            record["initial_fingerprint"],
            record["start_fingerprint"],
        )
        self.assertTrue(
            any(case == "mock-listener-check-1" for case, _script in calls)
        )

    def test_mock_identity_rejects_different_birth_time(self):
        mock_path = "/Users/Shared/PDX-MAC-health/inputs/mock"
        command = (
            "/Library/Developer/CommandLineTools/usr/bin/python3 "
            + mock_path
        )
        transport, _calls = self.mock_health_transport(
            [completed(["ssh"], 0, mock_health_stdout())],
            process_states=[
                (1, "Thu Dec 11 10:00:00 2026", command),
                (1, "Thu Dec 11 10:00:01 2026", command),
            ],
        )
        with self.assertRaisesRegex(
            product.ProductRouteError,
            "MOCK_PROCESS_BIRTH_MISMATCH",
        ):
            transport.start_mock()
        rejected = [
            action
            for action in transport.actions
            if action.get("classification") == "MOCK_PROCESS_BIRTH_MISMATCH"
        ]
        self.assertEqual(len(rejected), 1)
        self.assertNotIn(transport.workspace, json.dumps(rejected))

    def test_mock_identity_rejects_different_script_or_unapproved_interpreter(self):
        mock_path = "/Users/Shared/PDX-MAC-health/inputs/mock"
        started = "Thu Dec 11 10:00:00 2026"
        replacements = {
            "different-script": (
                "MOCK_PROCESS_SCRIPT_MISMATCH",
                "/usr/bin/python3 /Users/Shared/PDX-MAC-health/inputs/other",
            ),
            "unapproved-interpreter": (
                "MOCK_PROCESS_EXECUTABLE_UNPROVEN",
                f"/tmp/python3 {mock_path}",
            ),
        }
        selected = (
            "/Library/Developer/CommandLineTools/usr/bin/python3 "
            + mock_path
        )
        for name, (classification, replacement) in replacements.items():
            with self.subTest(name=name):
                transport, _calls = self.mock_health_transport(
                    [completed(["ssh"], 0, mock_health_stdout())],
                    process_states=[
                        (1, started, selected),
                        (1, started, replacement),
                    ],
                )
                with self.assertRaisesRegex(
                    product.ProductRouteError,
                    classification,
                ):
                    transport.start_mock()
                self.assertIn(
                    classification,
                    [action.get("classification") for action in transport.actions],
                )
                self.assertNotIn(
                    replacement,
                    json.dumps(transport.actions),
                )

    def test_mock_python_discovery_rejects_non_tool_path_and_uses_stock_fallback(self):
        transport, calls = self.mock_health_transport(
            [completed(["ssh"], 0, mock_health_stdout())],
            discovery="/tmp/unreviewed-python3",
            process_states=[
                (
                    1,
                    "Thu Dec 11 10:00:00 2026",
                    "/usr/bin/python3 /Users/Shared/PDX-MAC-health/inputs/mock",
                )
            ],
        )
        record = transport.start_mock()
        self.assertEqual(record["python_source"], "STOCK_FALLBACK")
        start_script = next(
            script for case, script in calls if case == "mock-start"
        )
        self.assertTrue(
            start_script.startswith(
                "/usr/bin/nohup /usr/bin/python3 /Users/Shared/PDX-MAC-health/inputs/mock "
            )
        )

    def test_mock_script_identity_handles_spaces_and_rejects_extra_argv(self):
        mock_path = "/Users/Shared/PDX MAC/inputs/mock.py"
        exact = {
            "command": f"/usr/bin/python3 {mock_path}",
        }
        self.assertEqual(
            product._mock_script_identity(exact, mock_path),
            (
                {"executable": "/usr/bin/python3", "script": mock_path},
                None,
            ),
        )
        self.assertEqual(
            product._mock_script_identity(
                {"command": exact["command"] + " --unexpected"},
                mock_path,
            ),
            (None, "MOCK_PROCESS_SCRIPT_MISMATCH"),
        )

    def test_mock_script_identity_accepts_only_exact_observed_framework_image(self):
        mock_path = "/Users/Shared/PDX-MAC-health/inputs/mock"
        observed = product.MOCK_PYTHON_OBSERVED_FRAMEWORK_IMAGE
        self.assertEqual(
            product._mock_script_identity(
                {"command": f"{observed} {mock_path}"},
                mock_path,
            ),
            ({"executable": observed, "script": mock_path}, None),
        )
        lookalikes = {
            "wrong-framework-version": observed.replace("/3.9/", "/3.8/"),
            "noncanonical-xcode-bundle": observed.replace(
                "/Applications/Xcode.app/",
                "/Applications/Xcode-beta.app/",
            ),
            "path-prefix": "/tmp" + observed,
            "path-suffix": observed + "2",
        }
        for name, executable in lookalikes.items():
            with self.subTest(name=name):
                self.assertEqual(
                    product._mock_script_identity(
                        {"command": f"{executable} {mock_path}"},
                        mock_path,
                    ),
                    (None, "MOCK_PROCESS_EXECUTABLE_UNPROVEN"),
                )

    def test_mock_python_discovery_never_selects_observed_framework_image(self):
        transport, calls = self.mock_health_transport(
            [completed(["ssh"], 0, mock_health_stdout())],
            discovery=product.MOCK_PYTHON_OBSERVED_FRAMEWORK_IMAGE,
            process_states=[
                (
                    1,
                    "Thu Dec 11 10:00:00 2026",
                    "/usr/bin/python3 /Users/Shared/PDX-MAC-health/inputs/mock",
                )
            ],
        )
        record = transport.start_mock()
        self.assertEqual(record["python_source"], "STOCK_FALLBACK")
        start_script = next(
            script for case, script in calls if case == "mock-start"
        )
        self.assertTrue(
            start_script.startswith(
                "/usr/bin/nohup /usr/bin/python3 /Users/Shared/PDX-MAC-health/inputs/mock "
            )
        )
        self.assertNotIn(product.MOCK_PYTHON_OBSERVED_FRAMEWORK_IMAGE, start_script)

    def test_mock_health_refusal_backoff_is_bounded(self):
        refusals = [
            completed(["ssh"], 7, stderr=b"connection refused")
            for _ in range(product.MOCK_HEALTH_ATTEMPTS)
        ]
        transport, calls = self.mock_health_transport(refusals)
        with patch.object(product.time, "sleep") as sleep:
            with self.assertRaisesRegex(
                product.ProductRouteError,
                "MOCK_HEALTH_NOT_READY",
            ):
                transport.start_mock()
        health_calls = [
            case
            for case, _script in calls
            if case == "mock-health" or case.startswith("mock-health-retry-")
        ]
        self.assertEqual(len(health_calls), product.MOCK_HEALTH_ATTEMPTS)
        self.assertEqual(sleep.call_count, product.MOCK_HEALTH_ATTEMPTS - 1)

    def test_mock_health_invalid_success_payload_fails_without_retry(self):
        invalid_payloads = {
            "wrong-ok-type": approved_mock_health_payload(ok=1),
            "wrong-service": approved_mock_health_payload(service="wrong"),
            "wrong-path": approved_mock_health_payload(path="/wrong"),
            "wrong-method": approved_mock_health_payload(method="POST"),
            "missing-service": {
                key: value
                for key, value in approved_mock_health_payload().items()
                if key != "service"
            },
            "extra-field": {**approved_mock_health_payload(), "extra": True},
        }
        for name, payload in invalid_payloads.items():
            with self.subTest(name=name):
                invalid = completed(["ssh"], 0, mock_health_stdout(payload))
                transport, _calls = self.mock_health_transport([invalid])
                with patch.object(product.time, "sleep") as sleep:
                    with self.assertRaisesRegex(
                        product.ProductRouteError,
                        "MOCK_HEALTH_IDENTITY_MISMATCH",
                    ):
                        transport.start_mock()
                sleep.assert_not_called()

    def test_mock_health_wrong_listener_fails_without_retry(self):
        wrong_bindings = {
            "wrong-process": b"p999\ncwrong\nn127.0.0.1:3001\n",
            "wrong-endpoint": b"p100\ncPython\nn127.0.0.1:3002\n",
            "wildcard-endpoint": b"p100\ncPython\nn*:3001\n",
        }
        good = completed(["ssh"], 0, mock_health_stdout())
        for name, listener in wrong_bindings.items():
            with self.subTest(name=name):
                transport, _calls = self.mock_health_transport(
                    [good],
                    listeners=[listener],
                )
                with patch.object(product.time, "sleep") as sleep:
                    with self.assertRaisesRegex(
                        product.ProductRouteError,
                        "MOCK_LISTENER_IDENTITY_MISMATCH",
                    ):
                        transport.start_mock()
                sleep.assert_not_called()

    def test_sftp_upload_requires_guest_digest_equal_to_host(self):
        transport = object.__new__(product.GuestTransport)
        transport.workspace = "/Users/Shared/PDX-MAC-task"
        transport.ssh_options = []
        transport.destination = "roomuser@192.0.2.1"
        transport.actions = []
        transport.uploaded = {}
        digest = "c" * 64
        commands = []

        def run_argv(argv, timeout, data=None):
            commands.append((argv, data))
            return completed(argv)

        transport.run_argv = run_argv
        transport.ssh = lambda *_args, **_kwargs: completed(["ssh"], 0, digest.encode())
        observed = transport.sftp_upload(
            "runtime_zip",
            self.fixture.runtime,
            transport.workspace + "/inputs/runtime.zip",
            digest,
        )
        self.assertEqual(observed, transport.workspace + "/inputs/runtime.zip")
        self.assertEqual(commands[0][0][0:2], ["/usr/bin/sftp", "-b"])
        transport.ssh = lambda *_args, **_kwargs: completed(["ssh"], 0, ("d" * 64).encode())
        with self.assertRaisesRegex(product.ProductRouteError, "UPLOAD_DIGEST_MISMATCH"):
            transport.sftp_upload(
                "runtime_zip",
                self.fixture.runtime,
                transport.workspace + "/inputs/runtime.zip",
                digest,
            )

    def test_sftp_export_checks_both_guest_and_host_digests(self):
        transport = object.__new__(product.GuestTransport)
        transport.workspace = "/Users/Shared/PDX-MAC-task"
        transport.ssh_options = []
        transport.destination = "roomuser@192.0.2.1"
        transport.attempt_dir = self.root
        transport.actions = []
        payload = b"png!"
        digest = hashlib.sha256(payload).hexdigest()
        calls = []

        def ssh(case, _script, **_kwargs):
            calls.append(case)
            if case.startswith("artifact-stat"):
                return completed(["ssh"], 0, f"{len(payload)} Regular File\n".encode())
            return completed(["ssh"], 0, digest.encode())

        def run_argv(argv, timeout, data=None):
            self.assertIn(b"get ", data)
            (self.root / "capture.png").write_bytes(payload)
            return completed(argv)

        transport.ssh = ssh
        transport.run_argv = run_argv
        record = transport.sftp_export(
            "capture.png",
            transport.workspace + "/capture.png",
            expected_size=len(payload),
            expected_sha=digest,
        )
        self.assertEqual(record, {"bytes": 4, "sha256": digest})
        self.assertIn("artifact-stat-capture.png", calls)
        self.assertIn("artifact-sha-capture.png", calls)

    def test_profile_requires_positive_ui_only_evidence_and_no_auth_claim(self):
        summary = passing_summary()
        self.assertEqual(product.evaluate_profile(summary), (True, None))
        broken = {**summary, "startup_complete": False}
        self.assertEqual(
            product.evaluate_profile(broken),
            (False, "PRODUCT_EVIDENCE_MISSING_STARTUP_COMPLETE"),
        )
        synthetic_claim = {**summary, "authenticated_login": True}
        self.assertEqual(
            product.evaluate_profile(synthetic_claim),
            (False, "PRODUCT_EVIDENCE_MISSING_SYNTHETIC_AUTH_NOT_CLAIMED"),
        )
        denied = {
            **summary,
            "capture": {"status": "BLOCKED_SCREEN_RECORDING"},
        }
        self.assertEqual(
            product.evaluate_profile(denied),
            (False, "UI_GATE_BLOCKED_SCREEN_RECORDING"),
        )
        native_visibility = {
            **summary,
            "window_visibility": {
                **summary["window_visibility"],
                "source": product.NATIVE_WINDOW_VISIBILITY_SOURCE,
                "reason": "EXACT_PID_WINDOW_ON_SCREEN",
            },
        }
        self.assertEqual(
            product.evaluate_profile(native_visibility),
            (True, None),
        )
        missing_visibility = {
            key: value
            for key, value in summary.items()
            if key != "window_visibility"
        }
        self.assertEqual(
            product.evaluate_profile(missing_visibility),
            (False, "PRODUCT_EVIDENCE_MISSING_WINDOW_VISIBILITY_RECEIPT"),
        )

    def test_execute_runs_two_clean_profiles_and_exports_exact_artifacts(self):
        fake = FakeTransport()
        context = self.context()
        original_packet = json.loads(json.dumps(context["packet"]))
        case = {
            "paths": self.fixture.paths(),
            "manifest": {},
            "runtime_root": "Electron.app",
            "asset_prefix": "payload",
            "framework_links": [],
        }
        with patch.object(product, "inspect_inputs", return_value=(self.fixture.pins, case)), patch.object(
            product, "_new_transport", return_value=fake
        ):
            result = product.execute(context)
        self.assertTrue(result["passed"])
        self.assertTrue(fake.prepared)
        self.assertEqual(len(result["profiles"]), 2)
        self.assertEqual(result["accepted_run_status"], "UI_ONLY_CASE_APPROVED")
        self.assertEqual(result["synthetic_authentication_outcome"], "NOT_CLAIMED")
        self.assertEqual(set(result["artifacts"]), {"product-summary.json", "capture.png"})
        self.assertEqual(fake.cleaned, 1)
        self.assertTrue(fake.closed)
        self.assertEqual(result["case_receipt"]["status"], "READY")
        self.assertEqual(len(result["case_receipt"]["profiles"]), 2)
        self.assertEqual(
            set(result["case_receipt"]["profiles"][0]),
            {
                "profile",
                "status",
                "error_code",
                "startup_complete",
                "renderer_did_finish_load",
                "login_route_loaded",
                "login_route_http_status",
                "login_root_present",
                "window_id",
                "window_visible",
                "interactive_ui",
                "permissions",
                "process",
                "capture",
                "guest_summary",
                "privacy",
            },
        )
        self.assertEqual(result["capabilities"]["window-visibility"], "PASS")
        self.assertEqual(
            result["capabilities"]["window-visibility-source"],
            product.CUA_WINDOW_VISIBILITY_SOURCE,
        )
        self.assertEqual(
            result["profiles"][0]["summary"]["window_visibility"]["status"],
            "YES",
        )
        self.assertEqual(
            result["profiles"][0]["summary"]["accessibility_readiness"]["status"],
            "PASS",
        )
        self.assertFalse(result["case_receipt"]["privacy"]["payload_logs_exported"])
        self.assertEqual(result["lifecycle"]["CLEANUP_PASS"], "PASS")
        self.assertIn("STATIC_AND_AUTHORITY_PASS", result["lifecycle"])
        self.assertTrue((self.root / "product-summary.json").is_file())
        self.assertEqual(context["packet"], original_packet)

    def test_execute_cleanup_runs_after_mock_collision_and_cannot_pass(self):
        fake = FakeTransport(failure="mock")
        case = {
            "paths": self.fixture.paths(),
            "manifest": {},
            "runtime_root": "Electron.app",
            "asset_prefix": "payload",
            "framework_links": [],
        }
        with patch.object(product, "inspect_inputs", return_value=(self.fixture.pins, case)), patch.object(
            product, "_new_transport", return_value=fake
        ):
            result = product.execute(self.context())
        self.assertFalse(result["passed"])
        self.assertEqual(result["error"], "MOCK_PORT_3001_OCCUPIED")
        self.assertEqual(result["cleanup"], "PASS")
        self.assertEqual(fake.cleaned, 1)

    def test_execute_returns_specific_ui_gate_without_fake_pass(self):
        fake = FakeTransport(failure="profile")
        case = {
            "paths": self.fixture.paths(),
            "manifest": {},
            "runtime_root": "Electron.app",
            "asset_prefix": "payload",
            "framework_links": [],
        }
        with patch.object(product, "inspect_inputs", return_value=(self.fixture.pins, case)), patch.object(
            product, "_new_transport", return_value=fake
        ):
            result = product.execute(self.context())
        self.assertFalse(result["passed"])
        self.assertEqual(result["error"], "UI_GATE_BLOCKED_SCREEN_RECORDING")
        self.assertEqual(result["accepted_run_status"], "NOT_CLAIMED")
        self.assertEqual(result["case_receipt"]["status"], "BLOCKED")
        self.assertEqual(
            result["case_receipt"]["profiles"][0]["error_code"],
            "UI_GATE_BLOCKED_SCREEN_RECORDING",
        )

    def test_execute_retains_transport_when_connect_fails_after_workspace_attempt(self):
        fake = FakeTransport(failure="connect")
        case = {
            "paths": self.fixture.paths(),
            "manifest": {},
            "runtime_root": "Electron.app",
            "asset_prefix": "payload",
            "framework_links": [],
        }
        with patch.object(product, "inspect_inputs", return_value=(self.fixture.pins, case)), patch.object(
            product, "_new_transport", return_value=fake
        ):
            result = product.execute(self.context())
        self.assertFalse(result["passed"])
        self.assertEqual(result["error"], "GUEST_WORKSPACE_OWNERSHIP_UNPROVEN")
        self.assertTrue(result["workspace_attempted"])
        self.assertFalse(result["workspace_created"])
        self.assertEqual(result["cleanup"], "PENDING")
        self.assertEqual(result["capabilities"]["guest-cleanup"], "PENDING")
        self.assertEqual(result["cleanup_receipt"]["reason"], "WORKSPACE_STATE_UNPROVEN")
        self.assertEqual(fake.cleaned, 1)
        self.assertTrue(fake.closed)
        self.assertTrue(result["actions"])

    def cleanup_transport(self, handler):
        transport = object.__new__(product.GuestTransport)
        transport.workspace = "/Users/Shared/PDX-MAC-cleanup"
        transport.workspace_proof = "/bin/test ! -L '/Users/Shared/PDX-MAC-cleanup'"
        transport.destination = "roomuser@192.0.2.1"
        transport.controller = {"vm_started_by_task": False}
        transport.actions = []
        transport.processes = []
        transport.process_scan_status = "NOT_RUN"
        transport.process_scan = {"status": "NOT_RUN", "processes": []}
        transport.cleanup_receipt = {}
        transport.guest_cleanup = "PENDING"
        transport.shutdown_request = "NOT_APPLICABLE"
        transport.connection_ready = False
        transport.readiness_receipt = {
            "outcome": "NOT_STARTED",
            "attempts": 0,
            "stderr_classes": [],
        }
        transport.workspace_creation_attempted = True
        transport.workspace_created = True
        transport.workspace_state = "OWNED"
        transport.ssh = handler
        return transport

    @staticmethod
    def process_line(pid, command, started="Thu Dec 11 10:00:00 2026"):
        return f"{pid} 1 {started} {command}\n".encode()

    def test_cleanup_unknown_process_scan_preserves_workspace(self):
        calls = []

        def handler(case, script, **_kwargs):
            calls.append((case, script))
            if case == "cleanup-workspace-state":
                return completed(["ssh"], 0, b"PDX_WORKSPACE_OWNED\n")
            return completed(["ssh"], 255)

        transport = self.cleanup_transport(handler)
        with patch.object(product.time, "sleep"):
            self.assertEqual(transport.cleanup(), "PENDING")
        self.assertEqual(transport.cleanup_receipt["reason"], "EXACT_PROCESS_ABSENCE_UNPROVEN")
        self.assertTrue(transport.cleanup_receipt["workspace_preserved"])
        self.assertFalse(any("rm -rf" in script for _case, script in calls))

    def test_cleanup_kills_only_matching_fingerprint_then_removes(self):
        command = "/Users/Shared/PDX-MAC-cleanup/product/Electron.app/Contents/MacOS/Electron --x"
        scans = 0
        calls = []

        def handler(case, script, **_kwargs):
            nonlocal scans
            calls.append((case, script))
            if case == "cleanup-workspace-state":
                return completed(["ssh"], 0, b"PDX_WORKSPACE_OWNED\n")
            if "cleanup-process-scan" in case:
                scans += 1
                if scans == 1:
                    return completed(["ssh"], 0, self.process_line(123, command))
                return completed(["ssh"], 0)
            if case.startswith("process-fingerprint"):
                return completed(
                    ["ssh"],
                    0,
                    b"1 " + self.process_line(123, command).split(b" ", 2)[2],
                )
            if case.startswith("cleanup-process-"):
                return completed(["ssh"], 0)
            if case == "cleanup-files":
                return completed(["ssh"], 0)
            if case == "cleanup-verify":
                return completed(["ssh"], 0, b"PDX_WORKSPACE_ABSENT\n")
            return completed(["ssh"], 0)

        transport = self.cleanup_transport(handler)
        with patch.object(product.time, "sleep"):
            self.assertEqual(transport.cleanup(), "PASS")
        self.assertTrue(any(case.startswith("cleanup-process-123") for case, _ in calls))
        self.assertTrue(any("rm -rf" in script for _case, script in calls))
        self.assertEqual(
            [
                script
                for case, script in calls
                if case.startswith("process-fingerprint")
            ],
            ["/bin/ps -ww -p 123 -o ppid=,lstart=,command="],
        )

    def test_cleanup_does_not_remove_when_fingerprint_changes(self):
        original = "/Users/Shared/PDX-MAC-cleanup/product/Electron.app/Contents/MacOS/Electron"
        changed = "/Users/Shared/PDX-MAC-cleanup/product/Electron.app/Contents/MacOS/Other"
        calls = []

        def handler(case, script, **_kwargs):
            calls.append((case, script))
            if case == "cleanup-workspace-state":
                return completed(["ssh"], 0, b"PDX_WORKSPACE_OWNED\n")
            if case.startswith("cleanup-process") and case.endswith("scan"):
                return completed(["ssh"], 0, self.process_line(123, original))
            if case.startswith("process-fingerprint"):
                return completed(
                    ["ssh"],
                    0,
                    b"1 " + self.process_line(123, changed).split(b" ", 2)[2],
                )
            return completed(["ssh"], 0)

        transport = self.cleanup_transport(handler)
        with patch.object(product.time, "sleep"):
            self.assertEqual(transport.cleanup(), "PENDING")
        self.assertFalse(any("rm -rf" in script for _case, script in calls))
        self.assertFalse(any(case.startswith("cleanup-process-123") for case, _ in calls))

    def test_cleanup_transport_disconnect_after_kill_preserves_workspace(self):
        command = "/Users/Shared/PDX-MAC-cleanup/product/Electron.app/Contents/MacOS/Electron"
        scans = 0
        calls = []

        def handler(case, script, **_kwargs):
            nonlocal scans
            calls.append((case, script))
            if case == "cleanup-workspace-state":
                return completed(["ssh"], 0, b"PDX_WORKSPACE_OWNED\n")
            if case.startswith("cleanup-process") and case.endswith("scan"):
                scans += 1
                if scans == 1:
                    return completed(["ssh"], 0, self.process_line(123, command))
                return completed(["ssh"], 255)
            if case.startswith("process-fingerprint"):
                return completed(
                    ["ssh"],
                    0,
                    b"1 " + self.process_line(123, command).split(b" ", 2)[2],
                )
            return completed(["ssh"], 0)

        transport = self.cleanup_transport(handler)
        with patch.object(product.time, "sleep"):
            self.assertEqual(transport.cleanup(), "PENDING")
        self.assertTrue(any(case.startswith("cleanup-process-123") for case, _ in calls))
        self.assertFalse(any("rm -rf" in script for _case, script in calls))

    def test_no_workspace_attempt_shutdowns_only_after_exact_ssh_readiness(self):
        calls = []

        def handler(case, script, **_kwargs):
            calls.append((case, script))
            return completed(["ssh"], 0)

        not_ready = self.cleanup_transport(handler)
        not_ready.workspace = None
        not_ready.workspace_creation_attempted = False
        not_ready.workspace_created = False
        not_ready.controller = {"vm_started_by_task": True}
        self.assertEqual(not_ready.cleanup(), "PASS")
        self.assertEqual(not_ready.shutdown_request, "NOT_READY")
        self.assertEqual(calls, [])

        ready = self.cleanup_transport(handler)
        ready.workspace = None
        ready.workspace_creation_attempted = False
        ready.workspace_created = False
        ready.connection_ready = True
        ready.controller = {"vm_started_by_task": True}
        self.assertEqual(ready.cleanup(), "PASS")
        self.assertEqual(ready.shutdown_request, "requested")
        self.assertEqual([case for case, _script in calls], ["guest-graceful-shutdown"])

    def test_product_helper_ssh_disconnect_reports_unknown_process_state(self):
        transport = object.__new__(product.GuestTransport)
        transport.workspace = "/Users/Shared/PDX-MAC-product"
        transport.attempt_dir = self.root
        transport.product_app = transport.workspace + "/product/Electron.app"
        transport.product_executable = transport.product_app + "/Contents/MacOS/Electron"
        transport.actions = []
        transport.helper_summaries = []
        transport.processes = []
        transport.process_scan_status = "NOT_RUN"
        transport.process_scan = {"status": "NOT_RUN", "processes": []}
        transport.product_launch_attempted = False
        transport.sftp_upload = lambda *_args, **_kwargs: "/remote/helper.py"
        calls = 0

        def handler(case, _script, **_kwargs):
            nonlocal calls
            calls += 1
            if calls == 1:
                return completed(["ssh"], 0)
            if calls == 2:
                return completed(["ssh"], 255)
            return completed(["ssh"], 255)

        transport.ssh = handler
        with self.assertRaisesRegex(
            product.ProductRouteError,
            "GUEST_HELPER_EXIT_PROCESS_STATE_UNKNOWN",
        ):
            transport.run_profile(1)
        self.assertTrue(transport.product_launch_attempted)

    def test_guest_helper_is_passive_and_uses_only_approved_capture_route(self):
        helper = product.PRODUCT_GUEST_HELPER
        compile(helper, "macos-product-guest-helper.py", "exec")
        self.assertIn(product.LOGIN_ROUTE, helper)
        self.assertIn("startup-complete", helper)
        self.assertIn("renderer-did-finish-load", helper)
        self.assertIn("loginRouteLoaded", helper)
        self.assertIn('"/usr/bin/open", "-g", "-n", *env_args', helper)
        self.assertNotIn('"-n", "-j"', helper)
        self.assertIn(
            "tools: [check_permissions, list_windows, get_window_state]",
            helper,
        )
        self.assertNotIn("type_text", helper)
        self.assertNotIn("press_key", helper)
        self.assertNotIn("keychain", helper.lower())
        self.assertNotIn("password", helper.lower())
        self.assertIn('"payload_logs_exported": false', helper.lower())
        self.assertIn('"--disable", "--noproxy", "*"', helper)
        self.assertIn('"--request", "GET", "--proto", "=http"', helper)
        self.assertIn(product.DRIVER_SHA256, helper)

    def test_guest_helper_uses_private_distinct_runtime_per_profile(self):
        namespace = self.guest_helper_namespace()
        profiles = []
        for name in ("primary", "secondary"):
            profile = self.root / "profiles" / name
            profile.mkdir(parents=True, mode=0o700)
            profiles.append(profile)

        primary_runtime = namespace["prepare_profile_runtime"](profiles[0])
        secondary_runtime = namespace["prepare_profile_runtime"](profiles[1])

        self.assertNotEqual(primary_runtime, secondary_runtime)
        self.assertEqual(primary_runtime.name, "r4d-runtime")
        self.assertEqual(secondary_runtime.name, "r4d-runtime")
        self.assertEqual(stat.S_IMODE(primary_runtime.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(secondary_runtime.stat().st_mode), 0o700)
        self.assertEqual(primary_runtime.parent, profiles[0])
        self.assertEqual(secondary_runtime.parent, profiles[1])

    def test_guest_helper_requires_new_profile_startup_markers(self):
        namespace = self.guest_helper_namespace()
        profile = self.root / "profiles" / "fresh"
        profile.mkdir(parents=True, mode=0o700)
        runtime_dir = namespace["prepare_profile_runtime"](profile)
        log_path = runtime_dir / "product-stdout.log"
        old_markers = "\n".join(
            [
                '[startup] {"stage":"renderer-did-finish-load","loginRouteLoaded":true}',
                '[startup] {"stage":"startup-complete"}',
            ]
        )
        self.assertEqual(
            namespace["parse_startup_log"](old_markers),
            {
                "startup_complete": True,
                "renderer_did_finish_load": True,
                "login_route_loaded": True,
            },
        )
        self.assertEqual(
            namespace["parse_startup_log"](
                namespace["read_startup_log"](log_path, 1024)
            ),
            {
                "startup_complete": False,
                "renderer_did_finish_load": False,
                "login_route_loaded": False,
            },
        )
        log_path.write_text(old_markers, encoding="utf-8")
        self.assertTrue(
            namespace["parse_startup_log"](
                namespace["read_startup_log"](log_path, 1024)
            )["login_route_loaded"]
        )

    def test_guest_helper_waits_for_exact_pid_loopback_listener(self):
        namespace = self.guest_helper_namespace()
        profile = self.root / "profiles" / "delayed-listener"
        profile.mkdir(parents=True, mode=0o700)
        runtime_dir = namespace["prepare_profile_runtime"](profile)
        lsof_calls = 0
        curl_urls = []

        def fake_run(*args, timeout=30):
            nonlocal lsof_calls
            if args[0] == "/usr/sbin/lsof":
                lsof_calls += 1
                if lsof_calls == 1:
                    payload = (
                        b"p999\nn127.0.0.1:41000\n"
                        b"p4321\nn192.0.2.10:42000\nn127.0.0.1:3001\n"
                    )
                else:
                    payload = (
                        b"p999\nn127.0.0.1:41000\n"
                        b"p4321\nn192.0.2.10:42000\n"
                        b"n127.0.0.1:54321\n"
                    )
                return completed(list(args), 0, payload)
            if args[0] == "/usr/bin/curl":
                curl_urls.append(args[-1])
                output = Path(args[args.index("-o") + 1])
                output.write_text('<div id="root"></div>', encoding="utf-8")
                return completed(list(args), 0, b"200")
            self.fail("unexpected command: %r" % (args,))

        now = [0.0]

        def clock():
            return now[0]

        def sleeper(seconds):
            now[0] += seconds

        receipt = namespace["wait_for_pid_login_route"](
            runtime_dir,
            4321,
            run_command=fake_run,
            timeout=2,
            monotonic=clock,
            sleep=sleeper,
        )

        self.assertEqual(lsof_calls, 2)
        self.assertEqual(curl_urls, ["http://127.0.0.1:54321/example-local/login"])
        self.assertEqual(receipt["http_status"], 200)
        self.assertTrue(receipt["root_present"])
        response_files = list(runtime_dir.glob("login-route-*.html"))
        self.assertEqual(len(response_files), 1)
        self.assertEqual(response_files[0].parent, runtime_dir)

    def test_guest_helper_waits_for_delayed_nonempty_exact_ax_elements(self):
        namespace = self.guest_helper_namespace()
        target = {"pid": 4321, "session": "r4d-ui-only", "window_id": 77}
        responses = [
            {"_rc": 0, "pid": 4321, "window_id": 77, "elements": []},
            {"_rc": 0, "pid": 4321, "window_id": 77, "elements": []},
            {
                "_rc": 0,
                "pid": 4321,
                "window_id": 77,
                "elements": [{"role": "button", "label": "private-label"}],
            },
        ]
        calls = []
        sleeps = []

        def read(tool, values, timeout):
            calls.append((tool, json.loads(json.dumps(values)), timeout))
            return responses.pop(0)

        receipt = namespace["wait_for_accessible_elements"](
            target,
            accessibility=True,
            call_driver=read,
            sleep_function=sleeps.append,
        )

        self.assertEqual(receipt["status"], "PASS")
        self.assertEqual(receipt["attempts"], 3)
        self.assertEqual(receipt["element_count"], 1)
        self.assertTrue(receipt["pid_match"])
        self.assertTrue(receipt["window_match"])
        self.assertEqual(len(calls), 3)
        self.assertEqual(sleeps, [namespace["AX_READINESS_POLL_SECONDS"]] * 2)
        self.assertTrue(all(call[0] == "get_window_state" for call in calls))
        self.assertTrue(
            all(
                call[1]["pid"] == 4321
                and call[1]["window_id"] == 77
                and call[1]["include_screenshot"] is False
                and call[1]["include_accessibility_tree"] is True
                for call in calls
            )
        )
        self.assertNotIn("elements", receipt)
        self.assertNotIn("private-label", json.dumps(receipt))

    def test_guest_helper_ax_permission_denial_never_calls_or_retries(self):
        namespace = self.guest_helper_namespace()
        calls = []
        sleeps = []

        receipt = namespace["wait_for_accessible_elements"](
            {"pid": 4321, "session": "r4d-ui-only", "window_id": 77},
            accessibility=False,
            call_driver=lambda *args, **kwargs: calls.append((args, kwargs)),
            sleep_function=sleeps.append,
        )

        self.assertEqual(receipt["status"], "DENIED")
        self.assertEqual(receipt["reason"], "ACCESSIBILITY_PERMISSION_DENIED")
        self.assertEqual(receipt["attempts"], 0)
        self.assertFalse(receipt["pid_match"])
        self.assertFalse(receipt["window_match"])
        self.assertEqual(calls, [])
        self.assertEqual(sleeps, [])

    def test_guest_helper_ax_readiness_fails_closed_without_retrying_errors(self):
        namespace = self.guest_helper_namespace()
        target = {"pid": 4321, "session": "r4d-ui-only", "window_id": 77}
        cases = [
            ({"_rc": 1}, "DRIVER_ERROR", "CUA_DRIVER_CALL_FAILED"),
            (
                {"_rc": 0, "pid": 9999, "window_id": 77, "elements": [{}]},
                "IDENTITY_MISMATCH",
                "CUA_RESPONSE_IDENTITY_MISMATCH",
            ),
            (
                {"_rc": 0, "pid": 4321, "window_id": 77},
                "ABSENT",
                "ACCESSIBILITY_ELEMENTS_ABSENT",
            ),
        ]
        for response, expected_status, expected_reason in cases:
            with self.subTest(status=expected_status):
                calls = []
                sleeps = []
                receipt = namespace["wait_for_accessible_elements"](
                    target,
                    accessibility=True,
                    call_driver=lambda *_args, **_kwargs: calls.append(1) or response,
                    sleep_function=sleeps.append,
                )
                self.assertEqual(receipt["status"], expected_status)
                self.assertEqual(receipt["reason"], expected_reason)
                self.assertEqual(receipt["attempts"], 1)
                self.assertEqual(calls, [1])
                self.assertEqual(sleeps, [])

    def test_guest_helper_ax_readiness_empty_wait_is_bounded(self):
        namespace = self.guest_helper_namespace()
        calls = []
        sleeps = []
        receipt = namespace["wait_for_accessible_elements"](
            {"pid": 4321, "session": "r4d-ui-only", "window_id": 77},
            accessibility=True,
            call_driver=lambda *_args, **_kwargs: calls.append(1)
            or {"_rc": 0, "pid": 4321, "window_id": 77, "elements": []},
            sleep_function=sleeps.append,
            max_attempts=1000,
        )
        self.assertEqual(receipt["status"], "EMPTY")
        self.assertEqual(receipt["attempts"], namespace["AX_READINESS_MAX_ATTEMPTS"])
        self.assertEqual(len(calls), namespace["AX_READINESS_MAX_ATTEMPTS"])
        self.assertEqual(
            len(sleeps),
            namespace["AX_READINESS_MAX_ATTEMPTS"] - 1,
        )

    def test_guest_helper_rejects_stale_body_without_fresh_200_response(self):
        namespace = self.guest_helper_namespace()
        profile = self.root / "profiles" / "stale-body"
        profile.mkdir(parents=True, mode=0o700)
        runtime_dir = namespace["prepare_profile_runtime"](profile)
        curl_calls = 0

        def fake_run(*args, timeout=30):
            nonlocal curl_calls
            if args[0] == "/usr/sbin/lsof":
                return completed(
                    list(args),
                    0,
                    b"p4321\nn127.0.0.1:54321\n",
                )
            if args[0] == "/usr/bin/curl":
                curl_calls += 1
                output = Path(args[args.index("-o") + 1])
                output.write_text('<div id="root">previous profile</div>', encoding="utf-8")
                return completed(list(args), 0, b"503")
            self.fail("unexpected command: %r" % (args,))

        now = [0.0]

        def clock():
            return now[0]

        def sleeper(seconds):
            now[0] += seconds

        receipt = namespace["wait_for_pid_login_route"](
            runtime_dir,
            4321,
            run_command=fake_run,
            timeout=0.5,
            monotonic=clock,
            sleep=sleeper,
        )

        self.assertEqual(curl_calls, 2)
        self.assertEqual(receipt["http_status"], 503)
        self.assertFalse(receipt["root_present"])
        self.assertEqual(
            namespace["login_route_response"](
                200,
                '<div id="root">same-response body</div>',
            ),
            {"http_status": 200, "root_present": True},
        )

    def test_guest_helper_parses_exact_structured_startup_events(self):
        namespace = {"__name__": "guest_helper_test"}
        exec(
            compile(
                product.PRODUCT_GUEST_HELPER,
                "macos-product-guest-helper.py",
                "exec",
            ),
            namespace,
        )
        parse_startup_log = namespace["parse_startup_log"]
        text = "\n".join(
            [
                "unrelated stdout",
                '[startup] {"stage":"renderer-did-finish-load",'
                '"loadedUrl":"http://127.0.0.1:43210/example-local/login",'
                '"loginRouteLoaded":true}',
                '[startup] {"stage":"startup-complete","details":"ready"}',
            ]
        )
        self.assertEqual(
            parse_startup_log(text),
            {
                "startup_complete": True,
                "renderer_did_finish_load": True,
                "login_route_loaded": True,
            },
        )

    def test_guest_helper_rejects_spoofed_or_failed_structured_startup_events(self):
        namespace = {"__name__": "guest_helper_test"}
        exec(
            compile(
                product.PRODUCT_GUEST_HELPER,
                "macos-product-guest-helper.py",
                "exec",
            ),
            namespace,
        )
        parse_startup_log = namespace["parse_startup_log"]
        bounded = namespace["MAX_STARTUP_LINE_BYTES"]
        no_events = {
            "startup_complete": False,
            "renderer_did_finish_load": False,
            "login_route_loaded": False,
        }
        renderer_without_login = {
            "startup_complete": False,
            "renderer_did_finish_load": True,
            "login_route_loaded": False,
        }
        cases = [
            (
                'prefix [startup] {"stage":"renderer-did-finish-load","loginRouteLoaded":true}',
                no_events,
            ),
            (
                '[startup]{"stage":"renderer-did-finish-load","loginRouteLoaded":true}',
                no_events,
            ),
            (
                '[startup] {"stage":"renderer-did-finish-load","loginRouteLoaded":"true"}',
                renderer_without_login,
            ),
            (
                '[startup] {"stage":"renderer-did-finish-load-more","loginRouteLoaded":true}',
                no_events,
            ),
            ('[startup] {"stage":"startup-complete-more"}', no_events),
            (
                '[startup] {"stage":"renderer-did-finish-load","loginRouteLoaded":false}',
                renderer_without_login,
            ),
            ("[startup] {not-json}", no_events),
            (
                '[startup] {"stage":"renderer-did-finish-load",'
                '"loginRouteLoaded":true,"padding":"' + ("x" * bounded) + '"}',
                no_events,
            ),
            (
                "startup-complete\nrenderer-did-finish-load\nloginRouteLoaded=true",
                no_events,
            ),
        ]
        for text, expected in cases:
            with self.subTest(text=text[:100]):
                self.assertEqual(parse_startup_log(text), expected)

    def guest_helper_namespace(self):
        namespace = {"__name__": "guest_helper_test"}
        exec(
            compile(
                product.PRODUCT_GUEST_HELPER,
                "macos-product-guest-helper.py",
                "exec",
            ),
            namespace,
        )
        return namespace

    def test_guest_helper_python_and_swift_sources_compile_in_private_scratch(self):
        compile(
            product.PRODUCT_GUEST_HELPER,
            "macos-product-guest-helper.py",
            "exec",
        )
        namespace = self.guest_helper_namespace()

        scratch = self.root / "swift-source-compile"
        paths = {
            name: scratch / name
            for name in (
                "home",
                "tmp",
                "cache",
                "swift-cache",
                "clang-cache",
            )
        }
        for path in paths.values():
            path.mkdir(parents=True, mode=0o700, exist_ok=True)
        source_path = scratch / "native-window-visibility.swift"
        source_path.write_text(
            namespace["NATIVE_WINDOW_VISIBILITY_SWIFT"],
            encoding="utf-8",
        )
        env = {
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": str(paths["home"]),
            "TMPDIR": str(paths["tmp"]),
            "XDG_CACHE_HOME": str(paths["cache"]),
            "SWIFT_MODULE_CACHE_PATH": str(paths["swift-cache"]),
            "CLANG_MODULE_CACHE_PATH": str(paths["clang-cache"]),
        }
        found = subprocess.run(
            ["/usr/bin/xcrun", "--find", "swiftc"],
            capture_output=True,
            timeout=5,
            check=False,
            env=env,
        )
        self.assertEqual(found.returncode, 0, found.stderr.decode("utf-8", "replace"))
        compiler = found.stdout.decode("utf-8", "replace").strip()
        self.assertTrue(os.path.isabs(compiler))
        sdk_found = subprocess.run(
            ["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-path"],
            capture_output=True,
            timeout=5,
            check=False,
            env=env,
        )
        self.assertEqual(
            sdk_found.returncode,
            0,
            sdk_found.stderr.decode("utf-8", "replace"),
        )
        sdk_path = sdk_found.stdout.decode("utf-8", "replace").strip()
        self.assertTrue(os.path.isabs(sdk_path))
        env["SDKROOT"] = sdk_path
        checked = subprocess.run(
            [
                compiler,
                "-sdk",
                sdk_path,
                "-typecheck",
                str(source_path),
                "-module-cache-path",
                str(paths["swift-cache"]),
                "-Xcc",
                "-fmodules-cache-path=" + str(paths["clang-cache"]),
            ],
            capture_output=True,
            timeout=30,
            check=False,
            env=env,
        )
        self.assertEqual(checked.returncode, 0, checked.stderr.decode("utf-8", "replace"))

    def test_guest_helper_fixed_visibility_probe_is_private_exact_and_bounded(self):
        namespace = self.guest_helper_namespace()
        source = namespace["NATIVE_WINDOW_VISIBILITY_SWIFT"]
        source_tag = namespace["NATIVE_WINDOW_VISIBILITY_SOURCE"]
        self.assertIn(".optionOnScreenOnly", source)
        self.assertIn(".excludeDesktopElements", source)
        self.assertIn("kCGWindowOwnerPID", source)
        self.assertIn("kCGWindowNumber", source)
        self.assertNotIn("kCGWindowOwnerName", source)
        self.assertIn(source_tag, source)

        probe_root = self.root / "visibility-probe"
        probe_root.mkdir()
        compiler = "/Applications/Xcode.app/Contents/Developer/usr/bin/swiftc"
        sdk = "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk"
        calls = []

        def fake_run(*args, timeout=30, env=None):
            calls.append((args, timeout, env))
            if args[:3] == ("/usr/bin/xcrun", "--find", "swiftc"):
                return completed(list(args), 0, compiler.encode() + b"\n")
            if args[:5] == (
                "/usr/bin/xcrun",
                "--sdk",
                "macosx",
                "--show-sdk-path",
            ):
                return completed(list(args), 0, sdk.encode() + b"\n")
            if args[0] == compiler:
                output = Path(args[args.index("-o") + 1])
                output.write_bytes(b"fake-swift-probe")
                return completed(list(args), 0)
            payload = {
                "schema_version": 1,
                "source": source_tag,
                "status": "YES",
                "reason": "EXACT_PID_WINDOW_ON_SCREEN",
                "pid": 51,
                "window_id": 51,
                "pid_match": True,
                "window_match": True,
                "on_screen": True,
            }
            return completed(
                list(args),
                0,
                json.dumps(payload).encode("utf-8"),
            )

        with patch.dict(namespace, {"run": fake_run}):
            receipt = namespace["resolve_window_visibility"](
                probe_root,
                51,
                51,
                {"pid": 51, "window_id": 51},
            )
        self.assertEqual(receipt["status"], "YES")
        self.assertEqual(receipt["source"], source_tag)
        self.assertTrue(receipt["pid_match"])
        self.assertTrue(receipt["window_match"])
        self.assertTrue(receipt["on_screen"])
        compiled = [call for call in calls if call[0][0] == compiler]
        self.assertEqual(len(compiled), 1)
        self.assertEqual(compiled[0][0][1:3], ("-sdk", sdk))
        self.assertIn("-module-cache-path", compiled[0][0])
        self.assertLessEqual(compiled[0][1], namespace["NATIVE_VISIBILITY_COMPILE_TIMEOUT_SECONDS"])
        probe = calls[-1]
        self.assertEqual(probe[0][-2:], ("51", "51"))
        self.assertLessEqual(probe[1], namespace["NATIVE_VISIBILITY_PROBE_TIMEOUT_SECONDS"])
        self.assertTrue(
            all(
                value is None
                or source_tag in str(value)
                or probe_root.name in str(value)
                or str(value).startswith("/Applications/Xcode.app/")
                or value in {"/usr/bin:/bin:/usr/sbin:/sbin"}
                for value in (probe[2] or {}).values()
            )
        )

    def test_guest_helper_preserves_cua_positive_without_native_probe(self):
        namespace = self.guest_helper_namespace()
        calls = []
        receipt = namespace["resolve_window_visibility"](
            self.root,
            51,
            51,
            {"pid": 51, "window_id": 51, "visible": True},
            run=lambda *args, **_kwargs: calls.append(args),
        )
        self.assertEqual(receipt["status"], "YES")
        self.assertEqual(receipt["source"], "cua_list_windows_bool")
        self.assertTrue(receipt["on_screen"])
        self.assertEqual(calls, [])

    def test_guest_helper_visibility_probe_uses_exact_fail_closed_exit_codes(self):
        namespace = self.guest_helper_namespace()
        source_tag = namespace["NATIVE_WINDOW_VISIBILITY_SOURCE"]
        compiler = "/Applications/Xcode.app/Contents/Developer/usr/bin/swiftc"
        sdk = "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk"

        def receipt(status, **overrides):
            value = {
                "schema_version": 1,
                "source": source_tag,
                "status": status,
                "reason": (
                    "EXACT_PID_WINDOW_ON_SCREEN"
                    if status == "YES"
                    else "EXACT_PID_WINDOW_NOT_ON_SCREEN"
                    if status == "NO"
                    else "WINDOW_LIST_UNVERIFIED"
                ),
                "pid": 51,
                "window_id": 51,
                "pid_match": status == "YES",
                "window_match": status == "YES",
                "on_screen": status == "YES",
            }
            value.update(overrides)
            return value

        cases = {
            "compiler-find-failed": receipt("CANNOT_VERIFY"),
            "sdk-find-failed": receipt("CANNOT_VERIFY"),
            "compiler-failed": receipt("CANNOT_VERIFY"),
            "compiler-timeout": receipt("CANNOT_VERIFY"),
            "probe-no": receipt("NO"),
            "probe-timeout": receipt("CANNOT_VERIFY"),
            "spoofed-yes": receipt("YES", pid=52),
            "spoofed-window": receipt("YES", window_id=52),
            "wrong-probe-exit": receipt("NO"),
        }

        def fake_run(mode):
            def run(*args, timeout=30, env=None):
                if mode == "compiler-find-failed" and args[:3] == (
                    "/usr/bin/xcrun",
                    "--find",
                    "swiftc",
                ):
                    return completed(list(args), 1)
                if args[:3] == ("/usr/bin/xcrun", "--find", "swiftc"):
                    return completed(list(args), 0, compiler.encode() + b"\n")
                if args[:5] == (
                    "/usr/bin/xcrun",
                    "--sdk",
                    "macosx",
                    "--show-sdk-path",
                ):
                    if mode == "sdk-find-failed":
                        return completed(list(args), 1)
                    return completed(list(args), 0, sdk.encode() + b"\n")
                if args[0] == compiler:
                    if mode == "compiler-failed":
                        return completed(list(args), 1)
                    if mode == "compiler-timeout":
                        raise subprocess.TimeoutExpired(list(args), timeout)
                    output = Path(args[args.index("-o") + 1])
                    output.write_bytes(b"fake-swift-probe")
                    return completed(list(args), 0)
                if mode == "probe-timeout":
                    raise subprocess.TimeoutExpired(list(args), timeout)
                status = "NO" if mode == "probe-no" else "YES"
                payload = cases[mode]
                if mode == "wrong-probe-exit":
                    payload = cases["probe-no"]
                return completed(
                    list(args),
                    3 if status == "NO" and mode != "wrong-probe-exit" else 0,
                    json.dumps(payload).encode("utf-8"),
                )

            return run

        for mode, expected in cases.items():
            with self.subTest(mode=mode):
                expected_status = (
                    "YES"
                    if mode == "spoofed-yes"
                    else expected["status"]
                )
                if mode in {"spoofed-yes", "spoofed-window"}:
                    expected_status = "CANNOT_VERIFY"
                if mode == "wrong-probe-exit":
                    expected_status = "CANNOT_VERIFY"
                receipt_result = namespace["resolve_window_visibility"](
                    self.root,
                    51,
                    51,
                    {"pid": 51, "window_id": 51},
                    run=fake_run(mode),
                )
                self.assertEqual(receipt_result["status"], expected_status)
                self.assertEqual(receipt_result["source"], source_tag)
                self.assertNotIn("owner_name", receipt_result)


if __name__ == "__main__":
    unittest.main()
