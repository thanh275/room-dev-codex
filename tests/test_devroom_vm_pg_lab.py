from datetime import datetime, timedelta, timezone
import hashlib
import inspect
import secrets
import shutil
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import devroom_vm_job as vm
import devroom_vm_pg_lab as pg


def original_failure_fixture():
    """Model the required receipt shape without reading a private task history."""
    actions = [
        ('guest-agent-ready', 1), ('guest-agent-ready', 1), ('guest-agent-ready', 0),
        ('make-workspace', 0), ('push-runner', 0), ('cleanup-process-scan', 1),
    ]
    return {
        'reservation_id': 'r1', 'scope': {}, 'status': 'CLEANUP_PENDING',
        'published': {}, 'transport_completed': True, 'release_cleanup_proven': False,
        'oracles': {
            'recipe': pg.RECIPE_ID, 'passed': False, 'cleanup': 'PENDING', 'error': 'TimeoutExpired',
            'actions': [dict(case=name, exit=code, elapsed_ms=1) for name, code in actions],
            'capabilities': dict(arch='arm64', inputs='single-pinned-official-archive',
                                 network='fresh-loopback-namespace', platform='ubuntu',
                                 postgres_version='14.24', role='qa', tls_only=True),
            'provenance': dict(archive_sha256=pg.ARCHIVE_SHA256, archive_url=pg.ARCHIVE_URL,
                               guest_script_sha256=pg.ORIGINAL_RUNNER_SCRIPT_SHA256),
            'transfer_integrity': {
                'archive': dict(bytes=pg.ARCHIVE_BYTES, sha256=pg.ARCHIVE_SHA256,
                                verified_before_extraction=False),
                'script': dict(bytes=pg.ORIGINAL_RUNNER_SCRIPT_BYTES, sha256=pg.ORIGINAL_RUNNER_SCRIPT_SHA256,
                               verified_before_execution=False),
            },
        },
    }


class PgLabContractTest(unittest.TestCase):
    def setUp(self):
        self.packet = {
            'task_id': pg.EXPECTED_TASK_ID,
            'project_id': pg.EXPECTED_PROJECT_ID,
            'attempt': 1,
            'role': 'qa',
            'provider': 'deepseek',
            'lab': {'runner': vm.UBUNTU_UUID},
            'vm_job': {
                'recipe': pg.RECIPE_ID,
                'protocol': vm.PROTOCOL,
                'expires_at': (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat(),
                'outputs': [pg.SUMMARY_NAME],
                'pinned_inputs': [{
                    'name': pg.ARCHIVE_NAME,
                    'path': pg.ARCHIVE_INPUT_PATH,
                    'sha256': pg.ARCHIVE_SHA256,
                }],
            },
        }

    def validate(self):
        return pg.validate_packet(
            self.packet,
            expected_uuid=vm.UBUNTU_UUID,
            expected_env=vm.UBUNTU_ENV,
        )

    def test_pinned_dependency_and_process_scripts_are_unchanged(self):
        expected = {'DEPS_RUNNER': 'e965c5a55c853bff6104feec59bf364912599f2894de8e06c9e2fa566f4bbc17', 'PROCESS_SCAN': 'f595f936086dc489cbfebde7e5a9b5c65b1d5300f911d01e76d6588b15a29da2', 'DEPS_PROCESS_SCAN': '7879b15e8a13394964244141f3c25f14e7d48038ac8ab67bf983606b055eec28'}
        for key, sha in expected.items():
            with self.subTest(payload=key):
                self.assertEqual(hashlib.sha256(getattr(pg, key).encode()).hexdigest(), sha)

    def test_exact_packet_and_recipe_are_qa_only(self):
        self.assertTrue(self.validate())
        retry_packet = json.loads(json.dumps(self.packet))
        retry_packet['task_id'] = pg.RETRY_TASK_ID
        self.assertTrue(
            pg.validate_packet(
                retry_packet,
                expected_uuid=vm.UBUNTU_UUID,
                expected_env=vm.UBUNTU_ENV,
            )
        )
        deps_packet = json.loads(json.dumps(self.packet))
        deps_packet['task_id'] = pg.DEPS_TASK_ID
        self.assertTrue(
            pg.validate_packet(
                deps_packet,
                expected_uuid=vm.UBUNTU_UUID,
                expected_env=vm.UBUNTU_ENV,
            )
        )
        self.assertEqual(
            pg.ALLOWED_TASK_IDS,
            frozenset({
                pg.EXPECTED_TASK_ID,
                'AUDIT-V2-UBUNTU-PG-RETRY',
                'AUDIT-V2-UBUNTU-PG-DEPS',
                'AUDIT-V2-UBUNTU-PG-DEPS-VERIFY',
            }),
        )
        self.assertEqual(vm.RECIPES[pg.RECIPE_ID], (
            vm.UBUNTU_UUID, vm.UBUNTU_ENV, {'qa'}, {pg.SUMMARY_NAME},
        ))
        self.packet['role'] = 'developer'
        with self.assertRaisesRegex(pg.PgLabError, 'PG_LAB_QA_ROLE_REQUIRED'):
            self.validate()

    def test_only_exact_retry_alias_is_accepted(self):
        for task_id in (
            'AUDIT-V2-UBUNTU-PG-RETRY-2',
            'AUDIT-V2-UBUNTU-PG-RETRY-EXTRA',
            'AUDIT-V2-UBUNTU-PG-RETRY ',
            'AUDIT-V2-UBUNTU-PG-RETRYY',
            'audit-v2-ubuntu-pg-retry',
            ['AUDIT-V2-UBUNTU-PG-RETRY'],
        ):
            with self.subTest(task_id=task_id):
                packet = json.loads(json.dumps(self.packet))
                packet['task_id'] = task_id
                with self.assertRaisesRegex(pg.PgLabError, 'PG_LAB_SCOPE_MISMATCH'):
                    pg.validate_packet(
                        packet,
                        expected_uuid=vm.UBUNTU_UUID,
                        expected_env=vm.UBUNTU_ENV,
                    )

    def test_retry_uses_fixed_guest_workspace_and_transfer_contract(self):
        retry_packet = json.loads(json.dumps(self.packet))
        retry_packet['task_id'] = pg.RETRY_TASK_ID
        retry_packet['attempt'] = 1
        with patch.object(pg.secrets, 'token_hex', return_value='0123456789abcdef'):
            workspace = pg._workspace_path(retry_packet)
        self.assertEqual(
            workspace,
            '/tmp/PHONG-DEV-AUDIT-V2-UBUNTU-PG-A1-0123456789abcdef',
        )
        self.assertRegex(workspace, pg.WORKSPACE_NAME_RE)
        self.assertIn('_workspace_path(packet)', inspect.getsource(pg.execute))
        retry_packet['vm_job']['pinned_inputs'][0]['sha256'] = '0' * 64
        with self.assertRaisesRegex(pg.PgLabError, 'PG_LAB_PINNED_INPUT_MISMATCH'):
            pg.validate_packet(
                retry_packet,
                expected_uuid=vm.UBUNTU_UUID,
                expected_env=vm.UBUNTU_ENV,
            )

    def test_wrong_task_project_recipient_and_outputs_fail(self):
        changes = (
            ('task_id', 'AUDIT-V2-LINUX-PG-ADAPTER', 'PG_LAB_SCOPE_MISMATCH'),
            ('project_id', 'other-project', 'PG_LAB_SCOPE_MISMATCH'),
        )
        for field, value, error in changes:
            with self.subTest(field=field):
                packet = json.loads(json.dumps(self.packet))
                packet[field] = value
                with self.assertRaisesRegex(pg.PgLabError, error):
                    pg.validate_packet(
                        packet,
                        expected_uuid=vm.UBUNTU_UUID,
                        expected_env=vm.UBUNTU_ENV,
                    )
        with self.assertRaisesRegex(pg.PgLabError, 'PG_LAB_RECIPE_ENVIRONMENT_MISMATCH'):
            pg.validate_packet(
                self.packet,
                expected_uuid=vm.WINDOWS_UUID,
                expected_env=vm.UBUNTU_ENV,
            )
        self.packet['lab']['runner'] = vm.WINDOWS_UUID
        with self.assertRaisesRegex(pg.PgLabError, 'PG_LAB_RECIPIENT_MISMATCH'):
            self.validate()
        self.packet['lab']['runner'] = vm.UBUNTU_UUID
        self.packet['vm_job']['outputs'] = []
        with self.assertRaisesRegex(pg.PgLabError, 'PG_LAB_OUTPUT_MISMATCH'):
            self.validate()

    def test_hostile_vm_job_fields_and_owner_paths_are_rejected(self):
        hostile = (
            {'command': 'uname -a'},
            {'workspace': '/tmp/owner'},
            {'port': 5432},
            {'inputs': [{'name': 'owner.sql', 'path': 'owner.sql'}]},
        )
        for addition in hostile:
            with self.subTest(addition=addition):
                packet = json.loads(json.dumps(self.packet))
                packet['vm_job'].update(addition)
                with self.assertRaisesRegex(pg.PgLabError, 'PG_LAB_VM_JOB_KEYS'):
                    pg.validate_packet(
                        packet,
                        expected_uuid=vm.UBUNTU_UUID,
                        expected_env=vm.UBUNTU_ENV,
                    )

    def test_pinned_archive_is_exactly_one_exact_shape_and_digest(self):
        variants = (
            ({}, 'PG_LAB_PINNED_INPUT_REQUIRED'),
            ({'pinned_inputs': []}, 'PG_LAB_PINNED_INPUT_REQUIRED'),
            ({'pinned_inputs': self.packet['vm_job']['pinned_inputs'] * 2},
             'PG_LAB_PINNED_INPUT_REQUIRED'),
            ({'pinned_inputs': [{
                **self.packet['vm_job']['pinned_inputs'][0],
                'name': 'postgresql-latest.tar.bz2',
            }]}, 'PG_LAB_PINNED_INPUT_MISMATCH'),
            ({'pinned_inputs': [{
                **self.packet['vm_job']['pinned_inputs'][0],
                'path': 'postgresql-14.24.tar.bz2',
            }]}, 'PG_LAB_PINNED_INPUT_MISMATCH'),
            ({'pinned_inputs': [{
                **self.packet['vm_job']['pinned_inputs'][0],
                'sha256': pg.ARCHIVE_SHA256.upper(),
            }]}, 'PG_LAB_PINNED_INPUT_MISMATCH'),
            ({'pinned_inputs': [{
                **self.packet['vm_job']['pinned_inputs'][0],
                'command': 'tar -xf',
            }]}, 'PG_LAB_PINNED_INPUT_SHAPE'),
        )
        for change, error in variants:
            with self.subTest(change=change):
                packet = json.loads(json.dumps(self.packet))
                packet['vm_job'].pop('pinned_inputs', None)
                packet['vm_job'].update(change)
                with self.assertRaisesRegex(pg.PgLabError, error):
                    pg.validate_packet(
                        packet,
                        expected_uuid=vm.UBUNTU_UUID,
                        expected_env=vm.UBUNTU_ENV,
                    )

    def test_job_requires_pinned_archive_before_snapshot(self):
        del self.packet['vm_job']['pinned_inputs']
        job = vm.Job(Path('/tmp/root'), self.packet)
        with self.assertRaisesRegex(vm.JobError, 'PG_LAB_PINNED_INPUT_REQUIRED'):
            job.validate()

    def test_static_provenance_and_scalar_summary_contract(self):
        self.assertEqual(pg.EXPECTED_RUNNER_UUID, vm.UBUNTU_UUID)
        self.assertEqual(pg.EXPECTED_LAB_ENVIRONMENT, vm.UBUNTU_ENV)
        self.assertEqual(
            inspect.getsource(pg).count('GUEST_SCRIPT_SHA256 ='),
            1,
        )
        self.assertEqual(
            pg.ARCHIVE_SHA256,
            'a7fa7ed3d558172355f51406097a7bd4f6b473be80f311ef7cda96bf383d8897',
        )
        self.assertEqual(
            pg.ORIGINAL_RUNNER_SCRIPT_SHA256,
            'ddb520262d3f59d139b6e9884c60c98aa8d8e1c1e29e3b46db9a1cab030db7a4',
        )
        self.assertEqual(pg.ORIGINAL_RUNNER_SCRIPT_BYTES, 11033)
        self.assertEqual(pg.GUEST_SCRIPT_SHA256, pg.ORIGINAL_RUNNER_SCRIPT_SHA256)
        self.assertEqual(len(pg.GUEST_SCRIPT.encode()), pg.ORIGINAL_RUNNER_SCRIPT_BYTES)
        recovery_source = (
            inspect.getsource(vm._pg_original_receipt)
            + inspect.getsource(vm._pg_workspace_proof)
        )
        self.assertIn('PG_ORIGINAL_RUNNER_SHA256', recovery_source)
        self.assertNotIn('PG_GUEST_SCRIPT', recovery_source)
        self.assertEqual(
            pg.GUEST_SCRIPT_SHA256,
            hashlib.sha256(pg.GUEST_SCRIPT.encode()).hexdigest(),
        )
        self.assertIn('--with-openssl', pg.GUEST_SCRIPT)
        self.assertIn('sslmode=verify-full', pg.GUEST_SCRIPT)
        self.assertIn('make', pg.GUEST_SCRIPT)
        self.assertIn('-j2', pg.GUEST_SCRIPT)
        self.assertIn('--kill-after=10s', pg.GUEST_SCRIPT)
        self.assertIn('sha256sum', pg.GUEST_SCRIPT)
        self.assertIn('postgresql-14.24.tar.bz2', pg.GUEST_SCRIPT)
        self.assertNotIn('curl', pg.GUEST_SCRIPT)
        self.assertNotIn('wget', pg.GUEST_SCRIPT)
        self.assertNotIn('http://', pg.GUEST_SCRIPT)
        self.assertNotIn('https://', pg.GUEST_SCRIPT)
        self.assertNotIn('ftp.', pg.GUEST_SCRIPT)
        self.assertIn('int(name) == own', pg.PROCESS_SCAN)
        self.assertIn('A[1-9][0-9]*-[0-9a-f]{16}', pg.PROCESS_SCAN)
        self.assertIn('process_scan, workspace)', inspect.getsource(pg._cleanup))
        self.assertNotIn('PROCESS_SCAN, \'--\'', inspect.getsource(pg._cleanup))
        self.assertNotIn('key.txt', pg.GUEST_SCRIPT)
        self.assertNotIn('telegram', pg.GUEST_SCRIPT.lower())
        bash = subprocess.run(
            ['/bin/bash', '-n'],
            input=pg.GUEST_SCRIPT.encode(),
            capture_output=True,
            check=False,
        )
        self.assertEqual(bash.returncode, 0, bash.stderr.decode())
        success = {
            'architecture': 'aarch64',
            'invalid_ca_rejected': True,
            'invalid_host_rejected': True,
            'postgres_version': pg.POSTGRES_VERSION,
            'postgres_version_num': pg.POSTGRES_VERSION_NUM,
            'recipe': pg.RECIPE_ID,
            'restart_persistence': True,
            'schema_version': 1,
            'source': 'official-source',
            'ssl': True,
            'status': 'PASS',
            'tls_only': True,
        }
        self.assertEqual(pg._parse_summary(json.dumps(success).encode()), success)
        hostile = {**success, 'rows': ['sensitive']}
        with self.assertRaisesRegex(pg.PgLabError, 'PG_LAB_SUMMARY_KEYS'):
            pg._parse_summary(json.dumps(hostile).encode())

    def test_stage_and_real_ownership_branch_are_static_and_spoof_resistant(self):
        script = pg.GUEST_SCRIPT
        self.assertIn('STAGE=${2:-entry}', script)
        self.assertIn('unset PG_LAB_NETNS_READY PG_LAB_STAGE', script)
        self.assertNotIn('READY=', script)
        self.assertIn('/bin/sh "$0" "$WORK" netns', script)
        self.assertIn('/bin/sh "$0" "$WORK" nobody', script)
        self.assertIn("[ \"$(/usr/bin/stat -c '%u:%a' -- \"$WORK\")\" = '0:755' ]", script)
        self.assertIn('65534:700', script)

    def test_chunk_assembler_handles_both_exact_workspace_prefixes(self):
        for prefix in (pg.WORKSPACE_PREFIX, pg.DEPS_WORKSPACE_PREFIX):
            raw = f"{prefix}1-{secrets.token_hex(8)}"
            workspace = Path(raw)
            workspace.mkdir(mode=0o700)
            self.addCleanup(shutil.rmtree, workspace)
            chunk = '.runner.sh.part-0000-00'
            (workspace / chunk).write_bytes(b'fixture')
            command = [sys.executable, '-c', pg.ASSEMBLE_CHUNKS]
            result = subprocess.run([*command, raw, 'runner.sh', chunk], check=False)
            self.assertEqual(result.returncode, 0)
            self.assertEqual((workspace / 'runner.sh').read_bytes(), b'fixture')
        unknown = f"/tmp/PHONG-DEV-OTHER-A1-{secrets.token_hex(8)}"
        rejected = subprocess.run([*command, unknown, 'runner.sh', chunk], check=False)
        self.assertEqual(rejected.returncode, 2)

    def test_dependency_alias_is_exact_versioned_and_task_local(self):
        packet = json.loads(json.dumps(self.packet))
        packet['task_id'] = pg.DEPS_TASK_ID
        self.assertTrue(
            pg.validate_packet(
                packet,
                expected_uuid=vm.UBUNTU_UUID,
                expected_env=vm.UBUNTU_ENV,
            )
        )
        self.assertIsNone(vm.Job(Path('/tmp/pg-deps-job-root'), packet).validate())
        with patch.object(pg.secrets, 'token_hex', return_value='0123456789abcdef'):
            workspace = pg._workspace_path(packet)
        self.assertEqual(
            workspace,
            '/tmp/PHONG-DEV-AUDIT-V2-UBUNTU-PG-DEPS-A1-0123456789abcdef',
        )
        self.assertRegex(workspace, pg.DEPS_WORKSPACE_NAME_RE)
        self.assertNotRegex(workspace, pg.WORKSPACE_NAME_RE)
        self.assertEqual(
            pg.PACKAGE_VERSIONS,
            {
                'make': '4.3-4.1build2',
                'bzip2': '1.0.8-5.1',
                'libssl-dev': '3.0.13-0ubuntu3',
            },
        )
        self.assertEqual(pg.PACKAGE_ORDER, ('make', 'bzip2', 'libssl-dev'))
        self.assertEqual(
            pg.PACKAGE_SHA256,
            {
                'make': '3bbbf5d426bc68fc232fc4e20f135aaf3eb76a514839acf82eeffa0dce9c81d4',
                'bzip2': 'beb46a881ba69d7566f76049ae51ef6ed4ce5ebfa6282e58e729d74cf8304dc9',
                'libssl-dev': '6de1d5fba4be658601fa100af502d968158409e2b256fd12cbc18e093bc69240',
            },
        )
        self.assertEqual(pg.DEPENDENCY_SOURCE, 'https://ports.ubuntu.com/ubuntu-ports')
        self.assertEqual(pg.DEPENDENCY_SUITE, 'noble')
        self.assertEqual(pg.DEPENDENCY_KEYRING, '/usr/share/keyrings/ubuntu-archive-keyring.gpg')

        runner, digest = pg._runner_for_packet(packet)
        self.assertEqual(runner, pg.DEPS_RUNNER)
        self.assertEqual(digest, pg.DEPS_RUNNER_SHA256)
        self.assertEqual(digest, hashlib.sha256(runner.encode()).hexdigest())
        self.assertNotEqual(digest, pg.ORIGINAL_RUNNER_SCRIPT_SHA256)
        self.assertEqual(
            len(pg.GUEST_SCRIPT.encode()),
            pg.ORIGINAL_RUNNER_SCRIPT_BYTES,
        )
        self.assertEqual(
            hashlib.sha256(pg.GUEST_SCRIPT.encode()).hexdigest(),
            pg.ORIGINAL_RUNNER_SCRIPT_SHA256,
        )

        script = pg.DEPS_RUNNER
        self.assertIn('STAGE=${2:-entry}', script)
        self.assertLess(
            script.index('/bin/sh "$0" "$WORK" acquire'),
            script.index('"$UNSHARE" --net --'),
        )
        self.assertIn('--reuid=65534 --regid=65534 --clear-groups --no-new-privs', script)
        self.assertIn(
            'deb [arch=arm64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] '
            'https://ports.ubuntu.com/ubuntu-ports noble main',
            script,
        )
        self.assertNotIn('noble-updates', script)
        self.assertNotIn('noble-security', script)
        self.assertNotIn('universe', script)
        self.assertIn('Dir::Etc::parts "-"', script)
        self.assertIn('Dir::Etc::sourceparts "-"', script)
        self.assertIn('APT::Get::List-Cleanup "false"', script)
        self.assertIn('Acquire::http::Proxy ""', script)
        self.assertIn('Acquire::https::Proxy ""', script)
        self.assertIn('APT::Get::AllowUnauthenticated "false"', script)
        self.assertIn('-o Debug::NoLocking=true update', script)
        self.assertIn('download "$package=$version"', script)
        self.assertIn('dpkg-deb', script)
        self.assertIn('-x "$APT_DL/$deb" "$DEP_ROOT"', script)
        self.assertIn('DEPENDENCY_PACKAGE_HASH_MISMATCH', script)
        self.assertIn('DEPENDENCY_PACKAGE_METADATA_HASH_MISMATCH', script)
        self.assertIn('DEPENDENCY_MAKE_MISSING', script)
        self.assertIn('DEPENDENCY_BZIP2_MISSING', script)
        self.assertIn('DEPENDENCY_OPENSSL_HEADERS_MISSING', script)
        self.assertIn('DEPENDENCY_IP_MISSING', script)
        self.assertIn('DEPENDENCY_UNSHARE_MISSING', script)
        self.assertIn('DEPENDENCY_SETPRIV_MISSING', script)
        self.assertIn('CPPFLAGS="-I$DEPS/root/usr/include -I$DEPS/root/usr/include/aarch64-linux-gnu"', script)
        self.assertIn(
            'LDFLAGS="-L$DEPS/root/usr/lib/aarch64-linux-gnu '
            '-L/usr/lib/aarch64-linux-gnu"',
            script,
        )
        self.assertIn('--with-openssl', script)
        self.assertIn('sslmode=verify-full', script)
        self.assertIn('"$MAKE" -C "$SRC" -j2', script)
        self.assertIn('"$UNSHARE" --net --', script)
        self.assertNotIn('apt-get install', script)
        self.assertNotIn('apt install', script)
        self.assertNotIn('dpkg -i', script)
        self.assertNotIn('dpkg --install', script)
        self.assertNotIn('trusted=yes', script)
        self.assertNotIn('curl ', script)
        self.assertNotIn('wget ', script)
        self.assertNotIn('http://', script)
        self.assertNotIn('key.txt', script)
        self.assertNotIn('telegram', script.lower())
        bash = subprocess.run(
            ['/bin/bash', '-n'],
            input=script.encode(),
            capture_output=True,
            check=False,
        )
        self.assertEqual(bash.returncode, 0, bash.stderr.decode())

    def test_dependency_summary_accepts_only_exact_signed_provenance(self):
        dependencies = {
            'component': pg.DEPENDENCY_COMPONENT,
            'packages': [
                {
                    'name': 'make',
                    'sha256': pg.PACKAGE_SHA256['make'],
                    'version': pg.PACKAGE_VERSIONS['make'],
                },
                {
                    'name': 'libssl-dev',
                    'sha256': pg.PACKAGE_SHA256['libssl-dev'],
                    'version': pg.PACKAGE_VERSIONS['libssl-dev'],
                },
            ],
            'source': pg.DEPENDENCY_SOURCE,
            'suite': pg.DEPENDENCY_SUITE,
        }
        success = {
            'architecture': 'aarch64',
            'dependencies': dependencies,
            'invalid_ca_rejected': True,
            'invalid_host_rejected': True,
            'postgres_version': pg.POSTGRES_VERSION,
            'postgres_version_num': pg.POSTGRES_VERSION_NUM,
            'recipe': pg.RECIPE_ID,
            'restart_persistence': True,
            'schema_version': 1,
            'source': 'official-source',
            'ssl': True,
            'status': 'PASS',
            'tls_only': True,
        }
        self.assertEqual(
            pg._parse_summary(json.dumps(success).encode(), task_id=pg.DEPS_TASK_ID),
            success,
        )
        variants = (
            {**dependencies, 'source': 'https://example.invalid/ubuntu'},
            {**dependencies, 'suite': 'noble-updates'},
            {
                **dependencies,
                'packages': [{
                    'name': 'curl',
                    'sha256': pg.PACKAGE_SHA256['make'],
                    'version': '1',
                }],
            },
            {
                **dependencies,
                'packages': [{
                    'name': 'make',
                    'sha256': pg.PACKAGE_SHA256['make'],
                    'version': 'latest',
                }],
            },
            {
                **dependencies,
                'packages': [{
                    'name': 'make',
                    'sha256': '0' * 64,
                    'version': pg.PACKAGE_VERSIONS['make'],
                }],
            },
        )
        for changed in variants:
            with self.subTest(changed=changed):
                hostile = {**success, 'dependencies': changed}
                with self.assertRaisesRegex(
                    pg.PgLabError,
                    'PG_LAB_DEPENDENCY_PROVENANCE_INVALID',
                ):
                    pg._parse_summary(
                        json.dumps(hostile).encode(),
                        task_id=pg.DEPS_TASK_ID,
                    )

    def test_existing_vm_job_snapshot_contract_is_reused(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        source = root / 'tasks' / pg.EXPECTED_TASK_ID / pg.ARCHIVE_INPUT_PATH
        source.parent.mkdir(parents=True)
        payload = b'pinned-archive-fixture'
        source.write_bytes(payload)
        digest = hashlib.sha256(payload).hexdigest()
        packet = json.loads(json.dumps(self.packet))
        packet['vm_job']['pinned_inputs'][0]['sha256'] = digest
        (root / 'tasks/runtime').mkdir()
        with patch.object(pg, 'ARCHIVE_SHA256', digest):
            job = vm.Job(root, packet)
            job.validate()
            with vm.open_dir(
                root,
                ('tasks', 'runtime', 'vm-jobs', job.task_id, 'attempt-1'),
                create=True,
            ) as private:
                snapshot = vm.snapshot_inputs(job, private)
                self.assertEqual(set(snapshot), {pg.ARCHIVE_NAME})
                self.assertEqual(snapshot[pg.ARCHIVE_NAME].read_bytes(), payload)
                self.assertTrue(snapshot[pg.ARCHIVE_NAME].is_relative_to(job.private))


class FakeQga:
    def __init__(
        self,
        summary,
        *,
        runner_exit=0,
        runner_timeout=False,
        mkdir_timeout=False,
        cleanup_scan_exit=0,
        integrity_script_sha256=pg.GUEST_SCRIPT_SHA256,
        integrity_archive_sha256=pg.ARCHIVE_SHA256,
        push_timeout_once=None,
        push_timeout_always=None,
    ):
        self.summary = summary
        self.runner_exit = runner_exit
        self.runner_timeout = runner_timeout
        self.mkdir_timeout = mkdir_timeout
        self.cleanup_scan_exit = cleanup_scan_exit
        self.integrity_script_sha256 = integrity_script_sha256
        self.integrity_archive_sha256 = integrity_archive_sha256
        self.push_timeout_once = push_timeout_once
        self.push_timeout_always = push_timeout_always
        self.calls = []
        self.uploaded = {}
        self.power = 'stopped'

    def __call__(self, *args, timeout=None, data=None):
        self.calls.append((args, timeout, data))
        if args[0] == 'status':
            return subprocess.CompletedProcess(args, 0, (self.power + '\n').encode(), b'')
        if args[0] == 'start':
            self.power = 'started'
            return subprocess.CompletedProcess(args, 0, b'started\n', b'')
        if args[0] == 'stop':
            self.power = 'stopped'
            return subprocess.CompletedProcess(args, 0, b'stopped\n', b'')
        if args[:2] == ('file', 'push'):
            remote = args[4]
            name = remote.rsplit('/', 1)[1]
            if self.push_timeout_always and self.push_timeout_always in remote:
                raise subprocess.TimeoutExpired(args, timeout)
            if (self.push_timeout_once
                    and self.push_timeout_once in remote
                    and not getattr(self, 'push_timeout_used', False)):
                self.push_timeout_used = True
                raise subprocess.TimeoutExpired(args, timeout)
            if '.part-' in name:
                destination = name[1:].split('.part-', 1)[0]
                self.uploaded[destination] = self.uploaded.get(destination, 0) + len(data)
            return subprocess.CompletedProcess(args, 0, b'', b'')
        if args[:2] == ('file', 'pull'):
            return subprocess.CompletedProcess(args, 0, self.summary, b'')
        command = args[4:]
        if command[:1] == ('/usr/bin/python3',):
            exit_code = self.cleanup_scan_exit if command[2] == pg.PROCESS_SCAN else 0
            return subprocess.CompletedProcess(args, exit_code, b'', b'')
        if command[:1] == ('/usr/bin/uname',):
            return subprocess.CompletedProcess(args, 0, b'aarch64\n', b'')
        if command[:1] == ('/usr/bin/stat',):
            if command[2] == '%s':
                return subprocess.CompletedProcess(
                    args,
                    0,
                    (str(self.uploaded.get(command[4].rsplit('/', 1)[1], 0)) + '\n').encode(),
                    b'',
                )
            return subprocess.CompletedProcess(
                args,
                0,
                b'0:755\n0:444\n0:444\n65534:700\n',
                b'',
            )
        if command[:2] == ('/usr/bin/sha256sum', '--'):
            output = (
                f'{self.integrity_script_sha256}  {command[2]}\n'
                f'{self.integrity_archive_sha256}  {command[3]}\n'
            ).encode()
            return subprocess.CompletedProcess(args, 0, output, b'')
        if command[:1] == ('/usr/bin/mkdir',) and self.mkdir_timeout:
            raise subprocess.TimeoutExpired(args, timeout)
        if command[:1] == ('/bin/sh',) and self.runner_timeout:
            raise subprocess.TimeoutExpired(args, timeout)
        if command[:1] == ('/bin/sh',):
            return subprocess.CompletedProcess(args, self.runner_exit, b'', b'')
        return subprocess.CompletedProcess(args, 0, b'', b'')


class PgLabExecutionTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.attempt_dir = Path(tmp.name).resolve()
        self.packet = {
            'task_id': pg.EXPECTED_TASK_ID,
            'project_id': pg.EXPECTED_PROJECT_ID,
            'attempt': 1,
            'role': 'qa',
            'provider': 'deepseek',
            'lab': {'runner': vm.UBUNTU_UUID},
            'vm_job': {
                'recipe': pg.RECIPE_ID,
                'protocol': vm.PROTOCOL,
                'expires_at': (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat(),
                'outputs': [pg.SUMMARY_NAME],
                'pinned_inputs': [{
                    'name': pg.ARCHIVE_NAME,
                    'path': pg.ARCHIVE_INPUT_PATH,
                    'sha256': pg.ARCHIVE_SHA256,
                }],
            },
        }
        self.archive_payload = b'pinned-official-archive-fixture'
        self.archive_sha256 = hashlib.sha256(self.archive_payload).hexdigest()
        self.packet['vm_job']['pinned_inputs'][0]['sha256'] = self.archive_sha256
        self.archive_path = self.attempt_dir / 'private-input'
        self.archive_path.write_bytes(self.archive_payload)
        self.success = {
            'architecture': 'aarch64',
            'invalid_ca_rejected': True,
            'invalid_host_rejected': True,
            'postgres_version': '14.24',
            'postgres_version_num': 140024,
            'recipe': pg.RECIPE_ID,
            'restart_persistence': True,
            'schema_version': 1,
            'source': 'official-source',
            'ssl': True,
            'status': 'PASS',
            'tls_only': True,
        }

    def context(self, native):
        return {
            'packet': self.packet,
            'uuid': vm.UBUNTU_UUID,
            'lab_environment': vm.UBUNTU_ENV,
            'attempt_dir': self.attempt_dir,
            'run_utm': native,
            'inputs': {pg.ARCHIVE_NAME: self.archive_path},
        }

    def run_execute(self, fake):
        with patch.object(pg, 'ARCHIVE_SHA256', self.archive_sha256):
            return pg.execute(self.context(fake))

    def test_direct_execute_rejects_caller_controlled_scope(self):
        context = self.context(lambda *args, **kwargs: self.fail('QGA called'))
        context['uuid'] = vm.WINDOWS_UUID
        with self.assertRaisesRegex(pg.PgLabError, 'PG_LAB_RECIPIENT_MISMATCH'):
            pg.execute(context)
        context['uuid'] = vm.UBUNTU_UUID
        context['lab_environment'] = 'caller-controlled'
        with self.assertRaisesRegex(pg.PgLabError, 'PG_LAB_ENVIRONMENT_MISMATCH'):
            pg.execute(context)

    def test_success_pulls_scalar_summary_and_proves_cleanup(self):
        fake = FakeQga(
            (json.dumps(self.success) + '\n').encode(),
            integrity_archive_sha256=self.archive_sha256,
        )
        result = self.run_execute(fake)
        self.assertTrue(result['passed'])
        self.assertEqual(result['cleanup'], 'PASS')
        self.assertEqual(result['oracle'], self.success)
        self.assertEqual(result['provenance']['archive_sha256'], self.archive_sha256)
        self.assertEqual(result['transfer_integrity'], {
            'archive': {
                'bytes': len(self.archive_payload),
                'sha256': self.archive_sha256,
                'verified_before_extraction': True,
            },
            'script': {
                'bytes': len(pg.GUEST_SCRIPT.encode()),
                'sha256': pg.GUEST_SCRIPT_SHA256,
                'verified_before_execution': True,
            },
        })
        artifact = self.attempt_dir / pg.SUMMARY_NAME
        self.assertEqual(json.loads(artifact.read_text()), self.success)
        self.assertEqual(
            result['artifacts'][pg.SUMMARY_NAME]['sha256'],
            hashlib.sha256(artifact.read_bytes()).hexdigest(),
        )
        self.assertTrue(all(set(action) == {'case', 'exit', 'elapsed_ms'}
                            for action in result['actions']))
        push = [call for call in fake.calls if call[0][:2] == ('file', 'push')]
        self.assertGreaterEqual(len(push), 2)
        self.assertLessEqual(max(len(call[2]) for call in push), pg.TRANSFER_CHUNK_BYTES)
        self.assertEqual(
            b''.join(call[2] for call in push if '/.runner.sh.part-' in call[0][4]),
            pg.GUEST_SCRIPT.encode(),
        )
        self.assertEqual(
            b''.join(call[2] for call in push if f'/.{pg.ARCHIVE_NAME}.part-' in call[0][4]),
            self.archive_payload,
        )
        self.assertEqual(len({call[0][4] for call in push}), len(push))
        cleanup_cases = [
            action['case']
            for action in result['actions']
            if action['case'].startswith('cleanup-')
        ]
        self.assertEqual(cleanup_cases, [
            'cleanup-process-scan',
            'cleanup-files',
            'cleanup-verify',
        ])
        cases = [action['case'] for action in result['actions']]
        self.assertLess(
            cases.index('check-workspace'),
            cases.index('verify-transfer-integrity'),
        )
        self.assertLess(
            cases.index('verify-transfer-integrity'),
            cases.index('run-fixed-oracle'),
        )

    def test_dependency_alias_uses_versioned_runner_and_alias_cleanup_scan(self):
        packet = json.loads(json.dumps(self.packet))
        packet['task_id'] = pg.DEPS_TASK_ID
        success = {
            **self.success,
            'dependencies': {
                'component': pg.DEPENDENCY_COMPONENT,
                'packages': [],
                'source': pg.DEPENDENCY_SOURCE,
                'suite': pg.DEPENDENCY_SUITE,
            },
        }
        fake = FakeQga(
            (json.dumps(success) + '\n').encode(),
            integrity_archive_sha256=self.archive_sha256,
            integrity_script_sha256=pg.DEPS_RUNNER_SHA256,
        )
        context = self.context(fake)
        context['packet'] = packet
        with patch.object(pg, 'ARCHIVE_SHA256', self.archive_sha256):
            result = pg.execute(context)
        self.assertTrue(result['passed'])
        self.assertEqual(result['cleanup'], 'PASS')
        self.assertEqual(result['oracle'], success)
        self.assertEqual(
            result['provenance']['guest_script_sha256'],
            pg.DEPS_RUNNER_SHA256,
        )
        self.assertEqual(result['provenance']['dependency_versions'], pg.PACKAGE_VERSIONS)
        self.assertEqual(result['provenance']['dependency_sha256'], pg.PACKAGE_SHA256)
        pushes = [
            call for call in fake.calls
            if call[0][:2] == ('file', 'push') and '/.runner.sh.part-' in call[0][4]
        ]
        self.assertEqual(
            b''.join(call[2] for call in pushes),
            pg.DEPS_RUNNER.encode(),
        )
        workspace = json.loads((self.attempt_dir / 'workspace.json').read_text())['workspace']
        self.assertRegex(workspace, pg.DEPS_WORKSPACE_NAME_RE)
        cleanup_scan = [
            call[0]
            for call in fake.calls
            if len(call[0]) > 6 and call[0][:1] == ('exec',)
            and call[0][6] in {pg.PROCESS_SCAN, pg.DEPS_PROCESS_SCAN}
        ]
        self.assertEqual(len(cleanup_scan), 1)
        self.assertEqual(cleanup_scan[0][6], pg.DEPS_PROCESS_SCAN)

    def test_guest_transfer_digest_mismatch_never_executes_and_cleans_workspace(self):
        bad_digest = '0' * 64
        variants = (
            {'integrity_script_sha256': bad_digest},
            {'integrity_archive_sha256': bad_digest},
        )
        for variant in variants:
            with self.subTest(variant=variant):
                integrity = {'integrity_archive_sha256': self.archive_sha256}
                integrity.update(variant)
                fake = FakeQga(
                    (json.dumps(self.success) + '\n').encode(),
                    **integrity,
                )
                result = self.run_execute(fake)
                self.assertFalse(result['passed'])
                self.assertEqual(result['error'], 'PG_LAB_TRANSFER_INTEGRITY_MISMATCH')
                self.assertEqual(result['cleanup'], 'PASS')
                self.assertFalse(
                    result['transfer_integrity']['script']['verified_before_execution'],
                )
                self.assertFalse(
                    result['transfer_integrity']['archive']['verified_before_extraction'],
                )
                self.assertNotIn(
                    'run-fixed-oracle',
                    [action['case'] for action in result['actions']],
                )
                self.assertNotIn(
                    '/bin/sh',
                    [call[0][4] for call in fake.calls if call[0][:1] == ('exec',)],
                )
                self.assertFalse((self.attempt_dir / pg.SUMMARY_NAME).exists())

    def test_control_vm_integrated_fixture_uses_pinned_snapshot(self):
        root = self.attempt_dir / 'integrated-root'
        source = root / 'tasks' / pg.EXPECTED_TASK_ID / pg.ARCHIVE_INPUT_PATH
        source.parent.mkdir(parents=True)
        source.write_bytes(self.archive_payload)
        (root / 'tasks/runtime').mkdir()
        packet = json.loads(json.dumps(self.packet))
        packet['vm_job']['pinned_inputs'][0]['sha256'] = self.archive_sha256
        job = vm.Job(root, packet)
        admission = {
            'tasks': {
                pg.EXPECTED_TASK_ID: {
                    'project_id': pg.EXPECTED_PROJECT_ID,
                    'attempt': 1,
                    'lab_environment': vm.UBUNTU_ENV,
                    'packet_sha256': job.digest,
                },
            },
            'reservations': {
                'r1': {
                    'state': 'launched',
                    'task_id': pg.EXPECTED_TASK_ID,
                    'project_id': pg.EXPECTED_PROJECT_ID,
                    'attempt': 1,
                    'resource_claims': {f'lab:environment:{vm.UBUNTU_ENV}': 'EXCLUSIVE'},
                },
            },
        }
        (root / 'tasks/runtime/admission.json').write_text(json.dumps(admission))
        fake = FakeQga(
            (json.dumps(self.success) + '\n').encode(),
            integrity_archive_sha256=self.archive_sha256,
        )
        with patch.object(pg, 'ARCHIVE_SHA256', self.archive_sha256):
            with vm.locked(job) as private, vm.open_dir(
                job.task_dir,
                ('vm-job', 'attempt-1'),
                create=True,
            ) as public:
                receipt = vm.control_vm(
                    job,
                    private,
                    public,
                    fake,
                    pg.execute,
                    'r1',
                )
        self.assertEqual(receipt['status'], 'PASS')
        self.assertEqual(receipt['published'], {
            pg.SUMMARY_NAME: receipt['published'][pg.SUMMARY_NAME],
        })

    def test_guest_failure_keeps_capability_failure_separate_from_cleanup(self):
        error = {'error': 'POSTGRESQL_RESTART_FAILED', 'schema_version': 1, 'status': 'ERROR'}
        fake = FakeQga(
            (json.dumps(error) + '\n').encode(),
            runner_exit=2,
            integrity_archive_sha256=self.archive_sha256,
        )
        result = self.run_execute(fake)
        self.assertFalse(result['passed'])
        self.assertEqual(result['error'], 'POSTGRESQL_RESTART_FAILED')
        self.assertEqual(result['cleanup'], 'PASS')
        self.assertFalse((self.attempt_dir / pg.SUMMARY_NAME).exists())

    def test_cleanup_stays_pending_when_process_absence_is_unproven(self):
        fake = FakeQga(
            (json.dumps(self.success) + '\n').encode(),
            cleanup_scan_exit=1,
            integrity_archive_sha256=self.archive_sha256,
        )
        result = self.run_execute(fake)
        self.assertTrue(result['passed'])
        self.assertEqual(result['cleanup'], 'PENDING')

    def test_bounded_transfer_retries_only_with_new_chunk_names(self):
        payload = b'x' * (2 * pg.TRANSFER_CHUNK_BYTES + 17)
        digest = hashlib.sha256(payload).hexdigest()
        self.archive_payload = payload
        self.archive_sha256 = digest
        self.archive_path.write_bytes(payload)
        self.packet['vm_job']['pinned_inputs'][0]['sha256'] = digest
        fake = FakeQga(
            (json.dumps(self.success) + '\n').encode(),
            integrity_archive_sha256=digest,
            push_timeout_once=f'/.{pg.ARCHIVE_NAME}.part-0001-00',
        )
        result = self.run_execute(fake)
        self.assertTrue(result['passed'])
        pushes = [call[0][4] for call in fake.calls
                  if call[0][:2] == ('file', 'push')
                  and f'/.{pg.ARCHIVE_NAME}.part-' in call[0][4]]
        self.assertEqual(len(pushes), 4)
        self.assertEqual(len(set(pushes)), len(pushes))
        self.assertTrue(any(f'/.{pg.ARCHIVE_NAME}.part-0001-00' in path for path in pushes))
        self.assertTrue(any(f'/.{pg.ARCHIVE_NAME}.part-0001-01' in path for path in pushes))
        self.assertFalse(
            any('part-0001-02' in path for path in pushes),
        )
        archive_data = [
            call[2] for call in fake.calls
            if call[0][:2] == ('file', 'push')
            and f'/.{pg.ARCHIVE_NAME}.part-' in call[0][4]
            and not call[0][4].endswith('.part-0001-00')
        ]
        self.assertEqual(b''.join(archive_data), payload)
        self.assertLessEqual(max(len(part) for part in archive_data), pg.TRANSFER_CHUNK_BYTES)

    def test_chunk_retry_budget_fails_closed_before_guest_execution(self):
        fake = FakeQga(
            (json.dumps(self.success) + '\n').encode(),
            integrity_archive_sha256=self.archive_sha256,
            push_timeout_always=f'/.{pg.ARCHIVE_NAME}.part-0000-',
        )
        result = self.run_execute(fake)
        self.assertFalse(result['passed'])
        self.assertEqual(result['error'], 'PG_LAB_ARCHIVE_TRANSFER_FAILED')
        self.assertEqual(result['cleanup'], 'PASS')
        attempts = [
            call[0][4] for call in fake.calls
            if call[0][:2] == ('file', 'push')
            and f'/.{pg.ARCHIVE_NAME}.part-0000-' in call[0][4]
        ]
        self.assertEqual(len(attempts), pg.TRANSFER_ATTEMPTS)
        self.assertEqual(len(set(attempts)), pg.TRANSFER_ATTEMPTS)
        self.assertNotIn(
            'run-fixed-oracle',
            [action['case'] for action in result['actions']],
        )

    def test_qga_timeout_records_failure_and_still_cleans(self):
        fake = FakeQga(
            (json.dumps(self.success) + '\n').encode(),
            runner_timeout=True,
            integrity_archive_sha256=self.archive_sha256,
        )
        result = self.run_execute(fake)
        self.assertFalse(result['passed'])
        self.assertEqual(result['error'], 'TimeoutExpired')
        self.assertEqual(result['cleanup'], 'PASS')

    def test_ambiguous_workspace_creation_never_claims_cleanup(self):
        fake = FakeQga(
            (json.dumps(self.success) + '\n').encode(),
            mkdir_timeout=True,
            integrity_archive_sha256=self.archive_sha256,
        )
        result = self.run_execute(fake)
        self.assertFalse(result['passed'])
        self.assertEqual(result['error'], 'TimeoutExpired')
        self.assertEqual(result['cleanup'], 'PENDING')
        self.assertNotIn(
            '/bin/rm',
            [call[0][4] for call in fake.calls if call[0][:1] == ('exec',)],
        )

    def test_archive_symlink_and_wrong_sha_are_rejected_before_guest_power(self):
        link = self.attempt_dir / 'private-link'
        link.symlink_to(self.archive_path)
        context = self.context(lambda *args, **kwargs: self.fail('QGA called'))
        context['inputs'] = {pg.ARCHIVE_NAME: link}
        with patch.object(pg, 'ARCHIVE_SHA256', self.archive_sha256):
            result = pg.execute(context)
        self.assertFalse(result['passed'])
        self.assertEqual(result['error'], 'PG_LAB_ARCHIVE_READ')
        self.assertEqual(result['cleanup'], 'PASS')

        bad_digest = '0' * 64
        packet = json.loads(json.dumps(self.packet))
        packet['vm_job']['pinned_inputs'][0]['sha256'] = bad_digest
        context['packet'] = packet
        context['inputs'] = {pg.ARCHIVE_NAME: self.archive_path}
        with patch.object(pg, 'ARCHIVE_SHA256', bad_digest):
            result = pg.execute(context)
        self.assertFalse(result['passed'])
        self.assertEqual(result['error'], 'PG_LAB_ARCHIVE_SHA256_MISMATCH')

    def test_no_power_before_exact_stopped_gate(self):
        root = self.attempt_dir / 'root'
        (root / 'tasks/runtime').mkdir(parents=True)
        (root / 'tasks' / self.packet['task_id']).mkdir()
        packet = json.loads(json.dumps(self.packet))
        packet['vm_job']['pinned_inputs'][0]['sha256'] = pg.ARCHIVE_SHA256
        job = vm.Job(root, packet)

        calls = []

        def started(*args, **kwargs):
            calls.append(args)
            return subprocess.CompletedProcess(args, 0, b'started\n', b'')

        with vm.locked(job) as private, vm.open_dir(
            job.task_dir, ('vm-job', 'attempt-1'), create=True,
        ) as public:
            receipt = vm.control_vm(
                job,
                private,
                public,
                started,
                lambda _: self.fail('adapter must not run before the power gate'),
                'reservation-not-reached',
            )
        self.assertEqual(receipt['error'], 'VM_NOT_STOPPED')
        self.assertEqual({call[0] for call in calls}, {'status'})


class RecoveryQga:
    def __init__(
        self,
        root,
        workspace,
        *,
        scan_status='ONE',
        power='stopped',
        process_scan_exit=0,
        workspace_uid=0,
        runner_uid=0,
    ):
        self.root = root
        self.workspace = workspace
        self.scan_status = scan_status
        self.power = power
        self.process_scan_exit = process_scan_exit
        self.workspace_uid = workspace_uid
        self.runner_uid = runner_uid
        self.readonly = False
        self.removed = False
        self.calls = []
        self.stopped_checks_after_request = 0

    def __call__(self, *args, timeout=None, data=None):
        self.calls.append((args, timeout, data))
        if args[0] == 'status':
            if self.stopped_checks_after_request:
                self.stopped_checks_after_request += 1
            return subprocess.CompletedProcess(args, 0, (self.power + '\n').encode(), b'')
        if args[0] == 'start':
            self.power = 'started'
            return subprocess.CompletedProcess(args, 0, b'started\n', b'')
        if args[0] == 'stop':
            self.power = 'stopped'
            self.stopped_checks_after_request = 1
            return subprocess.CompletedProcess(args, 0, b'stopped\n', b'')
        command = args[4:]
        if command[:1] == ('/usr/bin/uname',):
            return subprocess.CompletedProcess(args, 0, b'aarch64\n', b'')
        if command[:1] == ('/usr/bin/python3',):
            script = command[2]
            if script == pg.WORKSPACE_SCAN:
                if self.removed:
                    payload = {'status': 'ZERO', 'workspaces': [], 'ambiguous_count': 0}
                elif self.scan_status == 'ONE':
                    payload = {
                        'status': 'ONE',
                        'workspaces': [self.workspace],
                        'ambiguous_count': 0,
                    }
                elif self.scan_status == 'ZERO':
                    payload = {'status': 'ZERO', 'workspaces': [], 'ambiguous_count': 0}
                elif self.scan_status == 'MULTIPLE':
                    payload = {
                        'status': 'AMBIGUOUS',
                        'workspaces': [],
                        'ambiguous_count': 2,
                    }
                else:
                    payload = {
                        'status': 'ONE',
                        'workspaces': [self.workspace + '-bad'],
                        'ambiguous_count': 0,
                    }
                return subprocess.CompletedProcess(
                    args, 0, (json.dumps(payload) + '\n').encode(), b'',
                )
            if script == pg.WORKSPACE_INSPECT:
                mode = 0o555 if self.readonly else 0o755
                file_mode = 0o444 if self.readonly else 0o644
                entries = [{
                    'name': 'runner.sh',
                    'uid': self.runner_uid,
                    'mode': file_mode,
                    'bytes': pg.ORIGINAL_RUNNER_SCRIPT_BYTES,
                    'links': 1,
                    'regular': True,
                    'symlink': False,
                    'sha256': pg.ORIGINAL_RUNNER_SCRIPT_SHA256,
                }, {
                    'name': pg.ARCHIVE_NAME,
                    'uid': self.runner_uid,
                    'mode': file_mode,
                    'bytes': 4096,
                    'links': 1,
                    'regular': True,
                    'symlink': False,
                    'sha256': hashlib.sha256(b'partial').hexdigest(),
                }]
                payload = {
                    'workspace_is_directory': True,
                    'workspace_symlink': False,
                    'workspace_uid': self.workspace_uid,
                    'workspace_links': 2,
                    'workspace_mode': mode,
                    'entries': entries,
                }
                return subprocess.CompletedProcess(
                    args, 0, (json.dumps(payload) + '\n').encode(), b'',
                )
            if script in {pg.PROCESS_SCAN, pg.PREFIX_PROCESS_SCAN}:
                return subprocess.CompletedProcess(
                    args, self.process_scan_exit, b'', b'',
                )
            return subprocess.CompletedProcess(args, 0, b'{}\n', b'')
        if command[:1] == ('/usr/bin/chmod',):
            if '0555' in command:
                self.readonly = True
            return subprocess.CompletedProcess(args, 0, b'', b'')
        if command[:1] == ('/bin/rm',):
            self.removed = True
            return subprocess.CompletedProcess(args, 0, b'', b'')
        if command[:1] == ('/usr/bin/test',):
            return subprocess.CompletedProcess(args, 0 if self.removed else 1, b'', b'')
        return subprocess.CompletedProcess(args, 0, b'', b'')


class PgLabRecoveryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.task_dir = self.root / 'tasks' / pg.EXPECTED_TASK_ID
        self.public = self.task_dir / 'vm-job/attempt-1'
        self.public.mkdir(parents=True)
        (self.root / 'tasks/runtime').mkdir(parents=True)
        self.packet = {
            'task_id': pg.EXPECTED_TASK_ID,
            'project_id': pg.EXPECTED_PROJECT_ID,
            'attempt': 1,
            'role': 'qa',
            'provider': 'deepseek',
            'lab': {'runner': vm.UBUNTU_UUID},
            'vm_job': {
                'recipe': pg.RECIPE_ID,
                'protocol': vm.PROTOCOL,
                'expires_at': (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat(),
                'outputs': [pg.SUMMARY_NAME],
                'pinned_inputs': [{
                    'name': pg.ARCHIVE_NAME,
                    'path': pg.ARCHIVE_INPUT_PATH,
                    'sha256': pg.ARCHIVE_SHA256,
                }],
            },
        }
        self.archive = self.task_dir / 'attempts/1/task.json'
        self.archive.parent.mkdir(parents=True)
        self.archive.write_text(json.dumps(self.packet))
        self.job = vm.Job(self.root, self.packet)
        admission = {
            'tasks': {
                pg.EXPECTED_TASK_ID: {
                    'project_id': pg.EXPECTED_PROJECT_ID,
                    'attempt': 1,
                    'lab_environment': vm.UBUNTU_ENV,
                    'packet_sha256': self.job.digest,
                },
            },
            'reservations': {
                'r1': {
                    'state': 'launched',
                    'task_id': pg.EXPECTED_TASK_ID,
                    'project_id': pg.EXPECTED_PROJECT_ID,
                    'attempt': 1,
                    'resource_claims': {
                        f'lab:environment:{vm.UBUNTU_ENV}': 'EXCLUSIVE',
                    },
                },
            },
        }
        (self.root / 'tasks/runtime/admission.json').write_text(json.dumps(admission))
        self.workspace = (
            '/tmp/PHONG-DEV-AUDIT-V2-UBUNTU-PG-A1-0123456789abcdef'
        )
        self.receipt = original_failure_fixture()
        self.receipt['reservation_id'] = 'r1'
        self.receipt['scope'] = self.job.scope()
        receipt_bytes = (json.dumps(self.receipt, sort_keys=True) + '\n').encode()
        (self.public / 'receipt.json').write_bytes(receipt_bytes)
        with vm.locked(self.job) as private:
            vm.write_at(private, 'receipt.json', receipt_bytes)
            vm.write_document(private, 'attestation.json', {
                'cleanup_proven': False,
                'guest_cleanup_proven': False,
                'journal_version': 2,
                'phase': 'FINISHED',
                'reservation_id': 'r1',
                'scope': self.job.scope(),
                'vm_stopped': True,
            })
        self.public_receipt_before = (self.public / 'receipt.json').read_bytes()
        self.archive_packet_before = self.archive.read_bytes()

    def reconcile(self, fake):
        with patch.object(vm.time, 'sleep'):
            return vm.reconcile_pg_lab(self.job, run=fake)

    def test_exact_original_failure_is_recovered_without_cutover(self):
        fake = RecoveryQga(self.root, self.workspace)
        self.assertEqual(self.reconcile(fake), 0)
        self.assertGreaterEqual(fake.stopped_checks_after_request, 2)
        self.assertTrue(fake.removed)
        self.assertIn('stop', {call[0][0] for call in fake.calls})
        stop = [call for call in fake.calls if call[0][0] == 'stop']
        self.assertEqual(stop[0][0][-1], '--request')
        self.assertEqual(stop[0][0][2], vm.UBUNTU_UUID)
        with vm.locked(self.job) as private:
            attestation = vm.read_document(private, 'attestation.json')
            reconciliation = vm.read_document(private, vm.PG_RECONCILIATION_NAME)
        self.assertEqual(attestation['phase'], 'FINISHED')
        self.assertTrue(attestation['cleanup_proven'])
        self.assertTrue(attestation['guest_cleanup_proven'])
        self.assertTrue(attestation['vm_stopped'])
        self.assertTrue(attestation['reconciled_pg_lab'])
        self.assertEqual(reconciliation['status'], 'RECOVERED')
        self.assertEqual(reconciliation['reservation_id'], 'r1')
        self.assertTrue(reconciliation['deletion_performed'])
        self.assertEqual((self.public / 'receipt.json').read_bytes(), self.public_receipt_before)
        self.assertEqual(self.archive.read_bytes(), self.archive_packet_before)
        admission = json.loads((self.root / 'tasks/runtime/admission.json').read_text())
        self.assertEqual(admission['reservations']['r1']['state'], 'launched')

    def test_original_receipt_projection_requires_nested_transfer(self):
        self.assertEqual(set(self.receipt), {
            'oracles', 'published', 'release_cleanup_proven', 'reservation_id',
            'scope', 'status', 'transport_completed',
        })
        self.assertEqual(set(self.receipt['oracles']), {
            'actions', 'capabilities', 'cleanup', 'error', 'passed',
            'provenance', 'recipe', 'transfer_integrity',
        })
        self.assertEqual(
            self.receipt['oracles']['transfer_integrity']['script']['sha256'],
            pg.ORIGINAL_RUNNER_SCRIPT_SHA256,
        )
        with vm.locked(self.job) as private:
            self.assertEqual(
                vm.read_at(private, 'receipt.json'),
                (self.public / 'receipt.json').read_bytes(),
            )
        fake = RecoveryQga(self.root, self.workspace)
        self.assertEqual(self.reconcile(fake), 0)
        self.assertIn('start', {call[0][0] for call in fake.calls})

    def test_receipt_scope_and_transfer_shape_fail_closed(self):
        cases = (
            (
                'scope',
                lambda receipt: receipt['scope'].update({'attempt': 2}),
                'PG_RECONCILIATION_RECEIPT_IDENTITY_MISMATCH',
            ),
            (
                'transfer',
                lambda receipt: receipt['oracles']['transfer_integrity']['script'].update(
                    {'sha256': '0' * 64},
                ),
                'PG_RECONCILIATION_TRANSFER_IDENTITY_MISMATCH',
            ),
        )
        for name, mutate, expected_error in cases:
            with self.subTest(name=name):
                self.setUp()
                receipt = original_failure_fixture()
                receipt['reservation_id'] = 'r1'
                receipt['scope'] = self.job.scope()
                mutate(receipt)
                payload = (json.dumps(receipt, sort_keys=True) + '\n').encode()
                (self.public / 'receipt.json').write_bytes(payload)
                with vm.locked(self.job) as private:
                    vm.write_at(private, 'receipt.json', payload)
                fake = RecoveryQga(self.root, self.workspace)
                self.assertEqual(self.reconcile(fake), 2)
                self.assertFalse(any(call[0][0] == 'start' for call in fake.calls))
                with vm.locked(self.job) as private:
                    reconciliation = vm.read_document(private, vm.PG_RECONCILIATION_NAME)
                self.assertEqual(reconciliation['status'], 'BLOCKED')
                self.assertEqual(reconciliation['error'], expected_error)

    def test_failed_replay_preserves_existing_recovered_receipt(self):
        self.assertEqual(self.reconcile(RecoveryQga(self.root, self.workspace)), 0)
        with vm.locked(self.job) as private:
            recovered_before = vm.read_at(private, vm.PG_RECONCILIATION_NAME)
        self.assertEqual(
            self.reconcile(RecoveryQga(self.root, self.workspace)),
            2,
        )
        with vm.locked(self.job) as private:
            recovered_after = vm.read_at(private, vm.PG_RECONCILIATION_NAME)
        self.assertEqual(recovered_after, recovered_before)
        with patch.object(vm.time, 'sleep'):
            self.assertEqual(
                vm.reconcile_pg_lab(
                    self.job,
                    run=RecoveryQga(self.root, self.workspace),
                    retry_without_existing_proof=True,
                ),
                2,
            )
        with vm.locked(self.job) as private:
            replacement = vm.read_document(private, vm.PG_RECONCILIATION_NAME)
        self.assertEqual(replacement['status'], 'BLOCKED')

    def test_live_vm_is_refused_before_probe_or_deletion(self):
        fake = RecoveryQga(self.root, self.workspace, power='started')
        self.assertEqual(self.reconcile(fake), 2)
        self.assertFalse(fake.removed)
        self.assertNotIn('start', {call[0][0] for call in fake.calls})
        with vm.locked(self.job) as private:
            reconciliation = vm.read_document(private, vm.PG_RECONCILIATION_NAME)
        self.assertEqual(reconciliation['error'], 'PG_RECONCILIATION_VM_NOT_STOPPED')
        self.assertFalse(reconciliation['vm_stopped'])

    def test_wrong_scope_and_retry_are_refused_without_power_or_path_probe(self):
        for task_id, expected_error in (
            ('AUDIT-V2-LINUX-PG-ADAPTER', 'PG_LAB_SCOPE_MISMATCH'),
            (pg.RETRY_TASK_ID, 'PG_RECONCILIATION_SCOPE_MISMATCH'),
        ):
            with self.subTest(task_id=task_id):
                self.setUp()
                wrong_packet = json.loads(json.dumps(self.packet))
                wrong_packet['task_id'] = task_id
                wrong_job = vm.Job(self.root, wrong_packet)
                fake = RecoveryQga(self.root, self.workspace)
                with patch.object(vm.time, 'sleep'):
                    result = vm.reconcile_pg_lab(wrong_job, run=fake)
                self.assertEqual(result, 2)
                self.assertEqual(fake.calls, [])
                with vm.locked(wrong_job) as private:
                    reconciliation = vm.read_document(private, vm.PG_RECONCILIATION_NAME)
                self.assertEqual(reconciliation['status'], 'BLOCKED')
                self.assertEqual(reconciliation['error'], expected_error)

    def test_receipt_path_and_identity_checks_fail_closed(self):
        cases = (
            ('receipt', None, None),
            ('path', 'PATH', None),
            ('identity', None, 65534),
        )
        for case, scan_status, runner_uid in cases:
            with self.subTest(case=case):
                self.setUp()
                if case == 'receipt':
                    (self.public / 'receipt.json').write_text('{}')
                fake = RecoveryQga(
                    self.root,
                    self.workspace,
                    scan_status=scan_status or 'ONE',
                    runner_uid=runner_uid or 0,
                )
                self.assertEqual(self.reconcile(fake), 2)
                self.assertFalse(fake.removed)
                with vm.locked(self.job) as private:
                    reconciliation = vm.read_document(private, vm.PG_RECONCILIATION_NAME)
                self.assertEqual(reconciliation['status'], 'BLOCKED')

    def test_multiple_or_live_writer_never_deletes_workspace(self):
        for scan_status, process_scan_exit in (
            ('MULTIPLE', 0),
            ('ONE', 1),
        ):
            with self.subTest(scan_status=scan_status, process_scan_exit=process_scan_exit):
                self.setUp()
                fake = RecoveryQga(
                    self.root,
                    self.workspace,
                    scan_status=scan_status,
                    process_scan_exit=process_scan_exit,
                )
                self.assertEqual(self.reconcile(fake), 2)
                self.assertFalse(fake.removed)
                with vm.locked(self.job) as private:
                    attestation = vm.read_document(private, 'attestation.json')
                self.assertFalse(attestation['cleanup_proven'])

    def test_zero_workspace_requires_prefix_writer_absence(self):
        fake = RecoveryQga(self.root, self.workspace, scan_status='ZERO')
        self.assertEqual(self.reconcile(fake), 0)
        self.assertFalse(fake.removed)
        with vm.locked(self.job) as private:
            reconciliation = vm.read_document(private, vm.PG_RECONCILIATION_NAME)
            attestation = vm.read_document(private, 'attestation.json')
        self.assertEqual(reconciliation['workspace_count'], 0)
        self.assertTrue(attestation['cleanup_proven'])
        process_calls = [
            call[0] for call in fake.calls
            if len(call[0]) > 6 and call[0][:1] == ('exec',)
            and call[0][6] == pg.PREFIX_PROCESS_SCAN
        ]
        self.assertEqual(len(process_calls), 1)
        self.assertNotIn('--', process_calls[0][7:])


if __name__ == '__main__':
    unittest.main()
