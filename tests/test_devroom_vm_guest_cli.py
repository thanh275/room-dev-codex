from dataclasses import dataclass
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


STAGE = Path(__file__).resolve().parent
OFFICIAL_SCRIPTS = STAGE.parent / "scripts"
sys.path.insert(0, str(OFFICIAL_SCRIPTS))

import devroom_vm_guest_cli as guest_cli
import devroom_vm_job as vm_job


@dataclass
class Reply:
    returncode: int = 0
    stdout: bytes = b''
    stderr: bytes = b''


def readiness_packet(recipe, *, role='qa', read_only=True):
    if recipe == guest_cli.WINDOWS_RECIPE:
        runner = guest_cli.WINDOWS_UUID
    else:
        runner = guest_cli.UBUNTU_UUID
    vm_job_value = {
        'protocol': 'devroom-vm-job-v1',
        'recipe': recipe,
        'expires_at': '2099-01-01T00:00:00Z',
        'outputs': [guest_cli.READINESS_ARTIFACT],
    }
    if read_only:
        vm_job_value['read_only'] = True
    return {
        'task_id': 'READINESS-TASK',
        'project_id': 'readiness-project',
        'attempt': 1,
        'provider': 'deepseek',
        'role': role,
        'lab': {'runner': runner},
        'vm_job': vm_job_value,
    }


class FakeTransport:
    def __init__(self, responder):
        self.responder = responder
        self.calls = []

    def __call__(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        value = self.responder(*args, **kwargs)
        if isinstance(value, Reply):
            return value
        return Reply(stdout=value)


def windows_payload(**updates):
    value = {
        'os_caption': 'Microsoft Windows 11 Enterprise',
        'os_version': '10.0.26100',
        'effective_architecture': 'ARM64',
        'disk_total_bytes': 200_000_000_000,
        'disk_free_bytes': 100_000_000_000,
        'binaries': {
            'codex.exe': False,
            'codex.cmd': True,
            'powershell.exe': True,
            'git.exe': True,
            'node.exe': True,
            'npm.cmd': True,
        },
        'session1_process_count': 7,
        'session1_explorer_count': 1,
        'interactive_logon_count': 1,
        'latest_interactive_logon_utc': '2026-12-11T00:00:00.0000000Z',
    }
    value.update(updates)
    return value


def context_for(packet, attempt_dir, transport):
    return {
        'packet': packet,
        'uuid': packet['lab']['runner'],
        'lab_environment': (
            guest_cli.WINDOWS_ENV
            if packet['vm_job']['recipe'] == guest_cli.WINDOWS_RECIPE
            else guest_cli.UBUNTU_ENV
        ),
        'attempt_dir': attempt_dir,
        'inputs': {},
        'reservation_id': 'reservation-READINESS-1',
        'run_utm': transport,
    }


class GuestCliAdapterTests(unittest.TestCase):
    def test_windows_adapter_uses_one_fixed_powershell_program(self):
        with tempfile.TemporaryDirectory() as directory:
            payload = windows_payload()
            transport = FakeTransport(
                lambda *_args, **_kwargs: json.dumps(payload).encode()
            )
            context = context_for(
                readiness_packet(guest_cli.WINDOWS_RECIPE),
                Path(directory),
                transport,
            )
            result = guest_cli.execute(context)

            self.assertTrue(result['passed'])
            self.assertEqual(result['cleanup'], 'PASS')
            self.assertEqual(len(transport.calls), 1)
            args, kwargs = transport.calls[0]
            self.assertEqual(
                args[:8],
                (
                    'exec',
                    '--hide',
                    guest_cli.WINDOWS_UUID,
                    '--cmd',
                    'powershell.exe',
                    '-NoProfile',
                    '-NonInteractive',
                    '-Command',
                ),
            )
            self.assertEqual(args[8], guest_cli.WINDOWS_READINESS_SCRIPT)
            self.assertEqual(kwargs['timeout'], 45)
            artifact = json.loads(
                (Path(directory) / guest_cli.READINESS_ARTIFACT).read_text()
            )
            self.assertEqual(artifact['status'], 'PASS')
            self.assertEqual(
                artifact['checks']['session1']['interactive_logon_count'],
                1,
            )
            self.assertNotIn('user_name', json.dumps(artifact))

    def test_windows_topology_mismatch_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            payload = windows_payload(
                os_caption='Microsoft Windows 10 Enterprise',
                effective_architecture='AMD64',
            )
            transport = FakeTransport(
                lambda *_args, **_kwargs: json.dumps(payload).encode()
            )
            context = context_for(
                readiness_packet(guest_cli.WINDOWS_RECIPE),
                Path(directory),
                transport,
            )
            result = guest_cli.execute(context)

            self.assertFalse(result['passed'])
            artifact = json.loads(
                (Path(directory) / guest_cli.READINESS_ARTIFACT).read_text()
            )
            self.assertEqual(artifact['status'], 'FAIL')
            self.assertIn('topology', artifact['failed_checks'])

    def test_windows_invalid_json_emits_failure_artifact(self):
        with tempfile.TemporaryDirectory() as directory:
            transport = FakeTransport(
                lambda *_args, **_kwargs: b'{"not":"readiness"}'
            )
            result = guest_cli.execute(
                context_for(
                    readiness_packet(guest_cli.WINDOWS_RECIPE),
                    Path(directory),
                    transport,
                )
            )
            self.assertFalse(result['passed'])
            artifact = json.loads(
                (Path(directory) / guest_cli.READINESS_ARTIFACT).read_text()
            )
            self.assertEqual(artifact['status'], 'FAIL')
            self.assertEqual(
                artifact['error'],
                'WINDOWS_GUEST_JSON_SHAPE_INVALID',
            )

    def test_caller_supplied_command_is_rejected_before_transport(self):
        packet = readiness_packet(guest_cli.WINDOWS_RECIPE)
        packet['vm_job']['guest_command'] = 'whoami'
        transport = FakeTransport(
            lambda *_args, **_kwargs: self.fail('transport must not run')
        )
        with tempfile.TemporaryDirectory() as directory:
            result = guest_cli.execute(
                context_for(packet, Path(directory), transport)
            )

        self.assertFalse(result['passed'])
        self.assertEqual(result['error'], 'GUEST_CLI_VM_JOB_EXTRA_FIELD')
        self.assertEqual(transport.calls, [])

    def test_ubuntu_adapter_uses_fixed_argv_under_non_root_roomuser(self):
        def respond(*args, **_kwargs):
            command = args[4:]
            if command == ('/usr/bin/id', '-u', 'roomuser'):
                return Reply(stdout=b'1000\n')
            if command == (
                '/usr/sbin/runuser',
                '-u',
                'roomuser',
                '--',
                '/usr/bin/id',
                '-u',
            ):
                return Reply(stdout=b'1000\n')
            if command[4:] == ('/usr/bin/cat', '/etc/os-release'):
                return Reply(
                    stdout=(
                        b'NAME="Ubuntu"\nID=ubuntu\nVERSION_ID="24.04"\n'
                    )
                )
            if command[4:] == (
                '/usr/bin/uname',
                '-m',
            ):
                return Reply(stdout=b'aarch64\n')
            if command[4:] == (
                '/usr/bin/df',
                '-P',
                '-B1',
                '--',
                '/',
            ):
                return Reply(
                    stdout=(
                        b'Filesystem 1B-blocks Used Available Capacity Mounted on\n'
                        b'/dev/vda1 100000000000 1 99000000000 1% /\n'
                    )
                )
            if command[4] == '/usr/bin/env':
                return Reply(stdout=('/usr/bin/' + command[-1] + '\n').encode())
            if command[4:] == (guest_cli.UBUNTU_PATH, '--version'):
                return Reply(stdout=b'codex-cli 0.175.0\n')
            self.fail('unexpected command: %r' % (command,))

        with tempfile.TemporaryDirectory() as directory:
            transport = FakeTransport(respond)
            context = context_for(
                readiness_packet(guest_cli.UBUNTU_RECIPE),
                Path(directory),
                transport,
            )
            result = guest_cli.execute(context)

            self.assertTrue(result['passed'], result)
            self.assertTrue(
                all(call[0][:4] == (
                    'exec',
                    '--hide',
                    guest_cli.UBUNTU_UUID,
                    '--cmd',
                ) for call in transport.calls)
            )
            commands = [call[0][4:] for call in transport.calls]
            self.assertIn(
                (
                    '/usr/sbin/runuser',
                    '-u',
                    'roomuser',
                    '--',
                    guest_cli.UBUNTU_PATH,
                    '--version',
                ),
                commands,
            )
            artifact = json.loads(
                (Path(directory) / guest_cli.READINESS_ARTIFACT).read_text()
            )
            self.assertEqual(artifact['checks']['identity']['uid'], 1000)
            self.assertTrue(artifact['checks']['identity']['non_root'])

    def test_ubuntu_root_uid_fails_before_runuser(self):
        transport = FakeTransport(
            lambda *_args, **_kwargs: Reply(stdout=b'0\n')
        )
        with tempfile.TemporaryDirectory() as directory:
            result = guest_cli.execute(
                context_for(
                    readiness_packet(guest_cli.UBUNTU_RECIPE),
                    Path(directory),
                    transport,
                )
            )
            self.assertFalse(result['passed'])
            self.assertEqual(len(transport.calls), 1)
            artifact = json.loads(
                (Path(directory) / guest_cli.READINESS_ARTIFACT).read_text()
            )
            self.assertEqual(artifact['status'], 'FAIL')
            self.assertFalse(artifact['checks']['identity']['non_root'])

    def test_ubuntu_wrong_effective_architecture_fails(self):
        def respond(*args, **_kwargs):
            command = args[4:]
            if command == ('/usr/bin/id', '-u', 'roomuser'):
                return Reply(stdout=b'1000\n')
            if command[0] == '/usr/sbin/runuser' and command[4:] == (
                '/usr/bin/id',
                '-u',
            ):
                return Reply(stdout=b'1000\n')
            if command[4:] == ('/usr/bin/cat', '/etc/os-release'):
                return Reply(stdout=b'ID=ubuntu\nVERSION_ID="24.04"\n')
            if command[4:] == ('/usr/bin/uname', '-m'):
                return Reply(stdout=b'x86_64\n')
            if command[4:5] == ('/usr/bin/df',):
                return Reply(
                    stdout=(
                        b'Filesystem 1B-blocks Used Available Capacity Mounted on\n'
                        b'/dev/vda1 1000 1 900 1% /\n'
                    )
                )
            if command[4] == '/usr/bin/env':
                return Reply(stdout=('/usr/bin/' + command[-1] + '\n').encode())
            if command[4:] == (guest_cli.UBUNTU_PATH, '--version'):
                return Reply(stdout=b'codex-cli 0.175.0\n')
            self.fail('unexpected command: %r' % (command,))

        with tempfile.TemporaryDirectory() as directory:
            result = guest_cli.execute(
                context_for(
                    readiness_packet(guest_cli.UBUNTU_RECIPE),
                    Path(directory),
                    FakeTransport(respond),
                )
            )
            self.assertFalse(result['passed'])
            artifact = json.loads(
                (Path(directory) / guest_cli.READINESS_ARTIFACT).read_text()
            )
            self.assertIn('topology', artifact['failed_checks'])

    def test_ubuntu_missing_codex_reports_failure_artifact(self):
        def respond(*args, **_kwargs):
            command = args[4:]
            if command == ('/usr/bin/id', '-u', 'roomuser'):
                return Reply(stdout=b'1000\n')
            if command[0] == '/usr/sbin/runuser' and command[4:] == (
                '/usr/bin/id',
                '-u',
            ):
                return Reply(stdout=b'1000\n')
            if command[4:] == ('/usr/bin/cat', '/etc/os-release'):
                return Reply(stdout=b'ID=ubuntu\nVERSION_ID="24.04"\n')
            if command[4:] == ('/usr/bin/uname', '-m'):
                return Reply(stdout=b'aarch64\n')
            if command[4:5] == ('/usr/bin/df',):
                return Reply(
                    stdout=(
                        b'Filesystem 1B-blocks Used Available Capacity Mounted on\n'
                        b'/dev/vda1 1000 1 900 1% /\n'
                    )
                )
            if command[4] == '/usr/bin/env':
                return Reply(stdout=('/usr/bin/' + command[-1] + '\n').encode())
            if command[4:] == (guest_cli.UBUNTU_PATH, '--version'):
                return Reply(returncode=127, stderr=b'missing')
            self.fail('unexpected command: %r' % (command,))

        with tempfile.TemporaryDirectory() as directory:
            result = guest_cli.execute(
                context_for(
                    readiness_packet(guest_cli.UBUNTU_RECIPE),
                    Path(directory),
                    FakeTransport(respond),
                )
            )
            self.assertFalse(result['passed'])
            artifact = json.loads(
                (Path(directory) / guest_cli.READINESS_ARTIFACT).read_text()
            )
            self.assertIn('codex_cli', artifact['failed_checks'])
            self.assertFalse(artifact['checks']['codex_cli']['passed'])


class GuestCliJobIntegrationTests(unittest.TestCase):
    def test_job_requires_read_only_opt_in_and_skips_pinned_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            private = root / 'private'
            private.mkdir()
            job = vm_job.Job(
                root,
                readiness_packet(guest_cli.WINDOWS_RECIPE),
            )
            job.validate(require_fresh=False)
            self.assertEqual(vm_job.snapshot_inputs(job, private), {})

            missing_opt_in = vm_job.Job(
                root,
                readiness_packet(
                    guest_cli.WINDOWS_RECIPE,
                    read_only=False,
                ),
            )
            with self.assertRaisesRegex(
                vm_job.JobError,
                'GUEST_CLI_READ_ONLY_OPT_IN_REQUIRED',
            ):
                missing_opt_in.validate(require_fresh=False)

    def test_readiness_artifact_publishes_through_existing_path(self):
        payload = windows_payload()
        transport = FakeTransport(
            lambda *_args, **_kwargs: json.dumps(payload).encode()
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            private = root / 'private'
            public = root / 'public'
            private.mkdir()
            public.mkdir()
            packet = readiness_packet(guest_cli.WINDOWS_RECIPE)
            job = vm_job.Job(root, packet)
            result = guest_cli.execute(
                context_for(packet, private, transport)
            )
            with vm_job.open_dir(private) as private_fd:
                with vm_job.open_dir(public) as public_fd:
                    published = vm_job.publish_artifacts(
                        job, private_fd, public_fd, result
                    )

            self.assertEqual(
                published[guest_cli.READINESS_ARTIFACT]['bytes'],
                result['artifacts'][guest_cli.READINESS_ARTIFACT]['bytes'],
            )
            self.assertTrue(
                (public / guest_cli.READINESS_ARTIFACT).is_file()
            )

    def test_control_vm_rechecks_reservation_and_requests_stop(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            job = vm_job.Job(
                root,
                readiness_packet(guest_cli.WINDOWS_RECIPE),
            )
            private = job.private
            public = root / 'public'
            private.mkdir(parents=True)
            public.mkdir()
            run_calls = []

            def run(*args, **_kwargs):
                run_calls.append(args)
                if args[0] == 'status':
                    return Reply(stdout=b'started')
                return Reply()

            def execute_adapter(context):
                self.assertEqual(
                    context['reservation_id'],
                    'reservation-READINESS-1',
                )
                context['attempt_dir'].mkdir(parents=True, exist_ok=True)
                artifact = context['attempt_dir'] / guest_cli.READINESS_ARTIFACT
                payload = b'{"status":"PASS"}\n'
                artifact.write_bytes(payload)
                import hashlib

                metadata = {
                    'bytes': len(payload),
                    'sha256': hashlib.sha256(payload).hexdigest(),
                    'path': str(artifact),
                }
                return {
                    'passed': True,
                    'cleanup': 'PASS',
                    'artifacts': {
                        guest_cli.READINESS_ARTIFACT: metadata,
                    },
                }

            with mock.patch.object(
                vm_job, 'is_stopped', return_value=True
            ), mock.patch.object(
                vm_job,
                'reservation',
                return_value='reservation-READINESS-1',
            ) as reservation, mock.patch.object(
                vm_job, 'snapshot_inputs', return_value={}
            ), mock.patch.object(vm_job, 'write_document'):
                with vm_job.open_dir(private) as private_fd:
                    with vm_job.open_dir(public) as public_fd:
                        receipt = vm_job.control_vm(
                            job,
                            private_fd,
                            public_fd,
                            run,
                            execute_adapter,
                            'reservation-READINESS-1',
                        )

            self.assertEqual(receipt['status'], 'PASS', receipt)
            self.assertGreaterEqual(reservation.call_count, 4)
            self.assertTrue(
                any(
                    call[:2] == ('stop', '--hide')
                    and '--request' in call
                    for call in run_calls
                )
            )


if __name__ == '__main__':
    unittest.main()
