from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

if (Path(__file__).resolve().parents[1] / 'scripts' / 'devroom_vm_job.py').is_file():
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))

import devroom_vm_job as vm
import devroom_vm_macos as adapter
from devroom_vm_macos_gui import bmp_pixels


class MacOSJobTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.task_dir = self.root / 'tasks' / 'MAC-QA'
        self.task_dir.mkdir(parents=True)
        runtime = self.root / 'tasks' / 'runtime'
        runtime.mkdir()
        data = b'synthetic pinned input'
        pins = {name: hashlib.sha256(data).hexdigest() for name in vm.MACOS_FIXTURE_INPUTS}
        digest_patch = patch.object(vm, 'MACOS_FIXTURE_INPUTS', pins)
        digest_patch.start()
        self.addCleanup(digest_patch.stop)
        (self.task_dir / 'App.swift').write_bytes(data)
        (self.task_dir / 'project.pbxproj').write_bytes(data)
        self.packet = {
            'task_id': 'MAC-QA', 'project_id': 'room-test', 'attempt': 1,
            'role': 'qa', 'provider': 'deepseek', 'lab': {'runner': vm.MACOS_UUID},
            'vm_job': {'protocol': vm.PROTOCOL, 'recipe': vm.MACOS_RECIPE,
                       'expires_at': (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat(),
                       'outputs': ['capture.png'],
                       'pinned_inputs': [{'name': name, 'path': name,
                                          'sha256': hashlib.sha256(data).hexdigest()}
                                         for name in ('App.swift', 'project.pbxproj')]},
        }
        self.job = vm.Job(self.root, self.packet)
        self.task = SimpleNamespace(root=self.root, data=self.packet)
        record = {'project_id': 'room-test', 'attempt': 1, 'lab_environment': vm.MACOS_ENV,
                  'packet_sha256': self.job.digest}
        lease = {'task_id': 'MAC-QA', 'project_id': 'room-test', 'attempt': 1, 'state': 'launched',
                 'resource_claims': {f'lab:environment:{vm.MACOS_ENV}': 'EXCLUSIVE'}}
        (runtime / 'admission.json').write_text(json.dumps(
            {'tasks': {'MAC-QA': record}, 'reservations': {'lease-id': lease}}))
        self.calls = []
        self.power = 'stopped'
        self.utmost_stop_allowed = True

    def utm(self, *argv, **_):
        self.calls.append(argv)
        if argv[0] == 'start':
            self.power = 'started'
        if argv[0] == 'stop' and self.utmost_stop_allowed:
            self.power = 'stopped'
        return subprocess.CompletedProcess(argv, 0, self.power.encode(), b'')

    def run_job(self, adapter):
        with vm.locked(self.job) as private:
            with vm.open_dir(self.task_dir, ('vm-job', 'attempt-1'), create=True) as public:
                return vm.control_vm(self.job, private, public, self.utm, adapter, 'lease-id')

    def test_qa_only_and_exact_vm_and_outputs(self):
        self.job.validate()
        for fields in ({'role': 'developer'}, {'lab': {'runner': vm.WINDOWS_UUID}}):
            with self.assertRaisesRegex(vm.JobError, 'INVALID_PACKET_SCOPE'):
                vm.Job(self.root, {**self.packet, **fields}).validate()
        with self.assertRaisesRegex(vm.JobError, 'UNAPPROVED_ARTIFACT'):
            vm.Job(self.root, {**self.packet, 'vm_job': {
                **self.packet['vm_job'], 'outputs': ['unexpected.png']}}).validate()
        with self.assertRaisesRegex(vm.JobError, 'MACOS_XCODE_INPUTS_REQUIRED'):
            vm.Job(self.root, {**self.packet, 'vm_job': {
                **self.packet['vm_job'], 'pinned_inputs': [{'name': 'App.swift', 'sha256': '0' * 64},
                                                         {'name': 'project.pbxproj', 'sha256': '0' * 64}],
            }}).validate()

    def test_uses_two_power_reads_and_seals_verified_mac_receipt(self):
        capture = b'mock capture content'

        def adapter(context):
            self.assertEqual(context['room_root'], self.root)
            self.power = 'stopped'
            (self.job.private / 'capture.png').write_bytes(capture)
            return {'passed': True, 'cleanup': 'PASS',
                    'artifacts': {'capture.png': {'bytes': len(capture),
                                                 'sha256': hashlib.sha256(capture).hexdigest()}}}

        with patch.object(vm.time, 'sleep') as sleep:
            receipt = self.run_job(adapter)
        self.assertEqual(receipt['status'], 'PASS')
        self.assertNotIn('stop', {call[0] for call in self.calls})
        sleep.assert_called_once_with(5)
        self.assertTrue(vm.release_allowed(self.task, 'lease-id', run=self.utm))
        self.assertTrue((self.job.private / 'terminal-fence.json').exists())

    def test_zero_exit_on_shutdown_never_releases_a_running_guest(self):
        def adapter(_):
            return {'passed': False, 'cleanup': 'PASS', 'guest-shutdown': 'REQUESTED'}

        self.utmost_stop_allowed = False
        timeline = iter((0, 81))
        with patch.object(vm.time, 'sleep'), patch.object(vm.time, 'monotonic', side_effect=timeline):
            receipt = self.run_job(adapter)
        self.assertEqual(receipt['status'], 'CLEANUP_PENDING')
        self.assertIn(('stop', '--hide', vm.MACOS_UUID, '--request'), self.calls)
        self.assertFalse(vm.release_allowed(self.task, 'lease-id', run=self.utm))
        self.power = 'stopped'
        with patch.object(vm.time, 'sleep'), patch.object(vm.time, 'time', return_value=vm.time.time()+50):
            vm.reconcile_start(self.job, run=self.utm)
        self.assertTrue(vm.release_allowed(self.task, 'lease-id', run=self.utm))

    def test_mac_artifact_must_match_the_verified_guest_digest(self):
        def adapter(_):
            self.power = 'stopped'
            (self.job.private / 'capture.png').write_bytes(b'changed')
            return {'passed': True, 'cleanup': 'PASS',
                    'artifacts': {'capture.png': {'bytes': 7, 'sha256': '0' * 64}}}

        with patch.object(vm.time, 'sleep'):
            receipt = self.run_job(adapter)
        self.assertEqual(receipt['error'], 'HOST_ARTIFACT_CHANGED')
        self.assertFalse((self.task_dir / 'vm-job' / 'attempt-1' / 'capture.png').exists())

    def adapter_context(self):
        self.job.private.mkdir(parents=True)
        return {'packet': self.packet, 'uuid': vm.MACOS_UUID, 'attempt_dir': self.job.private,
                'inputs': {name: self.task_dir / name for name in vm.MACOS_FIXTURE_INPUTS},
                'run_utm': lambda *_args, **_kw: self.fail('Guest touched before validation'),
                'room_root': self.root}

    def test_missing_identity_proves_no_guest_workspace(self):
        result = adapter.execute(self.adapter_context())
        self.assertEqual(result['error'], 'IDENTITY_FILE_UNSAFE')
        self.assertEqual(result['cleanup'], 'PASS')
        self.assertEqual(result['capabilities']['guest-cleanup'], 'NO_WORKSPACE_CREATED')

    def test_symlinked_identity_parent_rejected(self):
        context = self.adapter_context()
        identity = self.root / adapter.IDENTITY_RELATIVE
        elsewhere = self.root / 'unrelated'
        elsewhere.mkdir()
        file = elsewhere / identity.name
        file.touch(mode=0o600)
        identity.parent.parent.mkdir(parents=True)
        identity.parent.symlink_to(elsewhere)
        result = adapter.execute(context)
        self.assertEqual(result['error'], 'IDENTITY_FILE_UNSAFE')
        self.assertEqual(result['cleanup'], 'PASS')

    def test_post_login_workspace_uses_the_exact_shared_root(self):
        with patch.object(adapter.secrets, 'token_hex', return_value='cafed00d' * 3) as nonce:
            self.assertEqual(adapter._workspace_path(), '/Users/Shared/PDX-MAC-' + 'cafed00d' * 3)
        nonce.assert_called_once_with(12)

    def test_capture_oracle_decodes_the_native_sips_alpha_bitmap_layout(self):
        bitmap = bytearray(142)
        bitmap[:2] = b'BM'
        struct.pack_into('<IIiiHHI', bitmap, 10, 138, 124, 1, 1, 1, 32, 3)
        struct.pack_into('<4I', bitmap, 54, 0x00FF0000, 0x0000FF00, 0x000000FF, 0xFF000000)
        bitmap[138:] = b'\x32\x33\xe4\xff'
        self.assertEqual(bmp_pixels(bitmap), (1, 1, 4, [b'\x32\x33\xe4\xff']))
        struct.pack_into('<I', bitmap, 54, 0x000000FF)
        self.assertIsNone(bmp_pixels(bitmap))


if __name__ == '__main__':
    unittest.main()
