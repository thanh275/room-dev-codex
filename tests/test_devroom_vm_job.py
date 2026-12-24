from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
import hashlib
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import devroom
import devroom_vm_job as vm
import devroom_vm_macos_product as macos_product


class RunnerTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        (self.root/'tasks/runtime').mkdir(parents=True)
        (self.root/'tasks/VM-A/work').mkdir(parents=True)
        self.file = self.root/'tasks/VM-A/work/app.cs'
        self.file.write_bytes(b'pinned')
        self.packet = {'task_id':'VM-A','project_id':'project-a','attempt':1,'role':'qa','provider':'deepseek',
                       'lab':{'runner':vm.WINDOWS_UUID}, 'vm_job':{'recipe':'windows-uia',
                       'protocol':vm.PROTOCOL,
                       'expires_at':(datetime.now(timezone.utc)+timedelta(minutes=30)).isoformat(),
                       'pinned_inputs':[{'name':'app.cs','path':'work/app.cs','sha256':hashlib.sha256(b'pinned').hexdigest()}]}}
        self.job = vm.Job(self.root, self.packet)
        self.task = SimpleNamespace(root=self.root, data=self.packet)
        self.calls = []
        self.power = 'stopped'
        self.set_reservation()

    def set_reservation(self, **overrides):
        record = {'state':'launched','task_id':'VM-A','project_id':'project-a','attempt':1,
                  'resource_claims':{f'lab:environment:{vm.WINDOWS_ENV}':'EXCLUSIVE'}, **overrides}
        row = {'project_id':'project-a','attempt':1,'lab_environment':vm.WINDOWS_ENV,'packet_sha256':self.job.digest}
        (self.root/'tasks/runtime/admission.json').write_text(json.dumps({'tasks':{'VM-A':row},'reservations':{'r1':record}}))

    def utm(self, *args, **kwargs):
        self.calls.append(args)
        if args[0]=='start':
            self.power = 'started'
        elif args[0]=='stop':
            self.power = 'stopped'
        return subprocess.CompletedProcess(args,0,self.power.encode(),b'')

    def control(self, execute):
        with vm.locked(self.job) as private, vm.open_dir(self.job.task_dir, ('vm-job','attempt-1'), create=True) as public:
            return vm.control_vm(self.job, private, public, self.utm, execute, 'r1')

    def test_scope_and_digest_match_producer(self):
        self.job.validate()
        self.assertEqual(self.job.digest, devroom._packet_digest(self.task))
        self.assertEqual(vm.reservation(self.job),'r1')
        for change in ({'attempt':2},{'project_id':'elsewhere'}, {'resource_claims':{f'lab:environment:{vm.WINDOWS_ENV}':'SHARED'}}):
            self.set_reservation(**change)
            with self.assertRaisesRegex(vm.JobError,'EXCLUSIVE'):
                vm.reservation(self.job)

    def test_live_power_requires_exact_stopped_and_never_stops_foreign(self):
        self.power = 'not stopped'
        receipt = self.control(lambda _: self.fail('Adapter called on pre-existing VM'))
        self.assertEqual(receipt['error'],'VM_NOT_STOPPED')
        self.assertEqual({call[0] for call in self.calls},{'status'})
        self.assertFalse(vm.release_allowed(self.task,'r1',run=self.utm))

    def test_pin_mismatch_or_symlink_cannot_start(self):
        self.file.unlink()
        self.file.symlink_to(self.root/'tasks/runtime/admission.json')
        self.assertEqual(self.control(lambda _: self.fail('Adapter called'))['status'],'BLOCKED')
        self.assertEqual({call[0] for call in self.calls},{'status'})

    def test_snapshot_is_independent_and_release_needs_private_receipt(self):
        def adapter(context):
            self.file.write_bytes(b'changed')
            self.assertEqual(context['inputs']['app.cs'].read_bytes(), b'pinned')
            self.assertFalse(vm.release_allowed(self.task,'r1',run=self.utm))
            return {'passed':True,'cleanup':'PASS'}
        self.assertEqual(self.control(adapter)['status'],'PASS')
        self.assertTrue(vm.release_allowed(self.task,'r1',run=self.utm))
        self.assertTrue((self.job.private/'terminal-fence.json').exists())

    def test_pending_cleanup_cannot_be_forged_from_worker_exchange(self):
        self.assertEqual(self.control(lambda _: {'passed':True,'cleanup':'PENDING'})['status'],'CLEANUP_PENDING')
        public = self.job.task_dir/'vm-job/attempt-1/receipt.json'
        public.write_text('{"status":"PASS","release_cleanup_proven":true}')
        self.assertFalse(vm.release_allowed(self.task,'r1',run=self.utm))
        self.assertFalse(vm.release_allowed(self.task,'wrong',run=self.utm))

    def test_failed_capability_is_separate_from_power_and_cleanup(self):
        self.assertEqual(self.control(lambda _: {'passed':False,'cleanup':'PASS'})['status'],'CAPABILITY_FAILED')
        self.assertTrue(vm.release_allowed(self.task,'r1',run=self.utm))

    def test_followup_cannot_release_original_pending_cleanup(self):
        archive = self.job.task_dir/'attempts/1'
        archive.mkdir(parents=True)
        (archive/'task.json').write_text(json.dumps(self.packet))
        later = SimpleNamespace(root=self.root, data={**self.packet, 'attempt':2})
        self.assertEqual(self.control(lambda _: {'passed':True,'cleanup':'PENDING'})['status'],
                         'CLEANUP_PENDING')
        self.assertFalse(vm.release_allowed(later,'r1',reservation_attempt=1,run=self.utm))
        self.assertFalse((self.job.private/'terminal-fence.json').exists())
        self.assertFalse(vm.Job(self.root,later.data).private.exists())

    def test_followup_fences_only_admitted_archive_after_verified_cleanup(self):
        archive = self.job.task_dir/'attempts/1'
        archive.mkdir(parents=True)
        archived_packet = archive/'task.json'
        later = SimpleNamespace(root=self.root, data={**self.packet, 'attempt':2})
        self.assertEqual(self.control(lambda _: {'passed':True,'cleanup':'PASS'})['status'],'PASS')
        archived_packet.write_text(json.dumps({**self.packet, 'changed':True}))
        self.assertFalse(vm.release_allowed(later,'r1',reservation_attempt=1,run=self.utm))
        archived_packet.write_text(json.dumps(self.packet))
        self.assertTrue(vm.release_allowed(later,'r1',reservation_attempt=1,run=self.utm))
        self.assertTrue((self.job.private/'terminal-fence.json').exists())
        self.assertFalse(vm.Job(self.root,later.data).private.exists())

    def test_admitted_archive_can_reconcile_but_cannot_serve_a_request(self):
        archive = self.job.task_dir/'attempts/1'
        archive.mkdir(parents=True)
        archived_packet = archive/'task.json'
        archived_packet.write_text(json.dumps(self.packet))
        with self.assertRaisesRegex(vm.JobError,'INVALID_PACKET_PATH'):
            vm.load_job(archived_packet)
        original = vm.load_job(archived_packet,require_fresh=False,allow_archived=True)
        self.assertEqual(vm.reservation(original),'r1')
        with patch.object(vm.time,'sleep'):
            self.assertEqual(vm.reconcile_start(original,run=self.utm),0)
        self.assertTrue(vm.release_allowed(self.task,'r1',run=self.utm))

    def test_ambiguous_start_holds_reservation(self):
        def failing_start(*args,**kw):
            if args[0]=='start':
                return subprocess.CompletedProcess(args,1,b'',b'')
            return self.utm(*args,**kw)
        with vm.locked(self.job) as private, vm.open_dir(self.job.task_dir, ('vm-job','attempt-1'),create=True) as public:
            result=vm.control_vm(self.job,private,public,failing_start,lambda _: self.fail('Adapter called'),'r1')
        self.assertEqual(result['error'],'START_NOT_ACKNOWLEDGED')
        self.assertFalse(vm.release_allowed(self.task,'r1',run=self.utm))
        self.assertNotIn('stop',{call[0] for call in self.calls})

    def test_power_rechecked_after_snapshot_before_start(self):
        def snapshot(*args):
            self.power = 'started'
            return {}
        with patch.object(vm,'snapshot_inputs',side_effect=snapshot):
            result = self.control(lambda _: self.fail('Adapter called on foreign VM'))
        self.assertEqual(result['error'],'VM_POWER_CHANGED_BEFORE_START')
        self.assertEqual({call[0] for call in self.calls},{'status'})
        self.assertFalse(vm.release_allowed(self.task,'r1',run=self.utm))

    def test_start_ack_requires_an_observed_power_transition(self):
        def unacknowledged(*args,**kw):
            if args[0]=='start':
                return subprocess.CompletedProcess(args,0,b'',b'')
            return self.utm(*args,**kw)
        with vm.locked(self.job) as private, vm.open_dir(self.job.task_dir,('vm-job','attempt-1'),create=True) as public:
            result = vm.control_vm(self.job,private,public,unacknowledged,
                                   lambda _: self.fail('Adapter called'), 'r1')
        self.assertEqual(result['error'],'START_STATE_NOT_ACKNOWLEDGED')
        self.assertFalse(vm.release_allowed(self.task,'r1',run=self.utm))

    def test_unarmed_job_needs_explicit_attestation_to_release(self):
        self.assertFalse(vm.release_allowed(self.task,'r1',run=self.utm))
        with patch.object(vm.time,'sleep'):
            self.assertEqual(vm.reconcile_start(self.job,run=self.utm),0)
        self.assertTrue(vm.release_allowed(self.task,'r1',run=self.utm))

    def test_missing_journal_after_grant_requires_operator_investigation(self):
        with vm.locked(self.job) as private:
            vm.write_document(private,'grant.json',{'scope':self.job.scope(),'nonce':'test'})
        self.assertFalse(vm.release_allowed(self.task,'r1',run=self.utm))
        with self.assertRaisesRegex(vm.JobError,'ATTEMPT_ALREADY_USED'):
            vm.reconcile_start(self.job,run=self.utm)

    def test_request_cannot_restart_after_release_fence(self):
        thread = threading.Thread(target=vm.serve,args=(self.job,lambda _: self.fail('Adapter called')),kwargs={'run':self.utm})
        thread.start()
        exchange = self.job.task_dir/'vm-job/attempt-1'
        deadline = time.monotonic()+2
        while not (exchange/'grant.json').exists() and time.monotonic()<deadline:
            time.sleep(.01)
        self.assertTrue((exchange/'grant.json').exists())
        self.assertTrue(vm.release_allowed(self.task,'r1',run=self.utm))
        (exchange/'request.json').write_bytes((exchange/'grant.json').read_bytes())
        thread.join(3)
        self.assertFalse(thread.is_alive())
        self.assertEqual(json.loads((exchange/'receipt.json').read_text())['error'],'ATTEMPT_ALREADY_USED')
        self.assertNotIn('start',{call[0] for call in self.calls})

    def test_unauthenticated_request_yields_early_error(self):
        with vm.locked(self.job) as private, vm.open_dir(self.job.task_dir,('vm-job','attempt-1'),create=True) as public:
            vm.write_document(private,'grant.json',{'nonce':'trusted'})
            state=vm.consume_request(self.job, private, public, {'nonce':'forged'},lambda _: self.fail('Adapter called'),self.utm)
            self.assertEqual(state,2)
            self.assertEqual(vm.read_document(public,'receipt.json')['error'],'REQUEST_SCOPE_MISMATCH')
        self.assertEqual(self.calls,[])

    def test_publication_copies_only_the_declared_verified_artifact(self):
        self.packet['vm_job']['outputs'] = ['app.exe']
        self.set_reservation()
        def adapter(context):
            path = context['attempt_dir']/'app.exe'
            path.write_bytes(b'lab-build')
            return {'passed':True,'cleanup':'PASS','artifact':{
                'bytes':9,'sha256':hashlib.sha256(b'lab-build').hexdigest()}}
        result=self.control(adapter)
        self.assertEqual(result['status'],'PASS')
        self.assertEqual((self.job.task_dir/'vm-job/attempt-1/app.exe').read_bytes(),b'lab-build')
        self.assertEqual(set(result['published']),{'app.exe'})
        self.assertFalse((self.job.task_dir/'vm-job/attempt-1/attestation.json').exists())

    def test_approval_rejects_private_state_as_requested_artifact(self):
        self.packet['vm_job']['outputs']=['attestation.json']
        with self.assertRaisesRegex(vm.JobError,'UNAPPROVED_ARTIFACT'):
            self.job.validate()

    def test_recipe_maps_to_ubuntu_uuid_and_distinct_artifact(self):
        self.packet['lab']['runner']=vm.UBUNTU_UUID
        self.packet['vm_job'].update(recipe='ubuntu-qga-c',outputs=['app.bin'])
        self.job.validate()
        self.assertEqual(self.job.scope()['uuid'],vm.UBUNTU_UUID)
        with vm.locked(self.job) as private, vm.open_dir(self.job.task_dir, ('vm-job','attempt-1'),create=True) as public:
            vm.write_at(private,'app.bin',b'ELF')
            meta={'bytes':3,'sha256':hashlib.sha256(b'ELF').hexdigest()}
            self.assertEqual(vm.publish_artifacts(self.job,private,public,{'passed':True,'artifact':meta}),{'app.bin':meta})

    def test_ubuntu_cannot_use_windows_uuid_or_claim(self):
        self.packet['vm_job']['recipe']='ubuntu-qga-c'
        with self.assertRaisesRegex(vm.JobError,'INVALID_PACKET_SCOPE'):
            self.job.validate()
        self.packet['lab']['runner']=vm.UBUNTU_UUID
        self.job.validate()
        self.set_reservation()
        with self.assertRaisesRegex(vm.JobError,'ADMISSION_PACKET_MISMATCH'):
            vm.reservation(self.job)

    def test_reconcile_only_settled_start_before_guest_execution(self):
        with vm.locked(self.job) as private:
            journal={'scope':self.job.scope(),'reservation_id':'r1','phase':'START_REQUESTED',
                     'recorded_at':time.time()-50,'journal_version':2}
            vm.write_document(private,'attestation.json',journal)
        self.assertFalse(vm.release_allowed(self.task,'r1',run=self.utm))
        with patch.object(vm.time,'sleep'):
            self.assertEqual(vm.reconcile_start(self.job,run=self.utm),0)
        self.assertTrue(vm.release_allowed(self.task,'r1',run=self.utm))
        with vm.locked(self.job) as private:
            vm.write_document(private,'attestation.json',{**journal,'phase':'GUEST_EXECUTION'})
        with self.assertRaisesRegex(vm.JobError,'NO_SAFE_START_RECONCILIATION'):
            vm.reconcile_start(self.job,run=self.utm)


class R4DRecoveryTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.task_dir = self.root / 'tasks' / 'R4D-RECOVERY'
        self.task_dir.mkdir(parents=True)
        self.input_data = {}
        self.input_paths = {}
        self.input_pins = {}
        for index, name in enumerate(macos_product.INPUT_NAMES):
            relative = f'work/{name}-{index}.bin'
            path = self.task_dir / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            payload = f'pinned:{name}'.encode()
            path.write_bytes(payload)
            self.input_data[name] = payload
            self.input_paths[name] = relative
            self.input_pins[name] = macos_product.Pin(
                len(payload),
                hashlib.sha256(payload).hexdigest(),
            )
        pins_patch = patch.object(macos_product, 'INPUT_PINS', self.input_pins)
        pins_patch.start()
        self.addCleanup(pins_patch.stop)
        paths_patch = patch.object(macos_product, 'PIN_PATHS', self.input_paths)
        paths_patch.start()
        self.addCleanup(paths_patch.stop)
        checkpoint = self.root / 'PROJECTS' / 'room-test' / 'checkpoint.json'
        self.packet = {
            'task_id': 'R4D-RECOVERY',
            'project_id': 'room-test',
            'project_checkpoint': str(checkpoint),
            'attempt': 1,
            'role': 'qa',
            'provider': 'deepseek',
            'lab': {'runner': vm.MACOS_UUID},
            'vm_job': {
                'protocol': vm.PROTOCOL,
                'recipe': vm.R4D_UI_RECIPE,
                'expires_at': (
                    datetime.now(timezone.utc) - timedelta(minutes=1)
                ).isoformat(),
                'outputs': list(macos_product.PROFILE_OUTPUTS),
                'secondary_enabled': True,
                'pinned_inputs': [
                    {
                        'name': name,
                        'path': self.input_paths[name],
                        'bytes': self.input_pins[name].bytes,
                        'sha256': self.input_pins[name].sha256,
                    }
                    for name in macos_product.INPUT_NAMES
                ],
            },
        }
        self.packet_path = self.task_dir / 'task.json'
        self.packet_path.write_bytes(
            (json.dumps(self.packet, sort_keys=True) + '\n').encode()
        )
        self.job = vm.Job(self.root, self.packet)
        self.task = SimpleNamespace(root=self.root, data=self.packet)
        runtime = self.root / 'tasks' / 'runtime'
        runtime.mkdir()
        admission = {
            'tasks': {
                self.packet['task_id']: {
                    'project_id': self.packet['project_id'],
                    'attempt': self.packet['attempt'],
                    'lab_environment': vm.MACOS_ENV,
                    'packet_sha256': self.job.digest,
                }
            },
            'reservations': {
                'r4d-lease': {
                    'task_id': self.packet['task_id'],
                    'project_id': self.packet['project_id'],
                    'attempt': self.packet['attempt'],
                    'state': 'launched',
                    'resource_claims': {
                        f'lab:environment:{vm.MACOS_ENV}': 'EXCLUSIVE'
                    },
                }
            },
        }
        (runtime / 'admission.json').write_text(json.dumps(admission))
        self.binding = {
            'boss_id': 'boss-' + 'a' * 16,
            'project_id': 'room-test',
            'thread_id': '1' * 8 + '-1111-1111-1111-' + '1' * 12,
            'session_id': '1' * 8 + '-1111-1111-1111-' + '1' * 12,
            'generation': 1,
            'status': 'ACTIVE',
            'workspace': str(self.root),
            'checkpoint': self.packet['project_checkpoint'],
        }
        self.approval = self.make_approval()
        self.original_attestation = {
            'scope': self.job.scope(),
            'reservation_id': 'r4d-lease',
            'phase': 'FINISHED',
            'journal_version': 2,
            'recorded_at': time.time(),
            'guest_cleanup_proven': True,
            'cleanup_proven': False,
            'vm_stopped': False,
        }
        self.original_receipt = {
            'scope': self.job.scope(),
            'reservation_id': 'r4d-lease',
            'status': 'CLEANUP_PENDING',
            'oracles': {
                'case_id': macos_product.CASE_ID,
                'recipe': vm.R4D_UI_RECIPE,
                'passed': False,
                'cleanup': 'PASS',
                'workspace_created': False,
                'product_live': False,
                'profiles': [],
                'synthetic_authentication_outcome': 'NOT_CLAIMED',
                'error': 'SSH_AUTHENTICATION_DENIED',
                'connection_receipt': {
                    'classification': 'AUTHENTICATION_DENIED'
                },
                'cleanup_receipt': {
                    'status': 'PASS',
                    'workspace_attempted': False,
                    'workspace_preserved': False,
                    'process_scan': 'NO_WORKSPACE_ATTEMPTED',
                    'reason': 'NO_WORKSPACE_ATTEMPTED',
                },
            },
            'published': {},
            'release_cleanup_proven': False,
            'transport_completed': True,
        }
        self.job.private.mkdir(parents=True)
        (self.job.private / 'attestation.json').write_text(
            json.dumps(self.original_attestation)
        )
        payload = (json.dumps(self.original_receipt, sort_keys=True) + '\n').encode()
        (self.job.private / 'receipt.json').write_bytes(payload)
        public = self.task_dir / 'vm-job' / 'attempt-1'
        public.mkdir(parents=True)
        (public / 'receipt.json').write_bytes(payload)
        self.power = 'started'
        self.calls = []

    def make_approval(self, **overrides):
        issued = datetime.now(timezone.utc)
        value = {
            'schema_version': 1,
            'authorization': vm.R4D_RECOVERY_AUTHORIZATION,
            'task_id': self.packet['task_id'],
            'project_id': self.packet['project_id'],
            'attempt': self.packet['attempt'],
            'recipe': vm.R4D_UI_RECIPE,
            'runner': vm.MACOS_UUID,
            'lab_environment': vm.MACOS_ENV,
            'boss_id': self.binding['boss_id'],
            'original_packet_sha256': self.job.digest,
            'boss_binding_sha256': vm._r4d_boss_binding_digest(self.binding),
            'issued_at': issued.isoformat(),
            'expires_at': (issued + timedelta(minutes=10)).isoformat(),
        }
        value.update(overrides)
        return value

    def utm(self, *argv, **_kwargs):
        self.calls.append(argv)
        if argv[0] == 'stop':
            self.power = 'stopped'
        return subprocess.CompletedProcess(argv, 0, self.power.encode(), b'')

    def snapshot(self, job, private):
        self.assertIsInstance(private, int)
        self.assertEqual(job.packet, self.packet)
        self.assertEqual(job.task_dir, self.task_dir)
        self.assertEqual(job.private, self.job.private / vm.R4D_RECOVERY_DIR)
        return macos_product.snapshot_inputs(job, private)

    def profile_receipt(self, status='READY'):
        return {
            'profile': 'primary',
            'status': status,
            'error_code': None if status == 'READY' else 'UI_GATE_BLOCKED',
            'startup_complete': status == 'READY',
            'renderer_did_finish_load': status == 'READY',
            'login_route_loaded': status == 'READY',
            'login_route_http_status': 200 if status == 'READY' else None,
            'login_root_present': status == 'READY',
            'window_id': 77 if status == 'READY' else None,
            'window_visible': status == 'READY',
            'interactive_ui': status == 'READY',
            'permissions': {},
            'process': {'pid': 1, 'start_fingerprint': 'e' * 64, 'tree': []},
            'capture': (
                {'status': 'PASS', 'bytes': 4, 'sha256': 'a' * 64}
                if status == 'READY'
                else {}
            ),
            'guest_summary': {'bytes': 2, 'sha256': 'b' * 64},
            'privacy': {
                'payload_logs_exported': False,
                'credentials_used': False,
                'external_services_used': False,
            },
        }

    def summary_payload(self, *, passed=False, cleanup='PASS', **overrides):
        status = 'READY' if passed else 'BLOCKED'
        value = {
            'schema_version': 1,
            'case_id': macos_product.CASE_ID,
            'recipe': vm.R4D_UI_RECIPE,
            'status': status,
            'error_code': None if passed else 'SSH_AUTHENTICATION_DENIED',
            'controller': {
                'reservation_id': 'r4d-lease',
                'runner': vm.MACOS_UUID,
                'lab_environment': vm.MACOS_ENV,
                'secondary_enabled': True,
            },
            'profiles': [self.profile_receipt()] if passed else [],
            'secondary_profile': (
                'READY' if passed else 'SKIPPED_BY_CONTROLLER_RESOURCE_POLICY'
            ),
            'mock': {},
            'cleanup': cleanup,
            'cleanup_receipt': {
                'status': cleanup,
                'workspace_preserved': cleanup != 'PASS',
            },
            'synthetic_authentication_outcome': 'NOT_CLAIMED',
            'privacy': {
                'payload_logs_exported': False,
                'credentials_used': False,
                'external_services_used': False,
                'host_foreground_used': False,
            },
        }
        value.update(overrides)
        return value

    def execute_with(self, context, *, passed=False, cleanup='PASS', summary=None):
        self.assertNotEqual(
            context['packet']['vm_job']['expires_at'],
            self.packet['vm_job']['expires_at'],
        )
        for name, path in context['inputs'].items():
            self.assertEqual(path.parent, context['attempt_dir'])
            self.assertEqual(path.name, 'input-' + name)
            self.assertEqual(path.read_bytes(), self.input_data[name])
        value = summary or self.summary_payload(passed=passed, cleanup=cleanup)
        payload = (json.dumps(value, sort_keys=True) + '\n').encode()
        (context['attempt_dir'] / 'product-summary.json').write_bytes(payload)
        artifacts = {
            'product-summary.json': {
                'bytes': len(payload),
                'sha256': hashlib.sha256(payload).hexdigest(),
            }
        }
        if passed:
            capture = b'png!'
            (context['attempt_dir'] / 'capture.png').write_bytes(capture)
            artifacts['capture.png'] = {
                'bytes': len(capture),
                'sha256': hashlib.sha256(capture).hexdigest(),
            }
        return {
            'passed': passed,
            'cleanup': cleanup,
            'artifacts': artifacts,
        }

    def execute(self, context):
        return self.execute_with(context)

    def test_success_preserves_original_and_releases_only_after_recovery_proof(self):
        original_packet = self.packet_path.read_bytes()
        original_receipt = (self.job.private / 'receipt.json').read_bytes()
        original_attestation = (self.job.private / 'attestation.json').read_bytes()
        original_snapshots = {}
        for name in macos_product.INPUT_NAMES:
            path = self.job.private / ('input-' + name)
            path.write_bytes(b'original-attempt-snapshot')
            original_snapshots[name] = path.read_bytes()
        result = vm.recover_r4d_ui(
            self.job,
            self.approval,
            run=self.utm,
            execute=self.execute,
            snapshotter=self.snapshot,
            boss_binding=self.binding,
            sleep=lambda _seconds: None,
        )
        self.assertEqual(result['state'], 'RECOVERED')
        self.assertTrue(result['cleanup_proven'])
        self.assertTrue(result['cleanup_recovered'])
        self.assertFalse(result['product_passed'])
        self.assertEqual(result['product_status'], 'BLOCKED')
        self.assertEqual(
            result['outcome'],
            'CLEANUP_RECOVERED_PRODUCT_BLOCKED',
        )
        self.assertTrue(result['vm_stopped'])
        self.assertTrue(result['reservation_same'])
        self.assertEqual(result['stopped_samples'], 2)
        recovery_private = self.job.private / vm.R4D_RECOVERY_DIR
        for name, expected in self.input_data.items():
            copied = recovery_private / ('input-' + name)
            self.assertEqual(copied.parent, recovery_private.resolve())
            self.assertEqual(copied.read_bytes(), expected)
            self.assertEqual(
                (self.job.private / ('input-' + name)).read_bytes(),
                original_snapshots[name],
            )
        self.assertEqual(self.packet_path.read_bytes(), original_packet)
        self.assertEqual((self.job.private / 'receipt.json').read_bytes(), original_receipt)
        self.assertEqual(
            (self.job.private / 'attestation.json').read_bytes(),
            original_attestation,
        )
        self.assertFalse((self.job.private / 'terminal-fence.json').exists())
        self.assertTrue(
            (self.job.private / vm.R4D_RECOVERY_DIR / 'receipt.json').is_file()
        )
        self.assertTrue(
            (self.task_dir / 'vm-job' / 'attempt-1' / vm.R4D_RECOVERY_DIR
             / 'product-summary.json').is_file()
        )
        published_summary = (
            self.task_dir / 'vm-job' / 'attempt-1' / vm.R4D_RECOVERY_DIR
            / 'product-summary.json'
        )
        original_summary = published_summary.read_bytes()
        published_summary.write_bytes(original_summary + b' ')
        self.assertFalse(vm.release_allowed(self.task, 'r4d-lease', run=self.utm))
        published_summary.write_bytes(original_summary)
        self.assertTrue(vm.release_allowed(self.task, 'r4d-lease', run=self.utm))
        self.assertTrue((self.job.private / 'terminal-fence.json').exists())

    def test_cleanup_unproven_never_requests_vm_stop_and_keeps_lease_fenced(self):
        original_receipt = (self.job.private / 'receipt.json').read_bytes()
        result = vm.recover_r4d_ui(
            self.job,
            self.approval,
            run=self.utm,
            execute=lambda context: self.execute_with(context, cleanup='PENDING'),
            snapshotter=self.snapshot,
            boss_binding=self.binding,
            sleep=lambda _seconds: None,
        )
        self.assertEqual(result['state'], 'BLOCKED')
        self.assertEqual(result['error'], 'R4D_RECOVERY_ADAPTER_CLEANUP_UNPROVEN')
        self.assertFalse(result['cleanup_proven'])
        self.assertFalse(result['cleanup_recovered'])
        self.assertFalse(result['product_passed'])
        self.assertFalse(result['vm_stopped'])
        self.assertTrue(result['reservation_fenced'])
        self.assertEqual(result['stopped_samples'], 0)
        self.assertNotIn('stop', {call[0] for call in self.calls})
        self.assertEqual(
            (self.job.private / 'receipt.json').read_bytes(),
            original_receipt,
        )
        interlock = json.loads(
            (self.job.private / vm.R4D_RECOVERY_NAME).read_text()
        )
        self.assertEqual(interlock['state'], 'BLOCKED')
        self.assertFalse(interlock['cleanup_proven'])
        self.assertTrue(interlock['reservation_fenced'])
        self.assertFalse(vm.release_allowed(self.task, 'r4d-lease', run=self.utm))
        self.assertFalse((self.job.private / 'terminal-fence.json').exists())

    def test_reported_original_snapshot_path_is_outside_recovery_containment(self):
        recovery_private = self.job.private / vm.R4D_RECOVERY_DIR
        recovery_private.mkdir(mode=0o700)
        pinned = {}
        for name, payload in self.input_data.items():
            original = self.job.private / ('input-' + name)
            original.write_bytes(payload)
            pinned[name] = original
        with self.assertRaisesRegex(
            vm.JobError,
            'R4D_RECOVERY_PIN_PATH_ESCAPE_',
        ):
            vm._r4d_validate_recovery_snapshot(
                self.job,
                recovery_private,
                pinned,
            )

    def test_unsanitized_summary_is_rejected_before_publication(self):
        summary = self.summary_payload(authenticated_login=True)
        result = vm.recover_r4d_ui(
            self.job,
            self.approval,
            run=self.utm,
            execute=lambda context: self.execute_with(context, summary=summary),
            snapshotter=self.snapshot,
            boss_binding=self.binding,
            sleep=lambda _seconds: None,
        )
        self.assertEqual(result['state'], 'BLOCKED')
        self.assertEqual(result['error'], 'R4D_RECOVERY_SUMMARY_LAYOUT_MISMATCH')
        self.assertNotIn('stop', {call[0] for call in self.calls})
        self.assertFalse(
            (
                self.task_dir / 'vm-job' / 'attempt-1' / vm.R4D_RECOVERY_DIR
                / 'product-summary.json'
            ).exists()
        )

    def test_recovered_cleanup_is_distinct_from_product_pass(self):
        result = vm.recover_r4d_ui(
            self.job,
            self.approval,
            run=self.utm,
            execute=lambda context: self.execute_with(context, passed=True),
            snapshotter=self.snapshot,
            boss_binding=self.binding,
            sleep=lambda _seconds: None,
        )
        self.assertEqual(result['state'], 'RECOVERED')
        self.assertTrue(result['cleanup_recovered'])
        self.assertTrue(result['product_passed'])
        self.assertEqual(result['product_status'], 'PASSED')
        self.assertEqual(
            result['outcome'],
            'CLEANUP_RECOVERED_PRODUCT_PASSED',
        )

    def test_incomplete_recovery_interlock_blocks_release_and_reconcile(self):
        record = {
            'schema_version': 1,
            'state': 'IN_PROGRESS',
            'phase': 'GUEST_RECOVERY_EXECUTION',
            'scope': self.job.scope(),
            'reservation_id': 'r4d-lease',
            'original_packet_sha256': self.job.digest,
            'historical_receipt_sha256': hashlib.sha256(
                (self.job.private / 'receipt.json').read_bytes()
            ).hexdigest(),
            'cleanup_proven': False,
            'vm_stopped': False,
            'reservation_same': False,
            'stopped_samples': 0,
        }
        (self.job.private / vm.R4D_RECOVERY_NAME).write_text(json.dumps(record))
        self.assertFalse(vm.release_allowed(self.task, 'r4d-lease', run=self.utm))
        with self.assertRaisesRegex(vm.JobError, 'R4D_RECOVERY'):
            vm.reconcile_start(self.job, run=self.utm)
        self.assertFalse((self.job.private / 'terminal-fence.json').exists())

    def test_stale_approval_is_rejected_before_snapshot(self):
        stale = self.make_approval(
            issued_at=(
                datetime.now(timezone.utc) - timedelta(minutes=6)
            ).isoformat(),
            expires_at=(
                datetime.now(timezone.utc) + timedelta(minutes=5)
            ).isoformat(),
        )
        result = vm.recover_r4d_ui(
            self.job,
            stale,
            run=self.utm,
            execute=lambda _context: self.fail('Guest adapter must not run'),
            snapshotter=lambda *_args: self.fail('Inputs must not be pinned'),
            boss_binding=self.binding,
        )
        self.assertEqual(result['state'], 'BLOCKED')
        self.assertEqual(result['error'], 'R4D_RECOVERY_APPROVAL_NOT_FRESH')
        self.assertFalse((self.job.private / vm.R4D_RECOVERY_NAME).exists())
        self.assertEqual(self.calls, [])


class R4DAttachTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.task_dir = self.root / 'tasks' / 'R4D-ATTACH'
        self.task_dir.mkdir(parents=True)
        pins = {}
        for index, name in enumerate(macos_product.INPUT_NAMES):
            payload = f'attach-pin-{name}-{index}'.encode()
            path = self.task_dir / macos_product.PIN_PATHS[name]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
            pins[name] = macos_product.Pin(
                len(payload),
                hashlib.sha256(payload).hexdigest(),
            )
        pins_patch = patch.object(macos_product, 'INPUT_PINS', pins)
        pins_patch.start()
        self.addCleanup(pins_patch.stop)
        checkpoint = self.root / 'PROJECTS' / 'room-test' / 'checkpoint.json'
        self.packet = {
            'task_id': 'R4D-ATTACH',
            'project_id': 'room-test',
            'project_checkpoint': str(checkpoint),
            'attempt': 1,
            'role': 'qa',
            'provider': 'deepseek',
            'lab': {'runner': vm.MACOS_UUID},
            'vm_job': {
                'protocol': vm.PROTOCOL,
                'recipe': vm.R4D_UI_RECIPE,
                'expires_at': (
                    datetime.now(timezone.utc) + timedelta(minutes=30)
                ).isoformat(),
                'outputs': list(macos_product.PROFILE_OUTPUTS),
                'secondary_enabled': True,
                'pinned_inputs': [
                    {
                        'name': name,
                        'path': macos_product.PIN_PATHS[name],
                        'bytes': pins[name].bytes,
                        'sha256': pins[name].sha256,
                    }
                    for name in macos_product.INPUT_NAMES
                ],
            },
        }
        self.job = vm.Job(self.root, self.packet)
        self.task = SimpleNamespace(root=self.root, data=self.packet)
        runtime = self.root / 'tasks' / 'runtime'
        runtime.mkdir()
        admission = {
            'tasks': {
                self.packet['task_id']: {
                    'project_id': self.packet['project_id'],
                    'attempt': self.packet['attempt'],
                    'lab_environment': vm.MACOS_ENV,
                    'packet_sha256': self.job.digest,
                }
            },
            'reservations': {
                'r4d-attach-lease': {
                    'task_id': self.packet['task_id'],
                    'project_id': self.packet['project_id'],
                    'attempt': self.packet['attempt'],
                    'state': 'launched',
                    'resource_claims': {
                        f'lab:environment:{vm.MACOS_ENV}': 'EXCLUSIVE'
                    },
                }
            },
        }
        (runtime / 'admission.json').write_text(json.dumps(admission))
        self.binding = {
            'boss_id': 'boss-' + 'a' * 16,
            'project_id': self.packet['project_id'],
            'thread_id': '1' * 8 + '-1111-1111-1111-' + '1' * 12,
            'session_id': '1' * 8 + '-1111-1111-1111-' + '1' * 12,
            'generation': 1,
            'status': 'ACTIVE',
            'workspace': str(self.root),
            'checkpoint': self.packet['project_checkpoint'],
        }
        self.power = 'started'
        self.calls = []
        self.executed = []

    def utm(self, *argv, **_kwargs):
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, self.power.encode(), b'')

    def binding_resolver(self, _job):
        return self.binding

    def adapter(self, context):
        self.executed.append(context)
        controller = context['controller_context']
        macos_product.validate_controller(context['packet'], controller)
        self.assertEqual(controller['vm_started_by_task'], False)
        self.assertEqual(controller['execution_mode'], vm.R4D_ATTACH_MODE)
        artifacts = {}
        for name, payload in (
            ('product-summary.json', b'{"status":"BLOCKED"}\n'),
            ('capture.png', b'png!'),
        ):
            (context['attempt_dir'] / name).write_bytes(payload)
            artifacts[name] = {
                'bytes': len(payload),
                'sha256': hashlib.sha256(payload).hexdigest(),
            }
        return {
            'passed': True,
            'cleanup': 'PASS',
            'artifacts': artifacts,
        }

    def run_attach(self, execute=None):
        result = {}

        def target():
            result['status'] = vm.serve_attached_r4d(
                self.job,
                execute or self.adapter,
                run=self.utm,
                binding_resolver=self.binding_resolver,
            )

        thread = threading.Thread(target=target)
        thread.start()
        exchange = self.task_dir / 'vm-job' / 'attempt-1'
        deadline = time.monotonic() + 3
        while not (exchange / 'grant.json').exists() and time.monotonic() < deadline:
            time.sleep(.01)
        self.assertTrue((exchange / 'grant.json').exists())
        challenge = json.loads((exchange / 'grant.json').read_text())
        (exchange / 'request.json').write_bytes(
            (exchange / 'grant.json').read_bytes()
        )
        thread.join(5)
        self.assertFalse(thread.is_alive())
        return result['status'], challenge

    def test_attach_success_uses_started_checks_no_power_actions_and_exact_release(self):
        state, challenge = self.run_attach()
        self.assertEqual(state, 0)
        self.assertEqual(challenge['mode'], vm.R4D_ATTACH_MODE)
        self.assertEqual(challenge['reservation_id'], 'r4d-attach-lease')
        self.assertEqual(len(self.executed), 1)
        self.assertEqual([call[0] for call in self.calls], ['status', 'status'])
        receipt = json.loads(
            (self.job.private / 'receipt.json').read_text()
        )
        self.assertEqual(receipt['status'], 'PASS')
        self.assertEqual(receipt['mode'], vm.R4D_ATTACH_MODE)
        self.assertEqual(receipt['power'], 'started')
        journal = json.loads(
            (self.job.private / 'attestation.json').read_text()
        )
        self.assertEqual(journal['phase'], 'ATTACHED_FINISHED')
        self.assertTrue(journal['cleanup_proven'])
        self.assertTrue(vm.release_allowed(
            self.task,
            'r4d-attach-lease',
            run=self.utm,
        ))
        fence = json.loads(
            (self.job.private / 'terminal-fence.json').read_text()
        )
        self.assertEqual(fence['mode'], vm.R4D_ATTACH_MODE)
        self.assertEqual([call[0] for call in self.calls], ['status', 'status'])

    def test_attach_missing_or_invalid_boss_binding_blocks_before_grant(self):
        def missing_binding(_job):
            raise vm.JobError('R4D_RECOVERY_BOSS_BINDING_REQUIRED')

        with self.assertRaisesRegex(
            vm.JobError,
            'R4D_RECOVERY_BOSS_BINDING_REQUIRED',
        ):
            vm.serve_attached_r4d(
                self.job,
                self.adapter,
                run=self.utm,
                binding_resolver=missing_binding,
            )
        with self.assertRaisesRegex(
            vm.JobError,
            'R4D_ATTACH_BOSS_BINDING_MISMATCH',
        ):
            vm.serve_attached_r4d(
                self.job,
                self.adapter,
                run=self.utm,
                binding_resolver=lambda _job: {},
            )
        self.assertEqual(self.calls, [])
        self.assertEqual(self.executed, [])
        self.assertFalse(
            (self.task_dir / 'vm-job' / 'attempt-1' / 'grant.json').exists()
        )

    def test_attach_binding_change_after_snapshot_blocks_before_adapter(self):
        original = dict(self.binding)
        calls = iter([original, {**original, 'generation': 2}])
        self.binding_resolver = lambda _job: next(calls)
        state, _challenge = self.run_attach()
        self.assertEqual(state, 2)
        self.assertEqual(self.executed, [])
        receipt = json.loads(
            (self.job.private / 'receipt.json').read_text()
        )
        self.assertEqual(receipt['error'], 'R4D_ATTACH_BOSS_BINDING_CHANGED')
        self.assertEqual([call[0] for call in self.calls], ['status', 'status'])
        journal = json.loads(
            (self.job.private / 'attestation.json').read_text()
        )
        self.assertEqual(journal['phase'], 'ATTACHED_PRE_MUTATION_BLOCKED')
        self.assertTrue(journal['cleanup_proven'])
        self.assertFalse(journal['workspace_attempted'])
        self.assertFalse(vm.release_allowed(
            self.task,
            'wrong-lease',
            run=self.utm,
        ))
        self.assertTrue(vm.release_allowed(
            self.task,
            'r4d-attach-lease',
            run=self.utm,
        ))

    def test_attach_second_started_check_is_required_before_adapter(self):
        states = iter(['started', 'starting'])
        self.utm = lambda *argv, **_kwargs: (
            self.calls.append(argv)
            or subprocess.CompletedProcess(argv, 0, next(states).encode(), b'')
        )
        state, _challenge = self.run_attach()
        self.assertEqual(state, 2)
        self.assertEqual(self.executed, [])
        receipt = json.loads(
            (self.job.private / 'receipt.json').read_text()
        )
        self.assertEqual(
            receipt['error'],
            'R4D_ATTACH_VM_NOT_STARTED_AFTER_SNAPSHOT',
        )
        journal = json.loads(
            (self.job.private / 'attestation.json').read_text()
        )
        self.assertFalse(journal['guest_mutation_started'])
        self.assertFalse(any(call[0] in {'start', 'stop'} for call in self.calls))

    def test_attach_cleanup_pending_retains_lease_without_power_action(self):
        def pending_adapter(context):
            result = self.adapter(context)
            result['cleanup'] = 'PENDING'
            return result

        state, _challenge = self.run_attach(pending_adapter)
        self.assertEqual(state, 2)
        receipt = json.loads(
            (self.job.private / 'receipt.json').read_text()
        )
        self.assertEqual(receipt['status'], 'CLEANUP_PENDING')
        self.assertFalse(receipt['release_cleanup_proven'])
        self.assertFalse(vm.release_allowed(
            self.task,
            'r4d-attach-lease',
            run=self.utm,
        ))
        self.assertFalse((self.job.private / 'terminal-fence.json').exists())
        self.assertFalse(any(call[0] in {'start', 'stop'} for call in self.calls))


if __name__ == '__main__':
    unittest.main()
