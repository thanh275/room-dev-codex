"""Admission-scoped VM jobs with controller-owned power receipts."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import time

from devroom_vm_pg_lab import (
    ARCHIVE_BYTES as PG_ARCHIVE_BYTES,
    ARCHIVE_SHA256 as PG_ARCHIVE_SHA256,
    ARCHIVE_NAME as PG_ARCHIVE_NAME,
    ARCHIVE_URL as PG_ARCHIVE_URL,
    EXPECTED_TASK_ID as PG_EXPECTED_TASK_ID,
    MAX_ARCHIVE_BYTES as PG_MAX_ARCHIVE_BYTES,
    ORIGINAL_RUNNER_SCRIPT_BYTES as PG_ORIGINAL_RUNNER_BYTES,
    ORIGINAL_RUNNER_SCRIPT_SHA256 as PG_ORIGINAL_RUNNER_SHA256,
    PREFIX_PROCESS_SCAN as PG_PREFIX_PROCESS_SCAN,
    PROCESS_SCAN as PG_PROCESS_SCAN,
    PgLabError,
    RECIPE_ID as PG_LAB_RECIPE,
    SUMMARY_NAME as PG_LAB_SUMMARY,
    WORKSPACE_NAME_RE as PG_WORKSPACE_NAME_RE,
    WORKSPACE_INSPECT as PG_WORKSPACE_INSPECT,
    WORKSPACE_SCAN as PG_WORKSPACE_SCAN,
    validate_packet as validate_pg_lab_packet,
)

UTM = '/Applications/UTM.app/Contents/MacOS/utmctl'
WINDOWS_UUID = '00000002-1234-4ABC-8000-000000000002'
WINDOWS_ENV = 'utm-winlab'
PROTOCOL = 'devroom-vm-job-v1'
UBUNTU_UUID = '00000001-1234-4ABC-8000-000000000001'
UBUNTU_ENV = 'utm-ubuntu'
MACOS_UUID = '00000003-1234-4ABC-8000-000000000003'
MACOS_ENV = 'utm-maclab'
MACOS_RECIPE = 'macos-xcode-gui'
MACOS_GUEST_ACTIVATION_RECIPE = 'macos-guest-c-activation-v1'
R4D_UI_RECIPE = 'macos-electron-r4d-ui-v1'
R4D_ATTACH_MODE = 'attached-r4d'
R4D_ATTACH_JOURNAL_VERSION = 3
R4D_RECOVERY_AUTHORIZATION = 'BOSS_ONE_TIME_R4D_UI_RECOVERY'
R4D_RECOVERY_NAME = 'recover-r4d-ui.json'
R4D_RECOVERY_DIR = 'recover-r4d-ui'
R4D_RECOVERY_APPROVAL_MAX_AGE = 5 * 60
R4D_RECOVERY_APPROVAL_MAX_WINDOW = 15 * 60
R4D_CASE_ID = 'example-r4d-electron-macos-ui-only-v1'
R4D_SUMMARY_KEYS = {
    'schema_version',
    'case_id',
    'recipe',
    'status',
    'error_code',
    'controller',
    'profiles',
    'secondary_profile',
    'mock',
    'cleanup',
    'cleanup_receipt',
    'synthetic_authentication_outcome',
    'privacy',
}
R4D_SUMMARY_PRIVACY_KEYS = {
    'payload_logs_exported',
    'credentials_used',
    'external_services_used',
    'host_foreground_used',
}
R4D_PROFILE_KEYS = {
    'profile',
    'status',
    'error_code',
    'startup_complete',
    'renderer_did_finish_load',
    'login_route_loaded',
    'login_route_http_status',
    'login_root_present',
    'window_id',
    'window_visible',
    'interactive_ui',
    'permissions',
    'process',
    'capture',
    'guest_summary',
    'privacy',
}
R4D_PROFILE_PRIVACY_KEYS = {
    'payload_logs_exported',
    'credentials_used',
    'external_services_used',
}
WINDOWS_ARTIFACT_TRANSFER_RECIPE = 'windows-electron-arm64-artifact-transfer'
WINDOWS_SESSION1_OBSERVER_RECIPE = 'windows-session1-synthetic-observer-v1'
WINDOWS_GUEST_CLI_ACTIVATION_RECIPE = 'windows-guest-cli-activation-v1'
WINDOWS_GUEST_CLI_READINESS_RECIPE = 'windows-guest-cli-readiness-v1'
WINDOWS_GUEST_WORKLOAD_RECIPE = 'windows-guest-workload-v1'
UBUNTU_GUEST_CLI_READINESS_RECIPE = 'ubuntu-guest-cli-readiness-v1'
GUEST_CLI_READINESS_ARTIFACT = 'guest-cli-readiness.json'
UBUNTU_GUEST_TEXT_PILOT_RECIPE = 'ubuntu-guest-codex-text-pilot-v1'
UBUNTU_GUEST_WORKLOAD_RECIPE = 'ubuntu-guest-workload-v1'
UBUNTU_GUEST_WORKLOAD_RESULT = 'guest-workload-result.json'
UBUNTU_GUEST_WORKLOAD_OUTPUT = 'guest-workload-output.bin'
UBUNTU_GUEST_LOGIN_ATTACHED_MODE = 'ubuntu-login-attached'
WINDOWS_GUEST_SHUTDOWN_COMMAND = (
    r'C:\Windows\System32\shutdown.exe',
    '/s',
    '/t',
    '0',
)
MACOS_FIXTURE_INPUTS = {
    'App.swift': 'cf259d450820db5fda2677e45e076b177041260cc7d7340db0d18c8fe9dd2753',
    'project.pbxproj': '3049969cbb89a72db7f235d60218176dba1f888a0da812f96ceed4db2e0f404f',
}
RECIPES = {
    'windows-ga': (WINDOWS_UUID, WINDOWS_ENV, {'developer', 'qa'}, {'app.exe'}),
    'windows-uia': (WINDOWS_UUID, WINDOWS_ENV, {'qa'}, {'app.exe','gui-result.json','oracle.json'}),
    WINDOWS_SESSION1_OBSERVER_RECIPE: (
        WINDOWS_UUID,
        WINDOWS_ENV,
        {'qa'},
        {'observer-result.json'},
    ),
    WINDOWS_GUEST_CLI_ACTIVATION_RECIPE: (
        WINDOWS_UUID, WINDOWS_ENV, {'qa'}, {'windows-activation.json'},
    ),
    WINDOWS_GUEST_CLI_READINESS_RECIPE: (
        WINDOWS_UUID,
        WINDOWS_ENV,
        {'developer', 'qa'},
        {GUEST_CLI_READINESS_ARTIFACT},
    ),
    WINDOWS_GUEST_WORKLOAD_RECIPE: (
        WINDOWS_UUID, WINDOWS_ENV, {'developer'},
        {'candidate.exe', 'windows-guest-result.json', 'W03-case-receipt.json',
         'W04-case-receipt.json', 'W05-case-receipt.json', 'W05-capture.png'},
    ),
    'ubuntu-qga-c': (UBUNTU_UUID, UBUNTU_ENV, {'developer', 'qa'}, {'app.bin'}),
    UBUNTU_GUEST_CLI_READINESS_RECIPE: (
        UBUNTU_UUID,
        UBUNTU_ENV,
        {'developer', 'qa'},
        {GUEST_CLI_READINESS_ARTIFACT},
    ),
    UBUNTU_GUEST_TEXT_PILOT_RECIPE: (
        UBUNTU_UUID, UBUNTU_ENV, {'qa'}, {'guest-model-text.json'},
    ),
    UBUNTU_GUEST_WORKLOAD_RECIPE: (
        UBUNTU_UUID,
        UBUNTU_ENV,
        {'builder', 'developer'},
        {UBUNTU_GUEST_WORKLOAD_RESULT, UBUNTU_GUEST_WORKLOAD_OUTPUT},
    ),
    PG_LAB_RECIPE: (UBUNTU_UUID, UBUNTU_ENV, {'qa'}, {PG_LAB_SUMMARY}),
    MACOS_RECIPE: (MACOS_UUID, MACOS_ENV, {'qa'}, {'app.zip', 'gui-summary.json', 'capture.png'}),
    MACOS_GUEST_ACTIVATION_RECIPE: (
        MACOS_UUID, MACOS_ENV, {'builder'}, {'macos-guest-activation.json', 'macos-guest-main.c'},
    ),
    R4D_UI_RECIPE: (MACOS_UUID, MACOS_ENV, {'qa'}, {'product-summary.json', 'capture.png'}),
}
PRODUCT_RECIPES = {
    WINDOWS_ARTIFACT_TRANSFER_RECIPE: (WINDOWS_UUID, WINDOWS_ENV, {'qa'}, {'product-summary.json'}),
    'windows-electron-arm64': (WINDOWS_UUID, WINDOWS_ENV, {'qa'}, {'product-summary.json', 'capture.png'}),
    'windows-qt-arm64': (WINDOWS_UUID, WINDOWS_ENV, {'qa'}, {'product-summary.json', 'capture.png'}),
    'macos-electron-arm64': (MACOS_UUID, MACOS_ENV, {'qa'}, {'product-summary.json', 'capture.png'}),
    'macos-qt-arm64': (MACOS_UUID, MACOS_ENV, {'qa'}, {'product-summary.json', 'capture.png'}),
}
RECIPES.update(PRODUCT_RECIPES)
COMPONENT = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z')
NOFOLLOW_DIR = os.O_DIRECTORY | os.O_NOFOLLOW


class JobError(RuntimeError):
    pass


@dataclass(frozen=True)
class Job:
    root: Path
    packet: dict

    @property
    def task_id(self):
        return self.packet['task_id']

    @property
    def recipe(self):
        return self.packet['vm_job']['recipe']

    @property
    def target(self):
        return RECIPES.get(self.recipe, (None, None, set(), set()))

    @property
    def is_r4d_ui(self):
        return self.recipe == R4D_UI_RECIPE

    @property
    def is_product(self):
        return self.recipe in PRODUCT_RECIPES

    @property
    def is_windows_session1_synthetic(self):
        return self.recipe == WINDOWS_SESSION1_OBSERVER_RECIPE

    @property
    def is_guest_cli_readiness(self):
        return self.recipe in {
            WINDOWS_GUEST_CLI_READINESS_RECIPE,
            UBUNTU_GUEST_CLI_READINESS_RECIPE,
        }

    @property
    def is_macos_guest_activation(self):
        return self.recipe == MACOS_GUEST_ACTIVATION_RECIPE

    @property
    def is_windows_guest_activation(self):
        return self.recipe == WINDOWS_GUEST_CLI_ACTIVATION_RECIPE

    @property
    def is_windows_guest_login(self):
        return self.recipe == WINDOWS_GUEST_WORKLOAD_RECIPE

    @property
    def is_guest_text_pilot(self):
        return self.recipe == UBUNTU_GUEST_TEXT_PILOT_RECIPE

    @property
    def is_guest_workload(self):
        return self.recipe == UBUNTU_GUEST_WORKLOAD_RECIPE

    @property
    def is_pg_lab(self):
        return self.recipe == PG_LAB_RECIPE

    @property
    def attempt(self):
        return self.packet['attempt']

    @property
    def task_dir(self):
        return self.root / 'tasks' / self.task_id

    @property
    def private(self):
        return self.root / 'tasks' / 'runtime' / 'vm-jobs' / self.task_id / f'attempt-{self.attempt}'

    @property
    def digest(self):
        return hashlib.sha256(json.dumps(self.packet, sort_keys=True).encode()).hexdigest()

    def scope(self):
        return {'task_id': self.task_id, 'project_id': self.packet['project_id'], 'attempt': self.attempt,
                'recipe': self.recipe, 'uuid': self.target[0], 'packet_sha256': self.digest}

    def validate(self, *, require_fresh=True, allow_product_preflight=False):
        owner = self.packet.get('project_id')
        if (not isinstance(self.task_id, str) or not COMPONENT.fullmatch(self.task_id)
                or not isinstance(owner, str) or not owner
                or type(self.attempt) is not int or self.attempt < 1
                or (self.packet.get('provider') != 'deepseek'
                    and not ((self.is_guest_workload or self.is_macos_guest_activation
                              or self.is_windows_guest_login)
                             and self.packet.get('provider') == 'openai-login'))
                or self.packet['vm_job'].get('protocol') != PROTOCOL
                or self.packet.get('role') not in self.target[2]
                or self.packet.get('lab', {}).get('runner') != self.target[0]):
            raise JobError('INVALID_PACKET_SCOPE')
        if self.is_r4d_ui:
            from devroom_vm_macos_product import ProductRouteError, validate_packet as validate_r4d_packet
            try:
                validate_r4d_packet(self.packet, require_fresh=require_fresh)
            except ProductRouteError as error:
                raise JobError(str(error)) from error
        if self.is_windows_session1_synthetic:
            from devroom_vm_windows_product import (
                ProductTransportError,
                validate_windows_session1_synthetic_packet,
            )
            try:
                validate_windows_session1_synthetic_packet(
                    self.packet,
                    expected_uuid=self.target[0],
                    expected_env=self.target[1],
                    require_fresh=require_fresh,
                )
            except ProductTransportError as error:
                raise JobError(str(error)) from error
        if self.is_guest_cli_readiness:
            from devroom_vm_guest_cli import ReadinessError, validate_packet
            try:
                validate_packet(
                    self.packet,
                    recipe=self.recipe,
                    expected_uuid=self.target[0],
                    expected_env=self.target[1],
                )
            except ReadinessError as error:
                raise JobError(str(error)) from error
        if self.is_guest_text_pilot:
            from devroom_vm_guest_text_pilot import validate
            if not validate(self.packet):
                raise JobError('GUEST_TEXT_PILOT_SCOPE')
        if self.is_macos_guest_activation:
            from devroom_vm_macos_activate import ActivationError, validate
            try:
                validate(self.packet)
            except ActivationError as error:
                raise JobError(str(error)) from error
        if self.is_windows_guest_activation:
            from devroom_vm_windows_activate import validate
            if not validate(self.packet):
                raise JobError('WINDOWS_GUEST_ACTIVATION_SCOPE')
        if self.is_guest_workload:
            from devroom_vm_guest_workload import WorkloadError, validate_packet
            try:
                validate_packet(self.packet)
            except WorkloadError as error:
                raise JobError(str(error)) from error
        if self.is_windows_guest_login:
            from devroom_vm_windows_login import WindowsLoginError, validate_packet
            try:
                validate_packet(self.packet)
            except WindowsLoginError as error:
                raise JobError(str(error)) from error
        if self.is_product:
            from devroom_vm_windows_product import (
                ProductTransportError,
                is_transport_request,
                validate_transport_packet,
            )
            transport_requested = is_transport_request(self.packet)
            if transport_requested:
                try:
                    validate_transport_packet(
                        self.packet,
                        expected_uuid=self.target[0],
                        expected_env=self.target[1],
                        require_fresh=require_fresh,
                    )
                except ProductTransportError as error:
                    raise JobError(str(error)) from error
            else:
                from devroom_vm_product import ProductError, validate_product_packet
                try:
                    validate_product_packet(
                        self.packet,
                        expected_uuid=self.target[0],
                        expected_env=self.target[1],
                    )
                except ProductError as error:
                    raise JobError(str(error)) from error
                if not allow_product_preflight:
                    raise JobError('PRODUCT_ADAPTER_NOT_VERIFIED')
        if self.is_pg_lab:
            try:
                validate_pg_lab_packet(
                    self.packet,
                    expected_uuid=self.target[0],
                    expected_env=self.target[1],
                )
            except PgLabError as error:
                raise JobError(str(error)) from error
        expiry = self.packet['vm_job'].get('expires_at')
        wanted = self.packet['vm_job'].get('outputs', [])
        eligible = self.target[3]
        if not isinstance(wanted, list) or any(not isinstance(name, str) or name not in eligible for name in wanted):
            raise JobError('UNAPPROVED_ARTIFACT')
        if self.recipe == MACOS_RECIPE:
            inputs = self.packet['vm_job'].get('pinned_inputs')
            if (not isinstance(inputs, list) or len(inputs) != len(MACOS_FIXTURE_INPUTS)
                    or not all(isinstance(item, dict) for item in inputs)
                    or {str(item.get('name')): item.get('sha256') for item in inputs} != MACOS_FIXTURE_INPUTS):
                raise JobError('MACOS_XCODE_INPUTS_REQUIRED')
        if require_fresh:
            if not isinstance(expiry, str):
                raise JobError('EXPIRY_REQUIRED')
            try:
                parsed = datetime.fromisoformat(expiry.replace('Z', '+00:00'))
            except ValueError as error:
                raise JobError('INVALID_EXPIRY') from error
            if parsed.tzinfo is None or parsed <= datetime.now(timezone.utc):
                raise JobError('EXPIRED')


@dataclass(frozen=True)
class RecoverySnapshotJob:
    """Bounded snapshotter view with a recovery-owned destination directory."""

    packet: dict
    task_dir: Path
    private: Path


def read_at(directory, name, *, limit=128 * 1024):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, 'rb') as stream:
        meta = os.fstat(stream.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_size > limit:
            raise JobError('UNSAFE_INPUT_FILE')
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise JobError('INPUT_TOO_LARGE')
        return data


def write_at(directory, name, payload, *, exclusive=False):
    tmp = f'.{name}-{secrets.token_hex(6)}'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        if exclusive:
            os.link(tmp, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
        else:
            os.replace(tmp, name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(tmp, dir_fd=directory)
        except FileNotFoundError:
            pass


def read_document(directory, name, *, limit=128 * 1024):
    result = json.loads(read_at(directory, name, limit=limit))
    if not isinstance(result, dict):
        raise JobError('INVALID_JSON_OBJECT')
    return result


def write_document(directory, name, value, *, exclusive=False):
    write_at(directory, name, (json.dumps(value, sort_keys=True) + '\n').encode(), exclusive=exclusive)


@contextmanager
def open_dir(base, parts=(), *, create=False):
    fd = os.open(base, os.O_RDONLY | NOFOLLOW_DIR)
    try:
        for name in parts:
            if not COMPONENT.fullmatch(name):
                raise JobError('UNSAFE_DIRECTORY')
            if create:
                try:
                    os.mkdir(name, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            child = os.open(name, os.O_RDONLY | NOFOLLOW_DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


@contextmanager
def locked(job):
    with open_dir(job.root, ('tasks', 'runtime', 'vm-jobs', job.task_id, f'attempt-{job.attempt}'), create=True) as directory:
        fd = os.open('execution.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield directory
        finally:
            os.close(fd)


def load_job(path, *, require_fresh=True, allow_archived=False, allow_product_preflight=False):
    path = Path(path).absolute()
    if path.name != 'task.json' or path.resolve() != path:
        raise JobError('INVALID_PACKET_PATH')
    archived_attempt = None
    if path.parent.parent.name == 'tasks':
        task_dir = path.parent
        relative = ('tasks', task_dir.name)
    elif (allow_archived and len(path.parents) >= 5 and path.parents[1].name == 'attempts'
          and path.parents[3].name == 'tasks' and re.fullmatch(r'[1-9][0-9]*', path.parent.name)):
        task_dir = path.parents[2]
        archived_attempt = path.parent.name
        relative = ('tasks', task_dir.name, 'attempts', archived_attempt)
    else:
        raise JobError('INVALID_PACKET_PATH')
    root = task_dir.parent.parent
    with open_dir(root, relative) as task:
        job = Job(root, read_document(task, 'task.json'))
    job.validate(require_fresh=require_fresh, allow_product_preflight=allow_product_preflight)
    if task_dir != job.task_dir or (archived_attempt is not None and archived_attempt != str(job.attempt)):
        raise JobError('PACKET_DIRECTORY_MISMATCH')
    return job


def reservation(job, *, allow_reserved=False):
    with open_dir(job.root, ('tasks', 'runtime')) as runtime:
        state = read_document(runtime, 'admission.json', limit=16 * 1024 * 1024)
    task = state.get('tasks', {}).get(job.task_id, {})
    scope = job.scope()
    wanted = {'packet_sha256': job.digest, 'project_id': scope['project_id'],
              'attempt': job.attempt, 'lab_environment': job.target[1]}
    if any(task.get(key) != value for key, value in wanted.items()):
        raise JobError('ADMISSION_PACKET_MISMATCH')
    states = {'reserved', 'launched'} if allow_reserved else {'launched'}
    matches = [key for key, rec in state.get('reservations', {}).items() if isinstance(rec, dict)
               and rec.get('state') in states and rec.get('task_id') == job.task_id
               and rec.get('project_id') == scope['project_id'] and rec.get('attempt') == job.attempt
               and isinstance(rec.get('resource_claims'), dict)
               and rec['resource_claims'].get(f'lab:environment:{job.target[1]}') == 'EXCLUSIVE']
    if len(matches) != 1:
        raise JobError('EXCLUSIVE_RESERVATION_REQUIRED')
    return matches[0]


def snapshot_inputs(job, private):
    if job.is_r4d_ui:
        from devroom_vm_macos_product import snapshot_inputs as snapshot_r4d_inputs
        return snapshot_r4d_inputs(job, private)
    if job.is_windows_session1_synthetic:
        return {}
    if job.is_guest_cli_readiness or job.is_guest_text_pilot:
        return {}
    from devroom_vm_windows_product import is_transport_request, snapshot_product_input
    if is_transport_request(job.packet):
        return snapshot_product_input(job.task_dir, job.private, job.packet)
    specifications = job.packet['vm_job'].get('pinned_inputs')
    if not isinstance(specifications, list) or not 1 <= len(specifications) <= 16:
        raise JobError('PINNED_INPUTS_REQUIRED')
    pinned = {}
    used_bytes = 0
    for item in specifications:
        name, raw, digest = item.get('name'), item.get('path'), item.get('sha256')
        if (not isinstance(name, str) or not COMPONENT.fullmatch(name) or name in pinned
                or not isinstance(raw, str) or len(raw) > 200
                or not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest)):
            raise JobError('INVALID_PINNED_INPUT')
        parts = raw.split('/')
        if not all(COMPONENT.fullmatch(part) for part in parts):
            raise JobError('ARTIFACT_ESCAPE')
        with open_dir(job.task_dir, parts[:-1]) as source:
            payload = read_at(source, parts[-1], limit=32 * 1024 * 1024 - used_bytes)
        used_bytes += len(payload)
        if hashlib.sha256(payload).hexdigest() != digest:
            raise JobError('INPUT_DIGEST_MISMATCH')
        private_name = 'input-' + name
        write_at(private, private_name, payload, exclusive=True)
        pinned[name] = job.private / private_name
    return pinned


def run_utm(*args, timeout=20, data=None):
    return subprocess.run([UTM, *args], input=data, capture_output=True, timeout=timeout, check=False)


def is_stopped(run, uuid):
    check = run('status', uuid)
    return check.returncode == 0 and check.stdout.strip() == b'stopped'


def request_windows_guest_shutdown(
    job,
    private,
    *,
    cleanup_proven,
    reservation_id,
    run=run_utm,
):
    """Request the one fixed no-force Guest shutdown after owned cleanup.

    Command acknowledgement is not power proof. The caller must still observe
    the UTM power state. This route is limited to the pinned Windows transfer
    recipe with its active exclusive reservation and controller journal.
    """
    from devroom_vm_windows_product import is_transport_request

    windows_group = (
        job.is_windows_guest_login
        and job.packet["vm_job"].get("workload", {}).get("kind") == "DEMO-WINDOWS-GROUP-EXEC"
    )
    if (not windows_group and not job.is_windows_guest_activation
            and (job.recipe != WINDOWS_ARTIFACT_TRANSFER_RECIPE
                 or not is_transport_request(job.packet))):
        raise JobError('WINDOWS_GUEST_SHUTDOWN_SCOPE_MISMATCH')
    if cleanup_proven is not True:
        raise JobError('WINDOWS_GUEST_CLEANUP_NOT_PROVEN')
    if reservation(job) != reservation_id:
        raise JobError('WINDOWS_GUEST_SHUTDOWN_RESERVATION_CHANGED')
    attestation = read_document(private, 'attestation.json')
    if (attestation.get('scope') != job.scope()
            or attestation.get('reservation_id') != reservation_id
            or attestation.get('phase') != 'GUEST_EXECUTION'
            or attestation.get('journal_version') != 2):
        raise JobError('WINDOWS_GUEST_SHUTDOWN_JOURNAL_MISMATCH')

    if windows_group:
        journal = read_document(private, "windows-group-journal.json")
        cleanup = journal.get("cleanup_receipt") or {}
        if (
            journal.get("reservation_id") != reservation_id
            or journal.get("phase") != "STOPPED"
            or journal.get("cleanup") != "PASS"
            or not all(cleanup.get(field) is True for field in (
                "root_absent", "processes_absent", "owned_tasks_absent",
            ))
        ):
            raise JobError("WINDOWS_GROUP_OWNED_CLEANUP_NOT_PROVEN")
    with open_dir(job.root, ('tasks', 'runtime')) as runtime:
        admission = read_document(runtime, 'admission.json', limit=16 * 1024 * 1024)
    claim = f'lab:environment:{job.target[1]}'
    other_claims = [
        key for key, record in admission.get('reservations', {}).items()
        if key != reservation_id and isinstance(record, dict)
        and record.get('state') in {'reserved', 'launched'}
        and record.get('resource_claims', {}).get(claim) == 'EXCLUSIVE'
    ]
    if other_claims:
        raise JobError('WINDOWS_GUEST_SHUTDOWN_PARALLEL_RESERVATION')

    shutdown = run(
        'exec',
        '--hide',
        job.target[0],
        '--cmd',
        *WINDOWS_GUEST_SHUTDOWN_COMMAND,
        timeout=30,
    )
    if shutdown.returncode != 0:
        raise JobError('WINDOWS_GUEST_SHUTDOWN_NOT_ACKNOWLEDGED')
    return shutdown


def _windows_transfer_receipt(job, private, reservation_id):
    """Corroborate the immutable receipt from the exact transfer attempt."""
    with open_dir(job.task_dir, ('vm-job', f'attempt-{job.attempt}')) as public:
        public_payload = read_at(public, 'receipt.json', limit=256 * 1024)
    private_payload = read_at(private, 'receipt.json', limit=256 * 1024)
    if public_payload != private_payload:
        raise JobError('WINDOWS_RECONCILIATION_RECEIPT_COPY_MISMATCH')
    try:
        receipt = json.loads(public_payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise JobError('WINDOWS_RECONCILIATION_RECEIPT_INVALID') from error
    if not isinstance(receipt, dict) or set(receipt) != {
        'oracles', 'published', 'release_cleanup_proven', 'reservation_id',
        'scope', 'status', 'transport_completed',
    }:
        raise JobError('WINDOWS_RECONCILIATION_RECEIPT_LAYOUT_MISMATCH')
    if (receipt.get('scope') != job.scope()
            or receipt.get('reservation_id') != reservation_id
            or receipt.get('status') != 'CLEANUP_PENDING'
            or receipt.get('release_cleanup_proven') is not False
            or receipt.get('transport_completed') is not True):
        raise JobError('WINDOWS_RECONCILIATION_RECEIPT_IDENTITY_MISMATCH')

    oracles = receipt.get('oracles')
    if (not isinstance(oracles, dict) or set(oracles) != {
            'actions', 'artifacts', 'cleanup', 'passed', 'product_live',
            'product_passed', 'transport_passed', 'workspace_created',
        }
            or oracles.get('cleanup') != 'PASS'
            or oracles.get('passed') is not True
            or oracles.get('transport_passed') is not True
            or oracles.get('product_live') is not False
            or oracles.get('product_passed') is not False
            or oracles.get('workspace_created') is not True):
        raise JobError('WINDOWS_RECONCILIATION_ORACLE_STATE_MISMATCH')
    actions = oracles.get('actions')
    if (not isinstance(actions, list)
            or not all(isinstance(action, dict)
                       and isinstance(action.get('case'), str)
                       and type(action.get('exit')) is int
                       for action in actions)):
        raise JobError('WINDOWS_RECONCILIATION_ACTIONS_MISMATCH')

    artifacts = oracles.get('artifacts')
    published = receipt.get('published')
    if (not isinstance(artifacts, dict)
            or artifacts != published
            or set(artifacts) != {'product-summary.json'}):
        raise JobError('WINDOWS_RECONCILIATION_ARTIFACT_MISMATCH')
    metadata = artifacts['product-summary.json']
    if (not isinstance(metadata, dict)
            or set(metadata) != {'bytes', 'sha256'}
            or type(metadata.get('bytes')) is not int
            or not 0 < metadata['bytes'] <= 8 * 1024 * 1024
            or not isinstance(metadata.get('sha256'), str)
            or not re.fullmatch(r'[0-9a-f]{64}', metadata['sha256'])):
        raise JobError('WINDOWS_RECONCILIATION_ARTIFACT_MISMATCH')
    return receipt


def record_no_power(job, private, reservation_id=None):
    write_document(private, 'attestation.json', {
        'scope': job.scope(), 'reservation_id': reservation_id, 'phase': 'NO_POWER',
        'journal_version': 2, 'cleanup_proven': True,
    })


def release_allowed(task, reservation_id, *, reservation_attempt=None, run=run_utm):
    """Seal this attempt while release is pending, and verify live power state."""
    job = Job(Path(task.root), task.data)
    try:
        job.validate(require_fresh=False)
        if reservation_attempt is not None and reservation_attempt != job.attempt:
            # A Worker follow-up retains its original admission and power lease.
            # The current packet must not fence a fresh journal for that lease.
            if type(reservation_attempt) is not int or not 1 <= reservation_attempt < job.attempt:
                return False
            with open_dir(job.task_dir, ('attempts', str(reservation_attempt))) as archive:
                original = Job(job.root, read_document(archive, 'task.json'))
            original.validate(require_fresh=False)
            if (original.task_id != job.task_id or original.attempt != reservation_attempt
                    or original.packet['project_id'] != job.packet['project_id']
                    or original.recipe != job.recipe or reservation(original) != reservation_id):
                return False
            job = original
        with locked(job) as private:
            if job.is_windows_guest_activation or job.is_macos_guest_activation:
                recovery = None
                names = (
                    ('windows-installation-recovery.json', 'windows-installation-recovery-2.json')
                    if job.is_windows_guest_activation
                    else ('macos-c-activation-recovery.json', 'macos-c-activation-recovery-2.json')
                )
                if job.is_windows_guest_activation:
                    names += (
                        'windows-installation-recovery-3.json', 'windows-installation-recovery-4.json',
                        'windows-installation-recovery-5.json', 'windows-interactive-installation.json',
                    )
                for name in names:
                    try:
                        recovery = read_document(private, name)
                    except FileNotFoundError:
                        pass
                if recovery is not None and (
                    recovery.get('scope') != job.scope()
                    or recovery.get('reservation_id') != reservation_id
                    or recovery.get('cleanup') != 'PASS'
                ):
                    return False
            try:
                recovery = read_document(private, R4D_RECOVERY_NAME)
            except FileNotFoundError:
                recovery = None
            if recovery is not None:
                if not _r4d_recovery_release_proof(job, private, reservation_id, run):
                    return False
                write_document(private, 'terminal-fence.json', {
                    'scope': job.scope(),
                    'reservation_id': reservation_id,
                })
                return True
            if job.is_windows_guest_login:
                try:
                    windows_recovery = read_document(private, WINDOWS_LOGIN_PRECREATE_RECOVERY)
                except FileNotFoundError:
                    windows_recovery = None
                if windows_recovery is not None:
                    if (windows_recovery != _windows_login_precreate_proof(job, private, reservation_id)
                            or not is_stopped(run, job.target[0])):
                        return False
                    write_document(private, 'terminal-fence.json', {
                        'scope': job.scope(), 'reservation_id': reservation_id,
                        'mode': 'windows-login-precreate-recovery',
                    })
                    return True
            receipt = read_document(private, 'attestation.json')
            if receipt.get('mode') == UBUNTU_GUEST_LOGIN_ATTACHED_MODE:
                terminal = read_document(private, 'receipt.json')
                if (not job.is_guest_workload or job.packet['vm_job'].get('attach_running') is not True
                        or receipt.get('scope') != terminal.get('scope') or terminal.get('scope') != job.scope()
                        or receipt.get('reservation_id') != reservation_id
                        or terminal.get('reservation_id') != reservation_id
                        or receipt.get('phase') != 'FINISHED' or receipt.get('cleanup_proven') is not True
                        or terminal.get('release_cleanup_proven') is not True):
                    return False
                write_document(private, 'terminal-fence.json', {
                    'scope': job.scope(), 'reservation_id': reservation_id,
                    'mode': UBUNTU_GUEST_LOGIN_ATTACHED_MODE,
                })
                return True
            if receipt.get('mode') == R4D_ATTACH_MODE:
                if not _r4d_attach_release_proof(job, private, reservation_id, receipt):
                    return False
                write_document(private, 'terminal-fence.json', {
                    'scope': job.scope(),
                    'reservation_id': reservation_id,
                    'mode': R4D_ATTACH_MODE,
                    'power': receipt.get('power'),
                })
                return True
            no_power = (receipt.get('phase') == 'NO_POWER'
                        and receipt.get('reservation_id') in (None, reservation_id))
            finished = (receipt.get('phase') == 'FINISHED'
                        and receipt.get('reservation_id') == reservation_id
                        and receipt.get('vm_stopped') is True)
            if (receipt.get('scope') != job.scope() or receipt.get('cleanup_proven') is not True
                    or not (no_power or finished)):
                return False
            if not is_stopped(run, job.target[0]):
                return False
            write_document(private, 'terminal-fence.json', {'scope':job.scope(),'reservation_id':reservation_id})
            return True
    except (OSError, TypeError, ValueError, KeyError, AttributeError, JobError, subprocess.TimeoutExpired):
        return False


def await_document(directory, name, expires):
    while time.monotonic() < expires:
        try:
            return read_document(directory, name)
        except FileNotFoundError:
            time.sleep(.25)
    raise JobError('EXCHANGE_TIMEOUT')


def publish_artifacts(job, private, public, result):
    approved = job.target[3]
    artifacts = {}
    if (job.recipe in {'windows-uia', MACOS_RECIPE}
            or job.is_r4d_ui or job.is_product or job.is_pg_lab
            or job.is_windows_session1_synthetic or job.is_guest_cli_readiness
            or job.is_guest_text_pilot or job.is_guest_workload
            or job.is_windows_guest_login
            or job.is_windows_guest_activation or job.is_macos_guest_activation):
        artifacts.update(result.get('artifacts', {}))
    executable = result.get('artifact') or result.get('project_artifact')
    if executable:
        artifacts['app.bin' if job.recipe == 'ubuntu-qga-c' else 'app.exe'] = executable
    requested = job.packet['vm_job'].get('outputs', [])
    if not isinstance(requested, list) or any(name not in approved for name in requested):
        raise JobError('UNAPPROVED_ARTIFACT')
    published = {}
    for name in requested:
        if name not in artifacts:
            # A failed capability may legitimately produce fewer artifacts.
            if result.get('passed') is True:
                raise JobError('DECLARED_ARTIFACT_MISSING')
            continue
        payload = read_at(private, name, limit=8 * 1024 * 1024)
        digest = hashlib.sha256(payload).hexdigest()
        if len(payload) != artifacts[name]['bytes'] or digest != artifacts[name]['sha256']:
            raise JobError('HOST_ARTIFACT_CHANGED')
        write_at(public, name, payload)
        published[name] = {'bytes':len(payload),'sha256':digest}
    return published


def windows_login_controller_context(job, pinned, reservation_id, run):
    """Compose controller context without putting post-registration state in the packet."""
    from devroom_admission import AdmissionStore
    from devroom_vm_windows_activate import _run
    import devroom_boss
    import devroom_vm_windows_login as login

    login.validate_packet(job.packet)
    project_id = job.packet['project_id']
    registry = devroom_boss.BossRegistry(job.root)
    with registry.lock(f'project-{project_id}', exclusive=False):
        boss_binding = registry.snapshot().get(project_id)
    checkpoint_path = job.packet.get('project_checkpoint')
    if (not isinstance(boss_binding, dict)
            or boss_binding.get('configured') is False
            or boss_binding.get('project_id') != project_id
            or boss_binding.get('status') != 'ACTIVE'
            or boss_binding.get('checkpoint') != checkpoint_path
            or not isinstance(boss_binding.get('boss_id'), str)
            or not isinstance(boss_binding.get('thread_id'), str)
            or type(boss_binding.get('generation')) is not int):
        raise JobError('WINDOWS_LOGIN_BOSS_BINDING_MISMATCH')

    store = AdmissionStore(job.root)
    queue = store.read_queue()
    record = queue.get('reservations', {}).get(reservation_id)
    claim = f'lab:environment:{job.target[1]}'
    if (not isinstance(record, dict)
            or record.get('state') != 'launched'
            or record.get('task_id') != job.task_id
            or record.get('project_id') != project_id
            or record.get('attempt') != job.attempt
            or record.get('key_id') != 'openai-login-account'
            or record.get('provider') != 'openai-login'
            or not isinstance(record.get('lab_handoff_id'), str)
            or record.get('resource_claims', {}).get(claim) != 'EXCLUSIVE'):
        raise JobError('WINDOWS_LOGIN_RESERVATION_MISMATCH')
    handoffs = [
        item for item in store.read_lab_handoffs(environment_id=job.target[1])
        if item.get('handoff_id') == record['lab_handoff_id']
        and item.get('state') == 'borrowed'
        and item.get('consumed_reservation_id') == reservation_id
        and item.get('borrower_task') == job.task_id
        and item.get('borrower_project') == project_id
        and item.get('borrower_attempt') == job.attempt
        and item.get('borrower_packet_sha256') == job.digest
        and item.get('pinned_uuid') == job.target[0]
    ]
    if len(handoffs) != 1:
        raise JobError('WINDOWS_LOGIN_HANDOFF_MISMATCH')
    lease = {
        'reservation_id': reservation_id,
        'vm_uuid': job.target[0],
        'environment': job.target[1],
        'state': record['state'],
        'key_id': record['key_id'],
        'provider': record['provider'],
        'task_id': job.task_id,
        'project_id': project_id,
        'attempt': job.attempt,
        'packet_sha256': job.digest,
        'lab_handoff_id': record['lab_handoff_id'],
        'resource_claims': record['resource_claims'],
    }
    login.validate_lease(job.packet, lease, handoffs[0], boss_binding)
    fixed = login.load_pinned_inputs(pinned, task_id=job.task_id)

    def qga(script, *, data=None, timeout=35):
        return _run(
            {'uuid': job.target[0], 'run_utm': run},
            script,
            data=data,
            timeout=timeout,
        )

    def file_pull(remote_path, *, timeout=45):
        pattern = (
            re.escape(login.JOB_ROOT + '\\')
            + r'pdx-win-work-[0-9a-f]{32}\\(?:'
            + r'reports\\receipt\.json|work\\candidate\.exe|'
            + r'reports\\cases\\W05\\(?:receipt\.json|capture\.png))'
        )
        if job.task_id == login.LIVE_GROUP_TASK_ID:
            pattern = pattern.removesuffix(')') + r'|reports\\scheduled-launch\.json)'
        if not isinstance(remote_path, str) or not re.fullmatch(pattern, remote_path):
            raise JobError('WINDOWS_LOGIN_FILE_PULL_SCOPE')
        pulled = run('file', 'pull', '--hide', job.target[0], remote_path, timeout=timeout)
        if pulled.returncode != 0 or not isinstance(pulled.stdout, bytes):
            raise JobError('WINDOWS_LOGIN_FILE_PULL_FAILED')
        if len(pulled.stdout) > 8 * 1024 * 1024:
            raise JobError('WINDOWS_LOGIN_FILE_PULL_SIZE')
        return pulled.stdout

    def guard(expected):
        if reservation(job) != reservation_id:
            raise JobError('WINDOWS_LOGIN_HANDOFF_LOST')
        current = store.read_queue().get('reservations', {}).get(reservation_id, {})
        if (current.get('state') != 'launched'
                or current.get('key_id') != record['key_id']
                or current.get('provider') != record['provider']
                or current.get('lab_handoff_id') != record['lab_handoff_id']
                or current.get('resource_claims', {}).get(claim) != 'EXCLUSIVE'):
            raise JobError('WINDOWS_LOGIN_HANDOFF_LOST')
        current_handoffs = [
            item for item in store.read_lab_handoffs(environment_id=job.target[1])
            if item.get('handoff_id') == record['lab_handoff_id']
            and item.get('state') == 'borrowed'
            and item.get('consumed_reservation_id') == reservation_id
        ]
        if len(current_handoffs) != 1:
            raise JobError('WINDOWS_LOGIN_HANDOFF_LOST')
        return expected

    def tool_recheck(observed):
        if login.load_pinned_inputs(pinned, task_id=job.task_id) != fixed:
            raise JobError('WINDOWS_LOGIN_FIXED_INPUT_CHANGED')
        return observed

    def complete_login_case(case_receipt_sha256):
        guard(record)
        store.record_windows_group_login_completed(
            reservation_id, task_id=job.task_id, packet_sha256=job.digest,
            case_receipt_sha256=case_receipt_sha256,
        )

    return {
        'packet': job.packet,
        'reservation': lease,
        'handoff': handoffs[0],
        'boss_binding': boss_binding,
        'expires_at': job.packet['vm_job']['expires_at'],
        'tool_recheck': tool_recheck,
        'fixed_inputs': fixed,
        'qga_call': qga,
        'file_pull': file_pull,
        'admission_guard': guard,
        'complete_login_case': complete_login_case,
    }


def control_vm(job, private, public, run, execute, reservation_id):
    scope = job.scope()
    receipt = {'scope':scope, 'reservation_id':reservation_id, 'status':'BLOCKED', 'oracles':{}}
    intent = False
    start_confirmed = False
    cleanup_proven = True
    try:
        # Product recipes fail here, before pinned inputs, VM start, or adapter I/O.
        job.validate()
        if not is_stopped(run, job.target[0]):
            raise JobError('VM_NOT_STOPPED')
        pinned = snapshot_inputs(job, private)
        job.validate()
        if reservation(job) != reservation_id:
            raise JobError('RESERVATION_CHANGED')
        if not is_stopped(run, job.target[0]):
            raise JobError('VM_POWER_CHANGED_BEFORE_START')
        windows_context = None
        if job.is_windows_guest_login:
            try:
                windows_context = windows_login_controller_context(job, pinned, reservation_id, run)
            except RuntimeError as error:
                if isinstance(error, JobError):
                    raise
                raise JobError(getattr(error, 'code', 'WINDOWS_LOGIN_CONTEXT_BLOCKED')) from error
        write_document(private, 'attestation.json', {'scope':scope, 'reservation_id':reservation_id,
                       'phase':'START_REQUESTED','journal_version':2,'recorded_at':time.time()})
        intent = True
        visible_pm_login = job.task_id == "DEMO-MAC-LOGIN" and job.attempt in {4, 5}
        start_options = () if visible_pm_login else ("--hide",)
        start = run("start", *start_options, job.target[0], timeout=50)
        if start.returncode != 0:
            cleanup_proven = False
            raise JobError('START_NOT_ACKNOWLEDGED')
        status = run('status', job.target[0])
        if status.returncode != 0 or status.stdout.strip() not in {b'started', b'starting'}:
            cleanup_proven = False
            raise JobError('START_STATE_NOT_ACKNOWLEDGED')
        start_confirmed = True
        cleanup_proven = False
        write_document(private, 'attestation.json', {'scope':scope, 'reservation_id':reservation_id,
                       'phase':'GUEST_EXECUTION','journal_version':2})
        adapter_context = {
            'packet': job.packet,
            'uuid': job.target[0],
            'task_dir': job.task_dir,
            'room_root': job.root,
            'lab_environment': job.target[1],
            'attempt_dir': job.private,
            'inputs': pinned,
            'run_utm': run,
        }
        if windows_context is not None:
            adapter_context.update(windows_context)
        if (job.recipe == WINDOWS_ARTIFACT_TRANSFER_RECIPE
                or job.is_windows_session1_synthetic):
            adapter_context['reservation_id'] = reservation_id
        if (job.is_guest_cli_readiness or job.is_guest_text_pilot or job.is_guest_workload
                or job.is_windows_guest_activation or job.is_macos_guest_activation):
            if reservation(job) != reservation_id:
                raise JobError('GUEST_CLI_RESERVATION_CHANGED_BEFORE_ADAPTER')
            adapter_context['reservation_id'] = reservation_id
        if job.is_r4d_ui:
            if reservation(job) != reservation_id:
                raise JobError('RESERVATION_CHANGED')
            adapter_context['controller_context'] = {
                'task_id': job.task_id,
                'project_id': job.packet['project_id'],
                'attempt': job.attempt,
                'runner': job.target[0],
                'lab_environment': job.target[1],
                'reservation_id': reservation_id,
                'resource_claims': {f'lab:environment:{job.target[1]}': 'EXCLUSIVE'},
                'vm_started_by_task': True,
                'secondary_enabled': job.packet['vm_job']['secondary_enabled'],
            }
        if job.is_windows_guest_login:
            try:
                oracles = execute(adapter_context)
            except RuntimeError as error:
                raise JobError(getattr(error, 'code', 'WINDOWS_LOGIN_ADAPTER_BLOCKED')) from error
        else:
            oracles = execute(adapter_context)
        if not isinstance(oracles, dict):
            raise JobError('INVALID_ADAPTER_RESULT')
        if ((job.is_guest_cli_readiness or job.is_guest_text_pilot or job.is_guest_workload
                 or job.is_windows_guest_activation or job.is_macos_guest_activation
                 or job.is_windows_guest_login)
                and reservation(job) != reservation_id):
            raise JobError('GUEST_CLI_RESERVATION_CHANGED_AFTER_ADAPTER')
        cleanup_proven = oracles.get('cleanup') == 'PASS'
        receipt['oracles'] = oracles
        receipt['published'] = publish_artifacts(job, private, public, oracles)
        receipt['status'] = 'PASS' if oracles.get('passed') is True and cleanup_proven else 'CAPABILITY_FAILED'
    except (OSError, ValueError, KeyError, TypeError, AttributeError, JobError, subprocess.TimeoutExpired) as error:
        receipt['error'] = str(error) if isinstance(error, JobError) else type(error).__name__
    finally:
        if intent:
            stopped = False
            guest_cleanup_proven = start_confirmed and cleanup_proven
            try:
                # The Mac adapter can request shutdown from inside the Guest
                # after cleanup. Give that request time before the UTM fallback.
                if (start_confirmed
                        and (job.recipe == WINDOWS_ARTIFACT_TRANSFER_RECIPE
                             or job.is_windows_guest_activation
                             or job.is_windows_guest_login
                             and job.packet["vm_job"].get("workload", {}).get("kind")
                             == "DEMO-WINDOWS-GROUP-EXEC")
                        and cleanup_proven):
                    try:
                        request_windows_guest_shutdown(
                            job,
                            private,
                            cleanup_proven=cleanup_proven,
                            reservation_id=reservation_id,
                            run=run,
                        )
                    except (OSError, JobError, subprocess.TimeoutExpired):
                        pass
                    for _ in range(8):
                        if is_stopped(run, job.target[0]):
                            break
                        time.sleep(2)
                    else:
                        try:
                            run('stop', '--hide', job.target[0], '--request', timeout=30)
                        except (OSError, subprocess.TimeoutExpired):
                            pass
                elif start_confirmed and job.recipe in {MACOS_RECIPE, R4D_UI_RECIPE}:
                    for _ in range(8):
                        if is_stopped(run, job.target[0]):
                            break
                        time.sleep(2)
                    else:
                        try:
                            run('stop', '--hide', job.target[0], '--request', timeout=30)
                        except (OSError, subprocess.TimeoutExpired):
                            pass
                elif start_confirmed:
                    run('stop', '--hide', job.target[0], '--request', timeout=30)
                deadline = time.monotonic() + 80
                while time.monotonic() < deadline:
                    stopped = is_stopped(run, job.target[0])
                    if stopped:
                        if job.recipe not in {
                                MACOS_RECIPE,
                                MACOS_GUEST_ACTIVATION_RECIPE,
                                R4D_UI_RECIPE,
                                WINDOWS_ARTIFACT_TRANSFER_RECIPE,
                                WINDOWS_GUEST_WORKLOAD_RECIPE,
                        }:
                            break
                        time.sleep(5)
                        stopped = is_stopped(run, job.target[0])
                        if stopped:
                            break
                    time.sleep(2)
            except (OSError, subprocess.TimeoutExpired):
                pass
            if (job.is_guest_cli_readiness or job.is_guest_text_pilot or job.is_guest_workload
                    or job.is_windows_guest_activation or job.is_macos_guest_activation):
                try:
                    reservation_intact = reservation(job) == reservation_id
                except (OSError, ValueError, KeyError, TypeError, AttributeError, JobError):
                    reservation_intact = False
                if not reservation_intact:
                    cleanup_proven = False
                    if not receipt.get('error'):
                        receipt['error'] = 'GUEST_CLI_RESERVATION_CHANGED_AFTER_STOP'
            cleanup_proven = stopped and start_confirmed and cleanup_proven
            write_document(private, 'attestation.json', {'scope':scope,'reservation_id':reservation_id,
                           'phase':'FINISHED' if start_confirmed else 'START_UNCERTAIN',
                           'journal_version':2,'recorded_at':time.time(),
                           'guest_cleanup_proven':guest_cleanup_proven,
                           'cleanup_proven':cleanup_proven,'vm_stopped':stopped})
        else:
            record_no_power(job, private, reservation_id)
        receipt['release_cleanup_proven'] = cleanup_proven
        receipt['transport_completed'] = True
        if not cleanup_proven:
            receipt['status'] = 'CLEANUP_PENDING'
        write_document(private, 'receipt.json', receipt)
        write_document(public, 'receipt.json', receipt)
    return receipt


def unused_attempt(private, *, awaiting_request=False):
    protected_files = ('terminal-fence.json', 'receipt.json')
    if not awaiting_request:
        protected_files += ('attestation.json', 'grant.json')
    for protected in protected_files:
        try:
            read_document(private, protected)
        except FileNotFoundError:
            continue
        raise JobError('ATTEMPT_ALREADY_USED')


def serve(job, execute, *, run=run_utm):
    with open_dir(job.task_dir, ('vm-job', f'attempt-{job.attempt}'), create=True) as public:
        with locked(job) as private:
            unused_attempt(private)
            challenge = {'scope':job.scope(), 'nonce':secrets.token_hex(24)}
            record_no_power(job, private)
            write_document(private, 'grant.json', challenge, exclusive=True)
            write_document(public, 'grant.json', challenge)
        try:
            received = await_document(public, 'request.json', time.monotonic()+900)
        except (OSError, TypeError, ValueError, KeyError, AttributeError, JobError) as error:
            with locked(job) as private:
                receipt = {'scope':job.scope(), 'status':'EARLY_ERROR', 'error':str(error) if isinstance(error, JobError) else type(error).__name__}
                write_document(private, 'receipt.json', receipt)
                write_document(public, 'receipt.json', receipt)
            return 2
        with locked(job) as private:
            return consume_request(job, private, public, received, execute, run)


def consume_request(job, private, public, received, execute, run):
    try:
        unused_attempt(private, awaiting_request=True)
        if received != read_document(private, 'grant.json'):
            raise JobError('REQUEST_SCOPE_MISMATCH')
        no_power = read_document(private, 'attestation.json')
        if (no_power.get('phase') != 'NO_POWER' or no_power.get('scope') != job.scope()
                or no_power.get('reservation_id') is not None or no_power.get('cleanup_proven') is not True):
            raise JobError('NO_POWER_ATTESTATION_INVALID')
        rid = reservation(job)
    except (OSError, TypeError, ValueError, KeyError, AttributeError, JobError) as error:
        receipt = {'scope':job.scope(), 'status':'EARLY_ERROR','error':str(error) if isinstance(error, JobError) else type(error).__name__}
        write_document(private, 'receipt.json', receipt)
        write_document(public, 'receipt.json', receipt)
        return 2
    return 0 if control_vm(job, private, public, run, execute, rid)['status'] == 'PASS' else 2


def control_ubuntu_login_attached(job, private, public, run, execute, reservation_id):
    """Use the existing authenticated Guest session and leave its power with its owner."""
    from devroom_vm_guest_workload import ATTACHED_LOGIN_TASK
    if (job.task_id != ATTACHED_LOGIN_TASK or job.packet.get('provider') != 'openai-login'
            or not job.is_guest_workload or job.packet['vm_job'].get('attach_running') is not True
            or reservation(job) != reservation_id):
        raise JobError('GUEST_LOGIN_ATTACH_SCOPE')
    power = run('status', job.target[0])
    mode = UBUNTU_GUEST_LOGIN_ATTACHED_MODE
    journal = {'scope': job.scope(), 'reservation_id': reservation_id, 'journal_version': 2,
               'mode': mode, 'power': 'owner-session'}
    if power.returncode != 0 or power.stdout.strip() != b'started':
        record_no_power(job, private, reservation_id)
        receipt = {**journal, 'status': 'BLOCKED', 'error': 'GUEST_LOGIN_SESSION_NOT_STARTED'}
        write_document(private, 'receipt.json', receipt)
        write_document(public, 'receipt.json', receipt)
        return receipt
    inputs = snapshot_inputs(job, private)
    if reservation(job) != reservation_id:
        raise JobError('GUEST_LOGIN_ATTACH_RESERVATION_CHANGED')
    write_document(private, 'attestation.json', {
        **journal, 'phase': 'GUEST_EXECUTION', 'cleanup_proven': False,
    })
    oracles = execute({
        'packet': job.packet, 'uuid': job.target[0], 'task_dir': job.task_dir,
        'room_root': job.root, 'lab_environment': job.target[1], 'attempt_dir': job.private,
        'inputs': inputs, 'run_utm': run, 'reservation_id': reservation_id,
    })
    cleanup = oracles.get('cleanup') == 'PASS' and reservation(job) == reservation_id
    receipt = {
        **journal, 'oracles': oracles, 'published': publish_artifacts(job, private, public, oracles),
        'status': ('PASS' if oracles.get('passed') is True else 'CAPABILITY_FAILED')
                  if cleanup else 'CLEANUP_PENDING',
        'release_cleanup_proven': cleanup, 'transport_completed': True,
    }
    write_document(private, 'receipt.json', receipt)
    write_document(public, 'receipt.json', receipt)
    write_document(private, 'attestation.json', {
        **journal, 'phase': 'FINISHED', 'cleanup_proven': cleanup,
    })
    return receipt


def serve_scheduled(job, execute, *, run=run_utm):
    """Run one workload against its exact already-launched reservation.

    The room scheduler owns submission. Unlike ``serve``, this path creates no
    request challenge and accepts no second scheduler callback.
    """
    if not (job.is_guest_workload or job.is_macos_guest_activation
            or job.is_windows_guest_login):
        raise JobError('SCHEDULED_SERVE_SCOPE')
    with open_dir(job.task_dir, ('vm-job', f'attempt-{job.attempt}'), create=True) as public:
        with locked(job) as private:
            try:
                previous = read_document(private, 'receipt.json')
            except FileNotFoundError:
                previous = None
            if previous is not None:
                if previous.get('scope') != job.scope():
                    raise JobError('SCHEDULED_RECEIPT_SCOPE_MISMATCH')
                publish_worker_result(job, public, previous)
                return 0 if previous.get('status') == 'PASS' else 2
            unused_attempt(private)
            try:
                reservation_id = reservation(job)
            except (OSError, ValueError, KeyError, TypeError, AttributeError, JobError) as error:
                receipt = {
                    'scope': job.scope(),
                    'status': 'EARLY_ERROR',
                    'error': str(error) if isinstance(error, JobError) else type(error).__name__,
                }
                write_document(private, 'receipt.json', receipt)
                write_document(public, 'receipt.json', receipt)
                return 2
            control = (
                control_ubuntu_login_attached
                if job.packet['vm_job'].get('attach_running') is True
                else control_vm
            )
            receipt = control(job, private, public, run, execute, reservation_id)
            publish_worker_result(job, public, receipt)
            return 0 if receipt.get('status') == 'PASS' else 2


def publish_worker_result(job, public, receipt):
    """Project audited VM artifacts into the normal Worker result contract."""
    if job.packet.get('result_path') != str(job.task_dir / 'result.json'):
        raise JobError('GUEST_RESULT_PATH_MISMATCH')
    expected = receipt.get('published', {})
    attempt_path = job.task_dir / 'vm-job' / f'attempt-{job.attempt}'
    for name, metadata in expected.items():
        if name not in job.target[3]:
            raise JobError('GUEST_RESULT_ARTIFACT_SCOPE')
        payload = read_at(public, name, limit=8 * 1024 * 1024)
        if metadata != {'bytes': len(payload), 'sha256': hashlib.sha256(payload).hexdigest()}:
            raise JobError('GUEST_RESULT_ARTIFACT_CHANGED')
    evidence = []
    evidence_name = (
        'windows-guest-result.json' if job.is_windows_guest_login
        else ('macos-guest-activation.json' if job.is_macos_guest_activation
              else UBUNTU_GUEST_WORKLOAD_RESULT)
    )
    if evidence_name in expected:
        native = read_document(public, evidence_name)
        scope = native.get('scope', {})
        job_scope = job.scope()
        if (any(scope.get(k) != job_scope[k] for k in ('task_id', 'project_id', 'attempt', 'packet_sha256'))
                or scope.get('vm_uuid') != job_scope['uuid']
                or scope.get('reservation_id') != receipt.get('reservation_id')):
            raise JobError('GUEST_RESULT_SCOPE_MISMATCH')
        evidence = native.get('acceptance_evidence', [])
        if job.is_windows_guest_login:
            validation = native.get('validation')
            native_oracle = validation.get('oracle', {}) if isinstance(validation, dict) else {}
            if (native.get('passed') is True and native.get('cleanup') == 'PASS'
                    and isinstance(validation, dict) and validation.get('status') == 'PASS'
                    and native_oracle.get('status') == 'PASS'
                    and native_oracle.get('marker') == 'PDX-WINDOWS-C-ARM64-OK'
                    and native_oracle.get('native_exit_code') == 0
                    and native_oracle.get('pe_machine') == '0xAA64'
                    and isinstance(expected.get('candidate.exe'), dict)
                    and native_oracle.get('artifact_sha256') == expected['candidate.exe']['sha256']):
                evidence = [{
                    'check_id': 'WINDOWS-LOGIN-NATIVE-CLI', 'status': 'PASS',
                    'receipt': {'checks': [{
                        'command_argv': ['candidate.exe'],
                        'exit_code': native_oracle['native_exit_code'],
                    }]},
                }]
        if job.is_macos_guest_activation:
            oracle = native.get('oracle')
            if isinstance(oracle, dict) and oracle.get('status') == 'PASS':
                evidence = [
                    {'check_id': check['id'], 'status': 'PASS', 'receipt': oracle}
                    for check in job.packet['acceptance']
                ]
    tests = []
    if receipt.get('status') == 'PASS' and receipt.get('release_cleanup_proven') is True:
        live_group = job.task_id == 'LEAN-WINDOWS-LIVE-GROUP'
        if live_group or job.task_id in {'DEMO-WINDOWS-GROUP-EXEC', 'DEMO-WINDOWS-GROUP-FIX', 'DEMO-WINDOWS-GROUP-LAUNCH'}:
            check = job.packet['acceptance'][0]
            stage = 'lean-closure' if live_group else 'continuation-v3'
            check_id = 'LEAN-WINDOWS-LIVE-GROUP-CHECK' if live_group else 'DEMO-WINDOWS-GROUP-CHECK'
            oracle_digest = (
                '489446e51985d60ec40533b368ccbdbf80006d4216045e6654906b11aaac06f1'
                if live_group
                else 'b5cc8a8a4255bf2a84c218baad5823a998a2da0114720337ddc7bfeaed5866fa'
            )
            work = (
                job.root / 'runtime/staging/room-demo-000000000001'
                / stage / job.task_id
            )
            oracle = work / 'verify_group_result.py'
            approved_argv = [
                str(job.root / 'runtime/tools/bootstrap-venv/bin/python'),
                str(oracle),
                str(attempt_path),
            ]
            if (
                check['id'] != check_id
                or check['command_argv'] != approved_argv
                or oracle.is_symlink()
                or hashlib.sha256(oracle.read_bytes()).hexdigest() != oracle_digest
            ):
                raise JobError('WINDOWS_GROUP_HOST_ORACLE_SCOPE')
            probe = subprocess.run(
                approved_argv, cwd=work, capture_output=True, timeout=20,
                stdin=subprocess.DEVNULL,
            )
            if probe.returncode == 0:
                evidence = [{
                    'check_id': check['id'], 'status': 'PASS',
                    'receipt': {'checks': [{
                        'exit_code': probe.returncode, 'command_argv': approved_argv,
                    }]},
                }]
        for check in job.packet['acceptance']:
            matches = [
                item for item in evidence
                if item.get('check_id') == check['id'] and item.get('status') == 'PASS'
                and any(
                    real.get('exit_code') == 0
                    and real.get('command_argv', [])[-len(check['command_argv']):] == check['command_argv']
                    for real in item.get('receipt', {}).get('checks', [])
                )
            ]
            if len(matches) == 1:
                tests.append({
                    'check_id': check['id'], 'command_argv': check['command_argv'],
                    'exit_code': 0, 'status': 'PASS',
                    'evidence_path': str(attempt_path / evidence_name),
                })
    ready = bool(tests) and len(tests) == len(job.packet['acceptance'])
    reason = receipt.get('error') or receipt.get('oracles', {}).get('error_code') or 'GUEST_ACCEPTANCE_UNVERIFIED'
    result = {
        'schema_version': 1, 'task_id': job.task_id, 'attempt': job.attempt,
        'status': 'READY_FOR_REVIEW' if ready else 'BLOCKED',
        'summary': 'Guest Codex and the independent native oracle passed.' if ready else reason,
        'tests': tests,
        'tools_used': ['codex', 'utmctl'] if ready else ['utmctl'],
        'changed_files': [str(attempt_path / name) for name in sorted(expected)],
        'remaining_issues': [] if ready else [reason],
        'next_action': 'BOSS reviews the published artifacts and power receipt.',
    }
    with open_dir(job.task_dir) as directory:
        try:
            write_document(directory, 'result.json', result, exclusive=True)
        except FileExistsError:
            if read_document(directory, 'result.json') != result:
                raise JobError('GUEST_RESULT_CONFLICT') from None


def _r4d_attach_scope(job):
    if (job.recipe != R4D_UI_RECIPE
            or job.target[0] != MACOS_UUID
            or job.target[1] != MACOS_ENV):
        raise JobError('R4D_ATTACH_SCOPE_MISMATCH')


def _r4d_attach_binding_digest(job, binding):
    required_checkpoint = job.packet.get('project_checkpoint')
    if (not isinstance(binding, dict)
            or binding.get('configured') is False
            or binding.get('project_id') != job.packet.get('project_id')
            or not isinstance(binding.get('boss_id'), str)
            or not binding.get('boss_id')
            or not isinstance(binding.get('thread_id'), str)
            or not binding.get('thread_id')
            or binding.get('status') != 'ACTIVE'
            or not isinstance(required_checkpoint, str)
            or binding.get('checkpoint') != required_checkpoint
            or type(binding.get('generation')) is not int):
        raise JobError('R4D_ATTACH_BOSS_BINDING_MISMATCH')
    return _r4d_boss_binding_digest(binding)


def _r4d_attach_power(run, uuid):
    status = run('status', uuid)
    if status.returncode != 0:
        return 'UNAVAILABLE'
    state = status.stdout.decode('utf-8', 'replace').strip().lower()
    return state or 'UNPROVEN'


def _r4d_attach_attestation(
    job,
    reservation_id,
    binding_digest,
    *,
    phase,
    power,
    cleanup_proven,
    guest_mutation_started,
    workspace_attempted=False,
    adapter_called=False,
    error=None,
):
    value = {
        'scope': job.scope(),
        'reservation_id': reservation_id,
        'phase': phase,
        'journal_version': R4D_ATTACH_JOURNAL_VERSION,
        'mode': R4D_ATTACH_MODE,
        'power': power,
        'boss_binding_sha256': binding_digest,
        'cleanup_proven': cleanup_proven,
        'guest_mutation_started': guest_mutation_started,
        'workspace_attempted': workspace_attempted,
        'adapter_called': adapter_called,
        'recorded_at': time.time(),
    }
    if error is not None:
        value['error'] = error
    return value


def serve_attached_r4d(
    job,
    execute,
    *,
    run=run_utm,
    binding_resolver=None,
    snapshotter=None,
):
    """Serve the BOSS-attached R4D request while leaving VM power untouched."""
    _r4d_attach_scope(job)
    job.validate()
    if binding_resolver is None:
        binding_resolver = _current_r4d_boss_binding
    binding = binding_resolver(job)
    binding_digest = _r4d_attach_binding_digest(job, binding)
    with open_dir(job.task_dir, ('vm-job', f'attempt-{job.attempt}'), create=True) as public:
        with locked(job) as private:
            unused_attempt(private)
            job.validate()
            _r4d_attach_scope(job)
            reservation_id = reservation(job)
            challenge = {
                'scope': job.scope(),
                'nonce': secrets.token_hex(24),
                'mode': R4D_ATTACH_MODE,
                'reservation_id': reservation_id,
                'boss_binding_sha256': binding_digest,
            }
            attestation = _r4d_attach_attestation(
                job,
                reservation_id,
                binding_digest,
                phase='ATTACHED_GRANT_READY',
                power='NOT_CHECKED',
                cleanup_proven=True,
                guest_mutation_started=False,
            )
            write_document(private, 'attestation.json', attestation)
            write_document(private, 'grant.json', challenge, exclusive=True)
            write_document(public, 'grant.json', challenge)
        try:
            received = await_document(public, 'request.json', time.monotonic() + 900)
        except (OSError, TypeError, ValueError, KeyError, AttributeError, JobError) as error:
            message = str(error) if isinstance(error, JobError) else type(error).__name__
            attestation = _r4d_attach_attestation(
                job,
                reservation_id,
                binding_digest,
                phase='ATTACHED_PRE_MUTATION_BLOCKED',
                power='NOT_CHECKED',
                cleanup_proven=True,
                guest_mutation_started=False,
                error=message,
            )
            receipt = {
                'scope': job.scope(),
                'reservation_id': reservation_id,
                'status': 'BLOCKED',
                'oracles': {},
                'published': {},
                'release_cleanup_proven': True,
                'transport_completed': True,
                'mode': R4D_ATTACH_MODE,
                'power': 'NOT_CHECKED',
                'error': message,
            }
            with locked(job) as private:
                write_document(private, 'attestation.json', attestation)
                write_document(private, 'receipt.json', receipt)
                write_document(public, 'receipt.json', receipt)
            return 2
        with locked(job) as private:
            receipt = consume_attached_request(
                job,
                private,
                public,
                received,
                execute,
                run,
                binding_resolver=binding_resolver,
                snapshotter=snapshotter,
            )
            return 0 if receipt.get('status') == 'PASS' else 2


def consume_attached_request(
    job,
    private,
    public,
    received,
    execute,
    run,
    *,
    binding_resolver=None,
    snapshotter=None,
):
    """Execute one authenticated attach request without VM power actions."""
    if binding_resolver is None:
        binding_resolver = _current_r4d_boss_binding
    if snapshotter is None:
        from devroom_vm_macos_product import snapshot_inputs as snapshotter
    reservation_id = None
    binding_digest = None
    attestation = None
    power = 'NOT_CHECKED'
    adapter_result = None
    published = {}
    cleanup_proven = False
    guest_mutation_started = False
    workspace_attempted = False
    adapter_called = False
    input_error = None
    try:
        unused_attempt(private, awaiting_request=True)
        challenge = read_document(private, 'grant.json')
        if (received != challenge
                or challenge.get('scope') != job.scope()
                or challenge.get('mode') != R4D_ATTACH_MODE
                or not isinstance(challenge.get('nonce'), str)
                or not isinstance(challenge.get('reservation_id'), str)
                or not isinstance(challenge.get('boss_binding_sha256'), str)
                or not re.fullmatch(r'[0-9a-f]{64}', challenge['boss_binding_sha256'])):
            raise JobError('R4D_ATTACH_REQUEST_SCOPE_MISMATCH')
        job.validate()
        reservation_id = reservation(job)
        if reservation_id != challenge['reservation_id']:
            raise JobError('R4D_ATTACH_RESERVATION_CHANGED')
        binding_digest = challenge['boss_binding_sha256']
        power = _r4d_attach_power(run, job.target[0])
        if power != 'started':
            raise JobError('R4D_ATTACH_VM_NOT_STARTED_BEFORE_SNAPSHOT')
        attestation = _r4d_attach_attestation(
            job,
            reservation_id,
            binding_digest,
            phase='ATTACHED_PRE_SNAPSHOT',
            power=power,
            cleanup_proven=True,
            guest_mutation_started=False,
        )
        write_document(private, 'attestation.json', attestation)
        pinned = snapshotter(job, private)
        job.validate()
        if reservation(job) != reservation_id:
            raise JobError('R4D_ATTACH_RESERVATION_CHANGED_AFTER_SNAPSHOT')
        power = _r4d_attach_power(run, job.target[0])
        if power != 'started':
            raise JobError('R4D_ATTACH_VM_NOT_STARTED_AFTER_SNAPSHOT')
        current_binding = binding_resolver(job)
        if _r4d_attach_binding_digest(job, current_binding) != binding_digest:
            raise JobError('R4D_ATTACH_BOSS_BINDING_CHANGED')
        guest_mutation_started = True
        workspace_attempted = True
        attestation = _r4d_attach_attestation(
            job,
            reservation_id,
            binding_digest,
            phase='ATTACHED_GUEST_EXECUTION',
            power=power,
            cleanup_proven=False,
            guest_mutation_started=True,
            workspace_attempted=True,
            adapter_called=True,
        )
        write_document(private, 'attestation.json', attestation)
        adapter_called = True
        adapter_context = {
            'packet': job.packet,
            'uuid': MACOS_UUID,
            'task_dir': job.task_dir,
            'room_root': job.root,
            'lab_environment': MACOS_ENV,
            'attempt_dir': job.private,
            'inputs': pinned,
            'run_utm': run,
            'controller_context': {
                'task_id': job.task_id,
                'project_id': job.packet['project_id'],
                'attempt': job.attempt,
                'runner': MACOS_UUID,
                'lab_environment': MACOS_ENV,
                'reservation_id': reservation_id,
                'resource_claims': {f'lab:environment:{MACOS_ENV}': 'EXCLUSIVE'},
                'vm_started_by_task': False,
                'secondary_enabled': job.packet['vm_job']['secondary_enabled'],
                'execution_mode': R4D_ATTACH_MODE,
            },
        }
        adapter_result = execute(adapter_context)
        if not isinstance(adapter_result, dict):
            adapter_result = None
            raise JobError('R4D_ATTACH_ADAPTER_RESULT_INVALID')
        cleanup_proven = adapter_result.get('cleanup') == 'PASS'
        published = publish_artifacts(job, private, public, adapter_result)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, JobError,
            subprocess.TimeoutExpired) as error:
        input_error = str(error) if isinstance(error, JobError) else type(error).__name__
    finally:
        if attestation is not None and reservation_id is not None and binding_digest is not None:
            if guest_mutation_started:
                phase = (
                    'ATTACHED_FINISHED'
                    if adapter_result is not None
                    else 'ATTACHED_EXECUTION_UNCERTAIN'
                )
                final_cleanup = cleanup_proven
            else:
                phase = 'ATTACHED_PRE_MUTATION_BLOCKED'
                final_cleanup = True
            final_attestation = _r4d_attach_attestation(
                job,
                reservation_id,
                binding_digest,
                phase=phase,
                power=power,
                cleanup_proven=final_cleanup,
                guest_mutation_started=guest_mutation_started,
                workspace_attempted=workspace_attempted,
                adapter_called=adapter_called,
                error=input_error,
            )
            write_document(private, 'attestation.json', final_attestation)
        if input_error is not None and guest_mutation_started and not cleanup_proven:
            status = 'CLEANUP_PENDING'
        elif input_error is not None:
            status = 'BLOCKED' if not guest_mutation_started else 'CAPABILITY_FAILED'
        elif not cleanup_proven:
            status = 'CLEANUP_PENDING'
        elif adapter_result is not None and adapter_result.get('passed') is True:
            status = 'PASS'
        else:
            status = 'CAPABILITY_FAILED'
        receipt = {
            'scope': job.scope(),
            'reservation_id': reservation_id,
            'status': status,
            'oracles': adapter_result if isinstance(adapter_result, dict) else {},
            'published': published,
            'release_cleanup_proven': (
                cleanup_proven if guest_mutation_started else True
            ),
            'transport_completed': True,
            'mode': R4D_ATTACH_MODE,
            'power': power,
        }
        if input_error is not None:
            receipt['error'] = input_error
        write_document(private, 'receipt.json', receipt)
        write_document(public, 'receipt.json', receipt)
    return receipt


def _r4d_attach_release_proof(job, private, reservation_id, attestation):
    if (job.recipe != R4D_UI_RECIPE
            or job.target[0] != MACOS_UUID
            or job.target[1] != MACOS_ENV
            or not isinstance(attestation, dict)
            or attestation.get('scope') != job.scope()
            or attestation.get('reservation_id') != reservation_id
            or attestation.get('journal_version') != R4D_ATTACH_JOURNAL_VERSION
            or attestation.get('mode') != R4D_ATTACH_MODE
            or not isinstance(attestation.get('boss_binding_sha256'), str)
            or not re.fullmatch(r'[0-9a-f]{64}', attestation['boss_binding_sha256'])):
        return False
    phase = attestation.get('phase')
    if phase in {'ATTACHED_GRANT_READY', 'ATTACHED_PRE_MUTATION_BLOCKED', 'ATTACHED_PRE_SNAPSHOT'}:
        cleanup_proven = (
            attestation.get('cleanup_proven') is True
            and attestation.get('guest_mutation_started') is False
            and attestation.get('adapter_called') is False
        )
    elif phase == 'ATTACHED_FINISHED':
        cleanup_proven = (
            attestation.get('cleanup_proven') is True
            and attestation.get('guest_mutation_started') is True
            and attestation.get('adapter_called') is True
        )
    else:
        return False
    if not cleanup_proven:
        return False
    try:
        return reservation(job) == reservation_id
    except (OSError, TypeError, ValueError, KeyError, AttributeError, JobError):
        return False


def request(job):
    with open_dir(job.task_dir, ('vm-job', f'attempt-{job.attempt}'), create=True) as public:
        challenge = await_document(public, 'grant.json', time.monotonic()+120)
        if challenge.get('scope') != job.scope():
            raise JobError('GRANT_SCOPE_MISMATCH')
        try:
            write_document(public, 'request.json', challenge, exclusive=True)
        except FileExistsError:
            if read_document(public, 'request.json') != challenge:
                raise JobError('REQUEST_ALREADY_EXISTS')
        response = await_document(public, 'receipt.json', time.monotonic()+900)
        if response.get('scope') != job.scope():
            raise JobError('RECEIPT_SCOPE_MISMATCH')
        print(json.dumps(response, sort_keys=True))
        return 0 if response.get('status') == 'PASS' else 2


WINDOWS_LOGIN_PRECREATE_RECOVERY = 'windows-login-precreate-recovery.json'


def _windows_login_precreate_proof(job, private, reservation_id):
    if not job.is_windows_guest_login:
        raise JobError('WINDOWS_LOGIN_PRECREATE_SCOPE')
    terminal_bytes = read_at(private, 'receipt.json')
    terminal = json.loads(terminal_bytes)
    attestation = read_document(private, 'attestation.json')
    scope = job.scope()
    if (terminal.get('scope') != scope or attestation.get('scope') != scope
            or terminal.get('reservation_id') != reservation_id
            or attestation.get('reservation_id') != reservation_id
            or terminal.get('status') != 'CLEANUP_PENDING'
            or terminal.get('transport_completed') is not True
            or terminal.get('release_cleanup_proven') is not False
            or attestation.get('phase') != 'FINISHED'
            or attestation.get('journal_version') != 2):
        raise JobError('WINDOWS_LOGIN_PRECREATE_SCOPE')
    failure = terminal.get('error')
    if failure == 'WINDOWS_LOGIN_DESKTOP_TIMEOUT':
        if (terminal.get('oracles') != {} or terminal.get('published')
                or attestation.get('vm_stopped') is not True
                or attestation.get('guest_cleanup_proven') is not False):
            raise JobError('WINDOWS_LOGIN_PRECREATE_SCOPE')
    else:
        output_name = 'windows-guest-result.json'
        payload = read_at(private, output_name)
        result = json.loads(payload)
        oracles = terminal.get('oracles', {})
        failure = result.get('error_code')
        expected_result = {'bytes': len(payload), 'sha256': hashlib.sha256(payload).hexdigest()}
        expected_scope = {**scope, 'reservation_id': reservation_id, 'vm_uuid': scope['uuid']}
        expected_scope.pop('recipe')
        expected_scope.pop('uuid')
        if (terminal.get('published') != {output_name: expected_result}
                or result.get('scope') != expected_scope
                or result.get('passed') is not False
                or result.get('no_create_intent') is not True
                or result.get('create_intent') is not False
                or result.get('cleanup') != 'PASS'
                or result.get('staged_files') != []
                or result.get('receipt') is not None
                or attestation.get('guest_cleanup_proven') is not True
                or oracles.get('cleanup') != 'PASS'
                or oracles.get('error_code') != failure
                or not isinstance(failure, str)):
            raise JobError('WINDOWS_LOGIN_PRECREATE_SCOPE')
    try:
        journal = read_document(private, 'windows-login-journal.json')
    except FileNotFoundError:
        pass
    else:
        if (terminal.get('error') == 'WINDOWS_LOGIN_DESKTOP_TIMEOUT'
                or journal.get('phase') != 'PREFLIGHT_FAILED'
                or journal.get('create_intent') is not False
                or journal.get('job_id') is not None
                or journal.get('root') is not None
                or journal.get('staged_files') != []
                or journal.get('cleanup') != 'PASS'
                or journal.get('error_code') != failure):
            raise JobError('WINDOWS_LOGIN_PRECREATE_HAS_JOB_INTENT')
    return {
        'scope': scope, 'reservation_id': reservation_id,
        'status': 'RECOVERED_WITHOUT_GUEST_MUTATION',
        'failure': failure,
        'terminal_receipt_sha256': hashlib.sha256(terminal_bytes).hexdigest(),
        'no_create_intent': True, 'stopped_checks': 2,
    }


def reconcile_start(job, *, run=run_utm):
    """Reconcile power after proving that Guest work never began or was cleaned."""
    with locked(job) as private:
        rid = reservation(job, allow_reserved=True)
        if job.is_windows_guest_login:
            _current_r4d_boss_binding(job)
            proof = _windows_login_precreate_proof(job, private, rid)
            if not is_stopped(run, job.target[0]):
                raise JobError('WINDOWS_LOGIN_PRECREATE_POWER_UNPROVEN')
            time.sleep(2)
            if reservation(job) != rid or not is_stopped(run, job.target[0]):
                raise JobError('WINDOWS_LOGIN_PRECREATE_POWER_UNPROVEN')
            write_document(private, WINDOWS_LOGIN_PRECREATE_RECOVERY, proof)
            with open_dir(job.task_dir, ('vm-job', f'attempt-{job.attempt}')) as public:
                write_document(public, WINDOWS_LOGIN_PRECREATE_RECOVERY, proof)
            print(json.dumps(proof, sort_keys=True))
            return 0
        try:
            recovery = read_document(private, R4D_RECOVERY_NAME)
        except FileNotFoundError:
            recovery = None
        if recovery is not None:
            if not _r4d_recovery_release_proof(job, private, rid, run):
                raise JobError('R4D_RECOVERY_CLEANUP_OR_STOP_UNPROVEN')
            return 0
        try:
            receipt = read_document(private, 'attestation.json')
        except FileNotFoundError:
            # Only an exchange that never had a private grant can be unarmed.
            unused_attempt(private)
            if not is_stopped(run, job.target[0]):
                raise JobError('VM_POWER_NOT_STOPPED')
            time.sleep(5)
            if reservation(job, allow_reserved=True) != rid or not is_stopped(run, job.target[0]):
                raise JobError('VM_STATE_OR_RESERVATION_CHANGED')
            record_no_power(job, private, rid)
            return 0
        no_guest_execution = receipt.get('phase') in {'START_REQUESTED','START_UNCERTAIN'}
        mac_cleanup_verified = (job.recipe in {MACOS_RECIPE, R4D_UI_RECIPE, MACOS_GUEST_ACTIVATION_RECIPE}
                                and receipt.get('phase') == 'FINISHED'
                                and receipt.get('guest_cleanup_proven') is True
                                and receipt.get('vm_stopped') is False)
        windows_cleanup_verified = (
            job.recipe == WINDOWS_ARTIFACT_TRANSFER_RECIPE
            and receipt.get('phase') == 'FINISHED'
            and receipt.get('guest_cleanup_proven') is True
            and receipt.get('cleanup_proven') is False
            and receipt.get('vm_stopped') is False
        )
        windows_readiness_cleanup_verified = (
            job.recipe == WINDOWS_GUEST_CLI_READINESS_RECIPE
            and receipt.get('phase') == 'FINISHED'
            and receipt.get('guest_cleanup_proven') is True
            and receipt.get('cleanup_proven') is False
            and receipt.get('vm_stopped') is False
        )
        if (receipt.get('scope') != job.scope() or receipt.get('reservation_id') != rid
                or receipt.get('journal_version') != 2
                or not (no_guest_execution or mac_cleanup_verified or windows_cleanup_verified
                        or windows_readiness_cleanup_verified)):
            raise JobError('NO_SAFE_START_RECONCILIATION')
        if windows_cleanup_verified:
            _windows_transfer_receipt(job, private, rid)
        if windows_readiness_cleanup_verified:
            original = read_document(private, 'receipt.json')
            artifact = read_at(private, GUEST_CLI_READINESS_ARTIFACT)
            if (original.get('scope') != job.scope() or original.get('reservation_id') != rid
                    or original.get('status') != 'CLEANUP_PENDING'
                    or original.get('transport_completed') is not True
                    or original.get('oracles', {}).get('cleanup') != 'PASS'
                    or original.get('published', {}).get(GUEST_CLI_READINESS_ARTIFACT) != {
                        'bytes': len(artifact), 'sha256': hashlib.sha256(artifact).hexdigest()
                    }):
                raise JobError('GUEST_CLI_READINESS_RECOVERY_RECEIPT_MISMATCH')
        if not isinstance(receipt.get('recorded_at'), (int,float)) or time.time()-receipt['recorded_at'] < 45:
            raise JobError('POWER_OPERATION_STILL_SETTLING')
        if not is_stopped(run, job.target[0]):
            raise JobError('VM_POWER_NOT_STOPPED')
        time.sleep(5)
        if windows_cleanup_verified:
            _windows_transfer_receipt(job, private, rid)
        if reservation(job, allow_reserved=True) != rid or not is_stopped(run, job.target[0]):
            raise JobError('VM_STATE_OR_RESERVATION_CHANGED')
        checked = {**receipt,'phase':'FINISHED','cleanup_proven':True,'vm_stopped':True}
        checked['reconciled_no_guest_execution' if no_guest_execution else 'reconciled_guest_shutdown'] = True
        write_document(private, 'attestation.json', checked)
        return 0


def recover_guest_precreate(job, *, run=run_utm):
    """Reconcile the historical directory creation failure before model launch."""
    if not job.is_guest_workload:
        raise JobError('GUEST_PRECREATE_SCOPE')
    _current_r4d_boss_binding(job)
    with locked(job) as private:
        rid = reservation(job)
        scope = job.scope()
        old = read_document(private, 'attestation.json')
        receipt = read_document(private, 'receipt.json')
        artifact = read_at(private, UBUNTU_GUEST_WORKLOAD_RESULT)
        result = json.loads(artifact)
        checks = (
            old.get('scope') == receipt.get('scope') == scope,
            old.get('reservation_id') == receipt.get('reservation_id') == rid,
            old.get('phase') == 'FINISHED' and old.get('journal_version') == 2,
            old.get('vm_stopped') is True and old.get('cleanup_proven') is False,
            receipt.get('status') == 'CLEANUP_PENDING',
            receipt.get('oracles', {}).get('error_code') == 'GUEST_JOB_DIR_CREATE_FAILED',
            receipt.get('published', {}).get(UBUNTU_GUEST_WORKLOAD_RESULT) == {
                'bytes': len(artifact), 'sha256': hashlib.sha256(artifact).hexdigest(),
            },
            result.get('state') == 'BLOCKED' and result.get('declared_output') is None,
            result.get('codex', {}).get('exit_code') is None,
            result.get('error_code') == 'GUEST_JOB_DIR_CREATE_FAILED',
        )
        if not all(checks) or not is_stopped(run, job.target[0]):
            raise JobError('GUEST_PRECREATE_RECOVERY_FENCE')
        try:
            read_document(private, 'guest-job-intent.json')
        except FileNotFoundError:
            pass
        else:
            raise JobError('GUEST_PRECREATE_HAS_JOB_INTENT')
        write_document(private, 'guest-precreate-recovery.json', {
            'scope': scope, 'reservation_id': rid, 'status': 'CHECKING',
        }, exclusive=True)
        if reservation(job) != rid:
            raise JobError('GUEST_PRECREATE_RESERVATION_CHANGED')
        start = run('start', '--hide', job.target[0], timeout=50)
        if start.returncode:
            raise JobError('GUEST_PRECREATE_START_UNCONFIRMED')
        empty = False
        check = (
            "from pathlib import Path; p=Path('/home/roomuser/.local/share/phong-dev-worker/jobs'); "
            "raise SystemExit(1 if p.is_symlink() or p.exists() and "
            "(not p.is_dir() or any(p.iterdir())) else 0)"
        )
        try:
            for _ in range(12):
                try:
                    probe = run('exec', '--hide', job.target[0], '--cmd',
                                '/usr/sbin/runuser', '-u', 'roomuser', '--',
                                '/usr/bin/python3', '-I', '-c', check, timeout=12)
                    if probe.returncode == 0:
                        empty = True
                        break
                except subprocess.TimeoutExpired:
                    pass
                time.sleep(2)
        finally:
            if reservation(job) == rid:
                run('stop', '--hide', job.target[0], '--request', timeout=30)
        for _ in range(30):
            if is_stopped(run, job.target[0]):
                break
            time.sleep(2)
        time.sleep(2)
        if not empty or not is_stopped(run, job.target[0]) or reservation(job) != rid:
            raise JobError('GUEST_PRECREATE_CLEANUP_UNPROVEN')
        done = {
            'scope': scope, 'reservation_id': rid, 'status': 'RECOVERED',
            'empty_guest_job_root': True, 'vm_stopped': True,
        }
        write_document(private, 'guest-precreate-recovery.json', done)
        with open_dir(job.task_dir, ('vm-job', f'attempt-{job.attempt}')) as public:
            write_document(public, 'guest-precreate-recovery.json', done)
        write_document(private, 'attestation.json', {
            **old, 'cleanup_proven': True, 'guest_cleanup_proven': True,
            'reconciled_guest_precreate': True,
        })
        print(json.dumps(done, sort_keys=True))
        return 0


def recover_guest_workspace(job, *, run=run_utm):
    """Clean only the journaled Guest workspace after a verified shutdown."""
    if not job.is_guest_workload:
        raise JobError('GUEST_RECOVERY_SCOPE')
    _current_r4d_boss_binding(job)
    from devroom_vm_guest_workload import GUEST_CLEANUP, GUEST_ROOT, LOGIN_HOME, CODEX_PATH

    with locked(job) as private:
        rid = reservation(job)
        scope = job.scope()
        old = read_document(private, 'attestation.json')
        receipt = read_document(private, 'receipt.json')
        job_intent = read_document(private, 'guest-job-intent.json')
        guest_dir = job_intent.get('job_dir', '')
        expected = re.escape(GUEST_ROOT + '/jobs/') + r'[0-9a-f]{32}'
        if (not re.fullmatch(expected, guest_dir)
                or old.get('scope') != scope or receipt.get('scope') != scope
                or old.get('reservation_id') != rid or receipt.get('reservation_id') != rid
                or job_intent.get('reservation_id') != rid
                or old.get('phase') != 'FINISHED' or old.get('vm_stopped') is not True
                or receipt.get('status') != 'CLEANUP_PENDING'
                or not is_stopped(run, job.target[0])):
            raise JobError('GUEST_RECOVERY_FENCE')
        time.sleep(2)
        if not is_stopped(run, job.target[0]) or reservation(job) != rid:
            raise JobError('GUEST_RECOVERY_POWER_CHANGED')
        journal = {'scope': scope, 'reservation_id': rid, 'status': 'CHECKING'}
        write_document(private, 'guest-workspace-recovery.json', journal, exclusive=True)
        if run('start', '--hide', job.target[0], timeout=50).returncode != 0:
            raise JobError('GUEST_RECOVERY_START_UNCONFIRMED')
        cleaned = False
        login_status = None
        prefix = ('exec', '--hide', job.target[0], '--cmd', '/usr/sbin/runuser', '-u', 'roomuser', '--')
        try:
            for _ in range(12):
                try:
                    command = run(*prefix, '/usr/bin/python3', '-I', '-c', GUEST_CLEANUP,
                                  guest_dir, timeout=10)
                    if command.returncode == 0 and json.loads(command.stdout) == {
                        'path': guest_dir, 'removed': True,
                    }:
                        cleaned = True
                        break
                except (OSError, ValueError, subprocess.TimeoutExpired):
                    pass
                time.sleep(2)
            if job.packet.get('provider') == 'openai-login' and cleaned:
                auth = run(*prefix, '/usr/bin/env', 'HOME=/home/roomuser', f'CODEX_HOME={LOGIN_HOME}',
                           CODEX_PATH, 'login', 'status', timeout=12)
                login_status = auth.returncode == 0 and b'ChatGPT' in auth.stdout + auth.stderr
        finally:
            if reservation(job) == rid:
                run('stop', '--hide', job.target[0], '--request', timeout=30)
        for _ in range(30):
            if is_stopped(run, job.target[0]):
                break
            time.sleep(2)
        time.sleep(2)
        if not cleaned or not is_stopped(run, job.target[0]) or reservation(job) != rid:
            raise JobError('GUEST_RECOVERY_CLEANUP_UNPROVEN')
        done = {**journal, 'status': 'RECOVERED', 'workspace_removed': True,
                'vm_stopped': True, 'chatgpt_authenticated': login_status}
        write_document(private, 'guest-workspace-recovery.json', done)
        with open_dir(job.task_dir, ('vm-job', f'attempt-{job.attempt}')) as public:
            write_document(public, 'guest-workspace-recovery.json', done)
        write_document(private, 'attestation.json', {
            **old, 'cleanup_proven': True, 'guest_cleanup_proven': True,
            'reconciled_guest_workspace': True,
        })
        print(json.dumps(done, sort_keys=True))
        return 0


def recover_windows_installation(job, *, run=run_utm, cleanup_evidence=None):
    """Resume the exact borrowed activation before any Guest installation ran."""
    from devroom_admission import AdmissionStore
    from devroom_vm_windows_activate import ARTIFACT, FILE, TASK, execute

    if not job.is_windows_guest_activation or job.task_id != TASK:
        raise JobError('WINDOWS_INSTALLATION_RECOVERY_SCOPE')
    _current_r4d_boss_binding(job)
    with locked(job) as private:
        rid = reservation(job)
        scope = job.scope()
        old = read_document(private, 'attestation.json')
        original = read_document(private, 'receipt.json')
        task_runtime = json.loads((job.task_dir / 'runtime.json').read_bytes())
        handoffs = AdmissionStore(job.root).read_lab_handoffs(environment_id=job.target[1])
        granted = any(
            record.get('state') == 'borrowed'
            and record.get('borrower_task') == job.task_id
            and record.get('borrower_attempt') == job.attempt
            and record.get('borrower_packet_sha256') == job.digest
            and record.get('consumed_reservation_id') == rid
            for record in handoffs
        )
        power = run('status', job.target[0])
        if (not granted or power.returncode != 0 or power.stdout.strip() not in {b'started', b'stopped'}
                or old.get('scope') != scope or original.get('scope') != scope
                or old.get('reservation_id') != rid or original.get('reservation_id') != rid
                or original.get('oracles', {}).get('error') != 'WINDOWS_LAB_PREFLIGHT_GATE'
                or original.get('oracles', {}).get('probe', {}).get('account_exists') is not False
                or 'installation' in original.get('oracles', {})
                or task_runtime.get('reservation_id') != rid
                or task_runtime.get('process_exit_receipt', {}).get('stopped') is not True):
            raise JobError('WINDOWS_INSTALLATION_RECOVERY_FENCE')
        directory = 'installation-recovery'
        journal_name = 'windows-installation-recovery.json'
        launch_mode = 'scheduled-task'
        if cleanup_evidence is not None:
            previous = read_document(private, journal_name)
            proof_path = Path(cleanup_evidence).resolve(strict=True)
            if not proof_path.is_relative_to(job.root / 'runtime/staging' / job.packet['project_id']):
                raise JobError('WINDOWS_INSTALLATION_RECOVERY_EVIDENCE_SCOPE')
            with open_dir(proof_path.parent) as evidence:
                proof = read_document(evidence, proof_path.name)
            expected = {'scope': scope, 'reservation_id': rid}
            if proof == {**expected, 'prior_wrapper_entered': False, 'prior_scratch_removed': True,
                         'previous_cli_absent': True}:
                previous = read_document(private, 'windows-installation-recovery-4.json')
                with open_dir(job.private, ('installation-recovery-4',)) as previous_dir:
                    previous_summary = read_document(previous_dir, 'windows-activation.json')
                if (previous.get('scope') != scope or previous.get('reservation_id') != rid
                        or previous.get('cleanup') != 'PASS' or previous.get('status') != 'BLOCKED'
                        or previous_summary.get('installation', {}).get('wrapper_entered') is not False):
                    raise JobError('WINDOWS_INSTALLATION_SYNCHRONOUS_RECOVERY_FENCE')
                launch_mode = 'native-token-sync'
                directory += '-5'
                journal_name = 'windows-installation-recovery-5.json'
            elif proof == {**expected, 'effective_policy': 'Restricted', 'all_scopes_undefined': True,
                         'cli_not_installed': True, 'previous_scratch_absent': True}:
                previous = read_document(private, 'windows-installation-recovery-3.json')
                if (previous.get('scope') != scope or previous.get('reservation_id') != rid
                        or previous.get('cleanup') != 'PASS' or previous.get('status') != 'BLOCKED'):
                    raise JobError('WINDOWS_INSTALLATION_STDIO_RECOVERY_FENCE')
                launch_mode = 'native-token-remote-signed'
                directory += '-4'
                journal_name = 'windows-installation-recovery-4.json'
            elif proof == {**expected, 'effective_policy': 'Restricted', 'all_scopes_undefined': True,
                         'cli_not_installed': True}:
                previous = read_document(private, 'windows-installation-recovery-2.json')
                if (previous.get('scope') != scope or previous.get('reservation_id') != rid
                        or previous.get('cleanup') != 'PASS' or previous.get('status') != 'BLOCKED'):
                    raise JobError('WINDOWS_INSTALLATION_POLICY_RECOVERY_FENCE')
                launch_mode = 'native-token-remote-signed'
                directory += '-3'
                journal_name = 'windows-installation-recovery-3.json'
            elif proof == {**expected, 'prior_processes_absent': True, 'prior_task_removed': True,
                           'prior_scratch_removed': True, 'cli_not_installed': True}:
                if (previous.get('scope') != scope or previous.get('reservation_id') != rid
                        or previous.get('cleanup') != 'PENDING' or previous.get('status') != 'BLOCKED'):
                    raise JobError('WINDOWS_INSTALLATION_RECOVERY_EVIDENCE_MISMATCH')
                launch_mode = 'native-token'
                directory += '-2'
                journal_name = 'windows-installation-recovery-2.json'
            else:
                raise JobError('WINDOWS_INSTALLATION_RECOVERY_EVIDENCE_MISMATCH')
        started_here = power.stdout.strip() == b'stopped'
        journal = {'scope': scope, 'reservation_id': rid, 'status': 'RUNNING',
                   'previous_installation_started': False, 'started_here': started_here}
        write_document(private, journal_name, journal, exclusive=True)
        if started_here:
            time.sleep(2)
            if not is_stopped(run, job.target[0]) or reservation(job) != rid:
                raise JobError('WINDOWS_INSTALLATION_RECOVERY_POWER_CHANGED')
            if run('start', '--hide', job.target[0], timeout=50).returncode != 0:
                raise JobError('WINDOWS_INSTALLATION_RECOVERY_START_UNCONFIRMED')
        with open_dir(job.private, (directory,), create=True) as outputs:
            payload = read_at(private, 'input-' + FILE)
            wanted = job.packet['vm_job']['pinned_inputs'][0]['sha256']
            if hashlib.sha256(payload).hexdigest() != wanted:
                raise JobError('WINDOWS_INSTALL_RECOVERY_INPUT_CHANGED')
            outcome = execute({
                'packet': job.packet, 'uuid': job.target[0], 'task_dir': job.task_dir,
                'room_root': job.root, 'lab_environment': job.target[1],
                'attempt_dir': job.private / directory, 'reservation_id': rid,
                'inputs': {FILE: job.private / ('input-' + FILE)}, 'run_utm': run,
                'launch_mode': launch_mode,
            })
            if reservation(job) != rid:
                raise JobError('WINDOWS_INSTALL_RECOVERY_RESERVATION_CHANGED')
            stopped = False
            if started_here and outcome.get('cleanup') == 'PASS':
                try:
                    run('exec', '--hide', job.target[0], '--cmd',
                        *WINDOWS_GUEST_SHUTDOWN_COMMAND, timeout=30)
                except (OSError, subprocess.TimeoutExpired):
                    pass
                for _ in range(30):
                    if is_stopped(run, job.target[0]):
                        time.sleep(5)
                        stopped = is_stopped(run, job.target[0])
                        if stopped:
                            break
                    time.sleep(2)
            with open_dir(job.task_dir, ('vm-job', f'attempt-{job.attempt}', directory),
                          create=True) as public:
                published = publish_artifacts(job, outputs, public, outcome)
                result = {**journal, 'status': 'PASS' if outcome.get('passed') else 'BLOCKED',
                          'cleanup': outcome.get('cleanup'), 'published': published,
                          'vm_stopped': stopped, 'power_preserved': not started_here}
                write_document(public, 'receipt.json', result, exclusive=True)
            write_document(private, journal_name, result)
            if outcome.get('cleanup') == 'PASS' and stopped:
                write_document(private, 'attestation.json', {
                    **old, 'cleanup_proven': True, 'guest_cleanup_proven': True,
                    'vm_stopped': True, 'reconciled_windows_installation': True,
                })
            print(json.dumps(result, sort_keys=True))
            return 0 if result['status'] == 'PASS' else 2


def recover_macos_c_activation(job, *, run=run_utm, cleanup_evidence=None):
    """Run the pinned C workload after the prior attempt stopped at SSH auth."""
    from devroom_vm_macos_activate import SUCCESSOR_TASK_ID, execute

    if not job.is_macos_guest_activation or job.task_id != SUCCESSOR_TASK_ID:
        raise JobError('MACOS_C_ACTIVATION_RECOVERY_SCOPE')
    _current_r4d_boss_binding(job)
    with locked(job) as private:
        rid = reservation(job)
        scope = job.scope()
        original = read_document(private, 'receipt.json')
        old = read_document(private, 'attestation.json')
        runtime = json.loads((job.task_dir / 'runtime.json').read_bytes())
        power = run('status', job.target[0])
        oracles = original.get('oracles', {})
        if (power.returncode or power.stdout.strip() != b'started'
                or old.get('scope') != scope or original.get('scope') != scope
                or old.get('reservation_id') != rid or original.get('reservation_id') != rid
                or old.get('guest_cleanup_proven') is not True
                or oracles.get('error_code') != 'BLOCKED_AUTHENTICATION'
                or any(not action.get('case', '').startswith('ssh-') for action in oracles.get('actions', []))
                or runtime.get('reservation_id') != rid
                or runtime.get('process_exit_receipt', {}).get('stopped') is not True):
            raise JobError('MACOS_C_ACTIVATION_RECOVERY_FENCE')
        directory = 'native-c-recovery'
        journal_file = 'macos-c-activation-recovery.json'
        if cleanup_evidence is not None:
            preceding = read_document(private, journal_file)
            evidence_file = Path(cleanup_evidence).resolve(strict=True)
            allowed = job.root / 'runtime/staging' / job.packet['project_id']
            if not evidence_file.is_relative_to(allowed):
                raise JobError('MACOS_C_RECOVERY_EVIDENCE_SCOPE')
            with open_dir(evidence_file.parent) as evidence_dir:
                evidence = read_document(evidence_dir, evidence_file.name)
            if (preceding.get('scope') != scope or preceding.get('reservation_id') != rid
                    or preceding.get('status') != 'BLOCKED' or preceding.get('cleanup') != 'PENDING'
                    or preceding.get('actions', [])[-1:] != [{'case': 'credential-pipeline', 'exit': 1}]
                    or evidence != {
                        'scope': scope, 'reservation_id': rid, 'workspace_removed': True,
                        'owned_processes_observed': False, 'model_input_unchanged': True,
                    }):
                raise JobError('MACOS_C_RECOVERY_EVIDENCE_MISMATCH')
            directory += '-2'
            journal_file = 'macos-c-activation-recovery-2.json'
        journal = {'scope': scope, 'reservation_id': rid, 'status': 'RUNNING', 'power_preserved': True}
        write_document(private, journal_file, journal, exclusive=True)
        with open_dir(job.private, (directory,), create=True) as outputs:
            outcome = execute({
                'packet': job.packet, 'uuid': job.target[0], 'task_dir': job.task_dir,
                'room_root': job.root, 'lab_environment': job.target[1],
                'attempt_dir': job.private / directory, 'reservation_id': rid,
                'inputs': {'main.c': job.private / 'input-main.c'}, 'run_utm': run,
                'preserve_power': True,
            })
            if reservation(job) != rid:
                raise JobError('MACOS_C_ACTIVATION_RESERVATION_CHANGED')
            with open_dir(job.task_dir, ('vm-job', f'attempt-{job.attempt}', directory),
                          create=True) as public:
                published = publish_artifacts(job, outputs, public, outcome)
                result = {**journal, 'status': 'PASS' if outcome.get('passed') else 'BLOCKED',
                          'cleanup': outcome.get('cleanup'), 'published': published,
                          'actions': outcome.get('actions', [])}
                write_document(public, 'receipt.json', result, exclusive=True)
            write_document(private, journal_file, result)
            print(json.dumps(result, sort_keys=True))
            return 0 if result['status'] == 'PASS' else 2


def _canonical_sha256(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
    ).hexdigest()


def _r4d_recovery_datetime(value, error):
    if not isinstance(value, str):
        raise JobError(error)
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError as exc:
        raise JobError(error) from exc
    if parsed.tzinfo is None:
        raise JobError(error)
    return parsed


def _r4d_boss_binding_digest(binding):
    public = {
        key: binding.get(key)
        for key in (
            'boss_id',
            'project_id',
            'thread_id',
            'generation',
            'status',
            'workspace',
            'checkpoint',
        )
    }
    return _canonical_sha256(public)


def _current_r4d_boss_binding(job):
    """Return the live native BOSS binding for this exact project task."""
    import devroom_boss

    thread_id = devroom_boss.thread_identity(job.root)
    if not isinstance(thread_id, str) or not thread_id:
        raise JobError('R4D_RECOVERY_BOSS_THREAD_REQUIRED')
    registry = devroom_boss.BossRegistry(job.root)
    binding = registry.binding(thread_id)
    project_id = binding.get('project_id') if isinstance(binding, dict) else None
    if not isinstance(project_id, str) or not project_id:
        raise JobError('R4D_RECOVERY_BOSS_BINDING_REQUIRED')
    with registry.lock(f'project-{project_id}', exclusive=False):
        binding = registry.binding(thread_id)
        required_checkpoint = job.packet.get('project_checkpoint')
        if (not isinstance(binding, dict)
                or binding.get('configured') is False
                or binding.get('project_id') != job.packet.get('project_id')
                or binding.get('thread_id') != thread_id
                or binding.get('status') != 'ACTIVE'
                or not isinstance(required_checkpoint, str)
                or binding.get('checkpoint') != required_checkpoint
                or type(binding.get('generation')) is not int):
            raise JobError('R4D_RECOVERY_BOSS_BINDING_MISMATCH')
    return dict(binding)


def load_r4d_recovery_approval(path):
    """Read one fresh, exact-task BOSS approval without following symlinks."""
    path = Path(path).absolute()
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        with os.fdopen(descriptor, 'rb') as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 64 * 1024:
                raise JobError('R4D_RECOVERY_APPROVAL_UNSAFE')
            payload = stream.read(64 * 1024 + 1)
    finally:
        descriptor = None
    try:
        approval = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise JobError('R4D_RECOVERY_APPROVAL_INVALID') from exc
    if not isinstance(approval, dict):
        raise JobError('R4D_RECOVERY_APPROVAL_INVALID')
    return approval


def _r4d_validate_recovery_approval(job, approval, binding, *, now=None):
    required_keys = {
        'schema_version',
        'authorization',
        'task_id',
        'project_id',
        'attempt',
        'recipe',
        'runner',
        'lab_environment',
        'boss_id',
        'original_packet_sha256',
        'boss_binding_sha256',
        'issued_at',
        'expires_at',
    }
    if not isinstance(approval, dict) or set(approval) != required_keys:
        raise JobError('R4D_RECOVERY_APPROVAL_SHAPE_MISMATCH')
    binding_digest = _r4d_boss_binding_digest(binding)
    if (approval.get('schema_version') != 1
            or approval.get('authorization') != R4D_RECOVERY_AUTHORIZATION
            or approval.get('task_id') != job.task_id
            or approval.get('project_id') != job.packet.get('project_id')
            or approval.get('attempt') != job.attempt
            or approval.get('recipe') != R4D_UI_RECIPE
            or approval.get('runner') != MACOS_UUID
            or approval.get('lab_environment') != MACOS_ENV
            or approval.get('boss_id') != binding.get('boss_id')
            or approval.get('original_packet_sha256') != job.digest
            or approval.get('boss_binding_sha256') != binding_digest):
        raise JobError('R4D_RECOVERY_APPROVAL_BINDING_MISMATCH')
    issued = _r4d_recovery_datetime(
        approval.get('issued_at'), 'R4D_RECOVERY_APPROVAL_ISSUED_INVALID'
    )
    expires = _r4d_recovery_datetime(
        approval.get('expires_at'), 'R4D_RECOVERY_APPROVAL_EXPIRY_INVALID'
    )
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise JobError('R4D_RECOVERY_CLOCK_INVALID')
    if issued > current or current - issued > timedelta(seconds=R4D_RECOVERY_APPROVAL_MAX_AGE):
        raise JobError('R4D_RECOVERY_APPROVAL_NOT_FRESH')
    if expires <= current or expires - issued > timedelta(
            seconds=R4D_RECOVERY_APPROVAL_MAX_WINDOW):
        raise JobError('R4D_RECOVERY_APPROVAL_EXPIRY_OUT_OF_BOUNDS')
    return approval, _canonical_sha256(approval), binding_digest


def _r4d_recovery_reservation(job, reservation_id):
    with open_dir(job.root, ('tasks', 'runtime')) as runtime:
        state = read_document(runtime, 'admission.json', limit=16 * 1024 * 1024)
    row = state.get('tasks', {}).get(job.task_id)
    wanted = {
        'packet_sha256': job.digest,
        'project_id': job.packet.get('project_id'),
        'attempt': job.attempt,
        'lab_environment': MACOS_ENV,
    }
    if (not isinstance(row, dict)
            or any(row.get(key) != value for key, value in wanted.items())
            or row.get('accepted') is True):
        raise JobError('R4D_RECOVERY_ADMISSION_PACKET_MISMATCH')
    reservations = state.get('reservations', {})
    record = reservations.get(reservation_id)
    claim = f'lab:environment:{MACOS_ENV}'
    if (not isinstance(record, dict)
            or record.get('state') != 'launched'
            or record.get('released_at') is not None
            or record.get('task_id') != job.task_id
            or record.get('project_id') != job.packet.get('project_id')
            or record.get('attempt') != job.attempt
            or record.get('resource_claims', {}).get(claim) != 'EXCLUSIVE'):
        raise JobError('R4D_RECOVERY_RELEASE_LOCK_MISMATCH')
    others = [
        key for key, candidate in reservations.items()
        if key != reservation_id and isinstance(candidate, dict)
        and candidate.get('state') in {'reserved', 'launched'}
        and (candidate.get('resource_claims', {}).get(claim) == 'EXCLUSIVE'
             or candidate.get('task_id') == job.task_id)
    ]
    if others:
        raise JobError('R4D_RECOVERY_CONFLICTING_LEASE')
    return record


def _r4d_original_receipt(job, private, reservation_id):
    with open_dir(job.task_dir, ('vm-job', f'attempt-{job.attempt}')) as public:
        public_payload = read_at(public, 'receipt.json', limit=512 * 1024)
    private_payload = read_at(private, 'receipt.json', limit=512 * 1024)
    if public_payload != private_payload:
        raise JobError('R4D_RECOVERY_RECEIPT_COPY_MISMATCH')
    try:
        receipt = json.loads(public_payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise JobError('R4D_RECOVERY_RECEIPT_INVALID') from exc
    expected_keys = {
        'scope',
        'reservation_id',
        'status',
        'oracles',
        'published',
        'release_cleanup_proven',
        'transport_completed',
    }
    if not isinstance(receipt, dict) or set(receipt) != expected_keys:
        raise JobError('R4D_RECOVERY_RECEIPT_SHAPE_MISMATCH')
    if (receipt.get('scope') != job.scope()
            or receipt.get('reservation_id') != reservation_id
            or receipt.get('status') != 'CLEANUP_PENDING'
            or receipt.get('release_cleanup_proven') is not False
            or receipt.get('transport_completed') is not True
            or not isinstance(receipt.get('published'), dict)):
        raise JobError('R4D_RECOVERY_RECEIPT_IDENTITY_MISMATCH')
    published = receipt['published']
    if any(
        not isinstance(name, str)
        or name not in job.packet['vm_job'].get('outputs', [])
        or not isinstance(metadata, dict)
        or set(metadata) != {'bytes', 'sha256'}
        or type(metadata.get('bytes')) is not int
        or metadata['bytes'] < 0
        or not isinstance(metadata.get('sha256'), str)
        or not re.fullmatch(r'[0-9a-f]{64}', metadata['sha256'])
        for name, metadata in published.items()
    ):
        raise JobError('R4D_RECOVERY_RECEIPT_ARTIFACT_MISMATCH')
    oracles = receipt.get('oracles')
    if not isinstance(oracles, dict):
        raise JobError('R4D_RECOVERY_ORACLE_INVALID')
    cleanup = oracles.get('cleanup_receipt')
    if (oracles.get('recipe') != R4D_UI_RECIPE
            or oracles.get('error') != 'SSH_AUTHENTICATION_DENIED'
            or oracles.get('passed') is not False
            or oracles.get('cleanup') != 'PASS'
            or oracles.get('workspace_created') is not False
            or oracles.get('product_live') is not False
            or oracles.get('profiles') != []
            or oracles.get('synthetic_authentication_outcome') != 'NOT_CLAIMED'
            or not isinstance(cleanup, dict)
            or cleanup.get('status') != 'PASS'
            or cleanup.get('workspace_attempted') is not False
            or cleanup.get('workspace_preserved') is not False
            or cleanup.get('process_scan') != 'NO_WORKSPACE_ATTEMPTED'
            or cleanup.get('reason') != 'NO_WORKSPACE_ATTEMPTED'):
        raise JobError('R4D_RECOVERY_ORIGINAL_STATE_MISMATCH')
    connection = oracles.get('connection_receipt')
    if (isinstance(connection, dict)
            and connection.get('classification') != 'AUTHENTICATION_DENIED'):
        raise JobError('R4D_RECOVERY_AUTH_CLASSIFICATION_MISMATCH')
    return receipt, hashlib.sha256(public_payload).hexdigest()


def _r4d_original_attestation(job, private, reservation_id):
    attestation = read_document(private, 'attestation.json')
    if (attestation.get('scope') != job.scope()
            or attestation.get('reservation_id') != reservation_id
            or attestation.get('phase') != 'FINISHED'
            or attestation.get('journal_version') != 2
            or attestation.get('guest_cleanup_proven') is not True
            or attestation.get('cleanup_proven') is not False
            or attestation.get('vm_stopped') is not False):
        raise JobError('R4D_RECOVERY_ORIGINAL_JOURNAL_MISMATCH')
    return attestation


def _r4d_recovery_identity_matches(job, record, reservation_id, receipt_digest):
    return (
        isinstance(record, dict)
        and record.get('schema_version') == 1
        and record.get('scope') == job.scope()
        and record.get('reservation_id') == reservation_id
        and record.get('original_packet_sha256') == job.digest
        and record.get('historical_receipt_sha256') == receipt_digest
    )


def _r4d_recovery_release_proof(job, private, reservation_id, run):
    if job.recipe != R4D_UI_RECIPE:
        return False
    try:
        record = read_document(private, R4D_RECOVERY_NAME)
        if not isinstance(record, dict):
            return False
        _original, receipt_digest = _r4d_original_receipt(job, private, reservation_id)
        if not _r4d_recovery_identity_matches(
                job, record, reservation_id, receipt_digest):
            return False
        if (record.get('state') != 'RECOVERED'
                or record.get('cleanup_proven') is not True
                or record.get('cleanup_recovered') is not True
                or record.get('vm_stopped') is not True
                or record.get('reservation_same') is not True
                or record.get('stopped_samples') != 2
                or not _r4d_recovery_summary_intact(job, record)):
            return False
        _r4d_original_attestation(job, private, reservation_id)
        _r4d_recovery_reservation(job, reservation_id)
        return is_stopped(run, job.target[0])
    except (OSError, TypeError, ValueError, KeyError, AttributeError, JobError,
            subprocess.TimeoutExpired):
        return False


def _r4d_paths(job):
    private = job.private / R4D_RECOVERY_DIR
    public = job.task_dir / 'vm-job' / f'attempt-{job.attempt}' / R4D_RECOVERY_DIR
    return private, public


def _r4d_validate_recovery_snapshot(job, recovery_private_path, pinned):
    specs = {
        item['name']: item
        for item in job.packet['vm_job']['pinned_inputs']
    }
    if not isinstance(pinned, dict) or set(pinned) != set(specs):
        raise JobError('R4D_RECOVERY_PIN_SNAPSHOT_INVALID')
    try:
        metadata = os.lstat(recovery_private_path)
        recovery_root = recovery_private_path.resolve(strict=True)
    except OSError as error:
        raise JobError('R4D_RECOVERY_PIN_DIRECTORY_INVALID') from error
    if (not stat.S_ISDIR(metadata.st_mode)
            or stat.S_ISLNK(metadata.st_mode)
            or recovery_private_path != recovery_root):
        raise JobError('R4D_RECOVERY_PIN_DIRECTORY_INVALID')
    validated = {}
    for name, specification in specs.items():
        raw = pinned[name]
        if not isinstance(raw, (str, os.PathLike)):
            raise JobError('R4D_RECOVERY_PIN_PATH_INVALID_' + name)
        path = Path(raw)
        if not path.is_absolute():
            raise JobError('R4D_RECOVERY_PIN_PATH_NOT_ABSOLUTE_' + name)
        try:
            canonical = path.resolve(strict=True)
        except OSError as error:
            raise JobError('R4D_RECOVERY_PIN_PATH_MISSING_' + name) from error
        if (canonical.parent != recovery_root
                or canonical.name != 'input-' + name
                or path != canonical
                or path.is_symlink()):
            raise JobError('R4D_RECOVERY_PIN_PATH_ESCAPE_' + name)
        try:
            descriptor = os.open(
                canonical,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            )
        except OSError as error:
            raise JobError('R4D_RECOVERY_PIN_OPEN_FAILED_' + name) from error
        try:
            with os.fdopen(descriptor, 'rb') as stream:
                descriptor = None
                before = os.fstat(stream.fileno())
                if (not stat.S_ISREG(before.st_mode)
                        or before.st_size != specification['bytes']):
                    raise JobError('R4D_RECOVERY_PIN_SIZE_MISMATCH_' + name)
                digest = hashlib.sha256()
                observed = 0
                while True:
                    chunk = stream.read(1024 * 1024)
                    if not chunk:
                        break
                    observed += len(chunk)
                    if observed > specification['bytes']:
                        raise JobError('R4D_RECOVERY_PIN_GREW_' + name)
                    digest.update(chunk)
                after = os.fstat(stream.fileno())
                if (observed != specification['bytes']
                        or after.st_size != before.st_size
                        or after.st_mtime_ns != before.st_mtime_ns
                        or digest.hexdigest() != specification['sha256']):
                    raise JobError('R4D_RECOVERY_PIN_DIGEST_MISMATCH_' + name)
        finally:
            if descriptor is not None:
                os.close(descriptor)
        validated[name] = canonical
    return validated


def _r4d_validate_product_summary(job, private, result, reservation_id):
    artifacts = result.get('artifacts')
    metadata = artifacts.get('product-summary.json') if isinstance(artifacts, dict) else None
    if (not isinstance(metadata, dict)
            or set(metadata) != {'bytes', 'sha256'}
            or type(metadata.get('bytes')) is not int
            or type(metadata.get('sha256')) is not str):
        raise JobError('R4D_RECOVERY_SUMMARY_ARTIFACT_INVALID')
    payload = read_at(private, 'product-summary.json', limit=1024 * 1024)
    digest = hashlib.sha256(payload).hexdigest()
    if len(payload) != metadata['bytes'] or digest != metadata['sha256']:
        raise JobError('R4D_RECOVERY_SUMMARY_DIGEST_MISMATCH')
    try:
        summary = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise JobError('R4D_RECOVERY_SUMMARY_INVALID') from error
    if not isinstance(summary, dict) or set(summary) != R4D_SUMMARY_KEYS:
        raise JobError('R4D_RECOVERY_SUMMARY_LAYOUT_MISMATCH')
    product_passed = result.get('passed') is True
    expected_status = 'READY' if product_passed else 'BLOCKED'
    controller = summary.get('controller')
    expected_controller = {
        'reservation_id': reservation_id,
        'runner': MACOS_UUID,
        'lab_environment': MACOS_ENV,
        'secondary_enabled': job.packet['vm_job']['secondary_enabled'],
    }
    privacy = summary.get('privacy')
    profiles = summary.get('profiles')
    error_code = summary.get('error_code')
    mock = summary.get('mock')
    if (summary.get('schema_version') != 1
            or summary.get('case_id') != R4D_CASE_ID
            or summary.get('recipe') != R4D_UI_RECIPE
            or summary.get('status') != expected_status
            or (error_code is not None
                and (not isinstance(error_code, str)
                     or not re.fullmatch(r'[A-Z0-9_]{1,128}', error_code)))
            or controller != expected_controller
            or not isinstance(profiles, list)
            or not isinstance(summary.get('secondary_profile'), str)
            or not isinstance(mock, dict)
            or summary.get('cleanup') != result.get('cleanup')
            or not isinstance(summary.get('cleanup_receipt'), dict)
            or summary.get('synthetic_authentication_outcome') != 'NOT_CLAIMED'
            or not isinstance(privacy, dict)
            or set(privacy) != R4D_SUMMARY_PRIVACY_KEYS
            or any(privacy.get(key) is not False for key in R4D_SUMMARY_PRIVACY_KEYS)):
        raise JobError('R4D_RECOVERY_SUMMARY_SANITIZATION_MISMATCH')
    if mock and (
        set(mock) != {'pid', 'start_fingerprint', 'bind', 'health'}
        or type(mock.get('pid')) is not int
        or not isinstance(mock.get('start_fingerprint'), str)
        or not re.fullmatch(r'[0-9a-f]{64}', mock['start_fingerprint'])
        or mock.get('bind') != '127.0.0.1:3001'
        or mock.get('health') != 'PASS'
    ):
        raise JobError('R4D_RECOVERY_SUMMARY_MOCK_SANITIZATION_MISMATCH')
    if product_passed and (not profiles or error_code is not None):
        raise JobError('R4D_RECOVERY_SUMMARY_PASS_WITHOUT_PROFILE')
    for profile in profiles:
        if not isinstance(profile, dict) or set(profile) != R4D_PROFILE_KEYS:
            raise JobError('R4D_RECOVERY_SUMMARY_PROFILE_LAYOUT_MISMATCH')
        profile_privacy = profile.get('privacy')
        if (profile.get('status') not in {'READY', 'BLOCKED'}
                or not isinstance(profile.get('permissions'), dict)
                or not isinstance(profile.get('process'), dict)
                or not isinstance(profile.get('capture'), dict)
                or not isinstance(profile.get('guest_summary'), dict)
                or (profile.get('error_code') is not None
                    and (
                        not isinstance(profile.get('error_code'), str)
                        or not re.fullmatch(
                            r'[A-Z0-9_]{1,128}',
                            profile['error_code'],
                        )
                    ))
                or not isinstance(profile_privacy, dict)
                or set(profile_privacy) != R4D_PROFILE_PRIVACY_KEYS
                or any(
                    profile_privacy.get(key) is not False
                    for key in R4D_PROFILE_PRIVACY_KEYS
                )):
            raise JobError('R4D_RECOVERY_SUMMARY_PROFILE_SANITIZATION_MISMATCH')
        if product_passed and (
            profile.get('status') != 'READY'
            or profile.get('startup_complete') is not True
            or profile.get('renderer_did_finish_load') is not True
            or profile.get('login_route_loaded') is not True
            or profile.get('login_route_http_status') != 200
            or profile.get('login_root_present') is not True
            or profile.get('capture', {}).get('status') != 'PASS'
        ):
            raise JobError('R4D_RECOVERY_SUMMARY_PRODUCT_PASS_UNPROVEN')
    return digest


def _r4d_recovery_summary_intact(job, record):
    expected = record.get('published_summary_sha256')
    if not isinstance(expected, str) or not re.fullmatch(r'[0-9a-f]{64}', expected):
        return False
    try:
        with open_dir(job.private, (R4D_RECOVERY_DIR,)) as private:
            private_payload = read_at(
                private,
                'product-summary.json',
                limit=1024 * 1024,
            )
        with open_dir(
            job.task_dir,
            ('vm-job', f'attempt-{job.attempt}', R4D_RECOVERY_DIR),
        ) as public:
            public_payload = read_at(
                public,
                'product-summary.json',
                limit=1024 * 1024,
            )
    except (OSError, JobError):
        return False
    return (
        hashlib.sha256(private_payload).hexdigest() == expected
        and hashlib.sha256(public_payload).hexdigest() == expected
    )


def _r4d_stop_and_sample(job, run, *, cleanup_proven, sleep):
    if cleanup_proven is not True:
        raise JobError('R4D_RECOVERY_ADAPTER_CLEANUP_UNPROVEN')
    stopped = is_stopped(run, job.target[0])
    if not stopped:
        run('stop', '--hide', job.target[0], '--request', timeout=30)
        deadline = time.monotonic() + 80
        while time.monotonic() < deadline:
            if is_stopped(run, job.target[0]):
                stopped = True
                break
            sleep(2)
    if not stopped:
        return False, 0
    sleep(2)
    second = is_stopped(run, job.target[0])
    return second, 2 if second else 1


def recover_r4d_ui(
    job,
    approval,
    *,
    run=run_utm,
    execute=None,
    snapshotter=None,
    boss_binding=None,
    binding_resolver=None,
    now=None,
    sleep=time.sleep,
):
    """Run the one fixed R4D recovery only from the bound native BOSS thread.

    Reviewed command:
      python scripts/devroom_vm_job.py recover-r4d-ui TASK_JSON APPROVAL_JSON

    The original packet, receipt and digest remain immutable. Approval supplies
    the fresh bounded execution expiry; all input snapshots and publications go
    to the separate ``recover-r4d-ui`` directories for this same attempt.
    """
    result = {
        'schema_version': 1,
        'scope': job.scope(),
        'reservation_id': None,
        'state': 'BLOCKED',
        'approval_sha256': None,
        'boss_binding_sha256': None,
        'historical_receipt_sha256': None,
        'cleanup_proven': False,
        'cleanup_recovered': False,
        'product_passed': False,
        'product_status': 'NOT_RUN',
        'outcome': 'BLOCKED',
        'vm_stopped': False,
        'reservation_same': False,
        'reservation_fenced': False,
        'stopped_samples': 0,
        'published': {},
        'published_summary_sha256': None,
        'result_sha256': None,
    }
    interlock = None
    recovery_private_path, recovery_public_path = _r4d_paths(job)
    with locked(job) as private:
        try:
            job.validate(require_fresh=False)
            if (job.recipe != R4D_UI_RECIPE
                    or job.target[0] != MACOS_UUID
                    or job.target[1] != MACOS_ENV):
                raise JobError('R4D_RECOVERY_SCOPE_MISMATCH')
            if binding_resolver is None:
                if boss_binding is None:
                    binding_resolver = _current_r4d_boss_binding
                else:
                    binding_resolver = lambda _job, value=boss_binding: value
            if boss_binding is None:
                boss_binding = binding_resolver(job)
            if isinstance(approval, (str, os.PathLike)):
                approval = load_r4d_recovery_approval(approval)
            if approval is None:
                raise JobError('R4D_RECOVERY_APPROVAL_REQUIRED')
            approved, approval_digest, binding_digest = _r4d_validate_recovery_approval(
                job, approval, boss_binding, now=now
            )
            result['approval_sha256'] = approval_digest
            result['boss_binding_sha256'] = binding_digest
            reservation_id = reservation(job, allow_reserved=True)
            result['reservation_id'] = reservation_id
            _r4d_recovery_reservation(job, reservation_id)
            _original, receipt_digest = _r4d_original_receipt(
                job, private, reservation_id
            )
            result['historical_receipt_sha256'] = receipt_digest
            _r4d_original_attestation(job, private, reservation_id)
            try:
                read_at(private, 'terminal-fence.json')
            except FileNotFoundError:
                pass
            else:
                raise JobError('R4D_RECOVERY_TERMINAL_FENCE_PRESENT')
            status = run('status', job.target[0])
            if status.returncode != 0 or status.stdout.strip() != b'started':
                raise JobError('R4D_RECOVERY_VM_NOT_EXACTLY_STARTED')

            try:
                existing = read_document(private, R4D_RECOVERY_NAME)
            except FileNotFoundError:
                existing = None
            if existing is not None:
                if (isinstance(existing, dict)
                        and _r4d_recovery_release_proof(
                            job, private, reservation_id, run)):
                    result.update(existing)
                    return result
                raise JobError('R4D_RECOVERY_ALREADY_STARTED')
            if recovery_private_path.exists() or recovery_public_path.exists():
                raise JobError('R4D_RECOVERY_DIRECTORY_NOT_FRESH')

            interlock = {
                'schema_version': 1,
                'state': 'PREPARED',
                'phase': 'PINNING_INPUTS',
                'scope': job.scope(),
                'reservation_id': reservation_id,
                'original_packet_sha256': job.digest,
                'approval_sha256': approval_digest,
                'boss_binding_sha256': binding_digest,
                'historical_receipt_sha256': receipt_digest,
                'cleanup_proven': False,
                'cleanup_recovered': False,
                'product_passed': False,
                'product_status': 'NOT_RUN',
                'outcome': 'BLOCKED',
                'vm_stopped': False,
                'reservation_same': False,
                'reservation_fenced': True,
                'stopped_samples': 0,
                'published': {},
                'published_summary_sha256': None,
                'recorded_at': time.time(),
            }
            write_document(private, R4D_RECOVERY_NAME, interlock, exclusive=True)
            result['reservation_fenced'] = True
            with open_dir(job.private, (R4D_RECOVERY_DIR,), create=True) as recovery_private:
                with open_dir(
                    job.task_dir,
                    ('vm-job', f'attempt-{job.attempt}', R4D_RECOVERY_DIR),
                    create=True,
                ) as recovery_public:
                    if snapshotter is None:
                        from devroom_vm_macos_product import snapshot_inputs as snapshotter
                    snapshot_job = RecoverySnapshotJob(
                        packet=job.packet,
                        task_dir=job.task_dir,
                        private=recovery_private_path,
                    )
                    pinned = _r4d_validate_recovery_snapshot(
                        job,
                        recovery_private_path,
                        snapshotter(snapshot_job, recovery_private),
                    )
                    _r4d_recovery_reservation(job, reservation_id)
                    current_binding = binding_resolver(job)
                    _r4d_validate_recovery_approval(
                        job, approved, current_binding, now=now
                    )
                    status = run('status', job.target[0])
                    if (_r4d_boss_binding_digest(current_binding) != binding_digest
                            or status.returncode != 0
                            or status.stdout.strip() != b'started'):
                        raise JobError('R4D_RECOVERY_AUTHORITY_CHANGED')
                    _original, rechecked_digest = _r4d_original_receipt(
                        job, private, reservation_id
                    )
                    if rechecked_digest != receipt_digest:
                        raise JobError('R4D_RECOVERY_HISTORICAL_RECEIPT_CHANGED')

                    execution_packet = json.loads(json.dumps(job.packet))
                    execution_packet['vm_job']['expires_at'] = approved['expires_at']
                    context = {
                        'packet': execution_packet,
                        'uuid': MACOS_UUID,
                        'task_dir': job.task_dir,
                        'room_root': job.root,
                        'lab_environment': MACOS_ENV,
                        'attempt_dir': recovery_private_path,
                        'inputs': pinned,
                        'run_utm': run,
                        'controller_context': {
                            'task_id': job.task_id,
                            'project_id': job.packet['project_id'],
                            'attempt': job.attempt,
                            'runner': MACOS_UUID,
                            'lab_environment': MACOS_ENV,
                            'reservation_id': reservation_id,
                            'resource_claims': {
                                f'lab:environment:{MACOS_ENV}': 'EXCLUSIVE'
                            },
                            'vm_started_by_task': True,
                            'secondary_enabled': job.packet['vm_job']['secondary_enabled'],
                        },
                    }
                    interlock.update(
                        state='IN_PROGRESS',
                        phase='GUEST_RECOVERY_EXECUTION',
                        recorded_at=time.time(),
                    )
                    write_document(private, R4D_RECOVERY_NAME, interlock)
                    if execute is None:
                        from devroom_vm_macos_product import execute
                    product_result = execute(context)
                    if not isinstance(product_result, dict):
                        raise JobError('R4D_RECOVERY_ADAPTER_RESULT_INVALID')
                    result['result_sha256'] = _canonical_sha256(product_result)
                    result['cleanup_proven'] = product_result.get('cleanup') == 'PASS'
                    result['product_passed'] = product_result.get('passed') is True
                    result['product_status'] = (
                        'PASSED' if result['product_passed'] else 'BLOCKED'
                    )
                    summary_digest = _r4d_validate_product_summary(
                        job,
                        recovery_private,
                        product_result,
                        reservation_id,
                    )
                    result['published_summary_sha256'] = summary_digest
                    published = publish_artifacts(
                        job, recovery_private, recovery_public, product_result
                    )
                    if (published.get('product-summary.json', {}).get('sha256')
                            != summary_digest
                            or hashlib.sha256(
                                read_at(
                                    recovery_public,
                                    'product-summary.json',
                                    limit=1024 * 1024,
                                )
                            ).hexdigest() != summary_digest):
                        raise JobError('R4D_RECOVERY_SUMMARY_PUBLICATION_MISMATCH')
                    result['published'] = published
                    interlock.update(
                        state='EXECUTION_FINISHED',
                        phase='POWER_STOP_AND_SAMPLE',
                        cleanup_proven=result['cleanup_proven'],
                        cleanup_recovered=False,
                        product_passed=result['product_passed'],
                        product_status=result['product_status'],
                        published=published,
                        published_summary_sha256=summary_digest,
                        recorded_at=time.time(),
                    )
                    write_document(private, R4D_RECOVERY_NAME, interlock)

                    if not result['cleanup_proven']:
                        raise JobError('R4D_RECOVERY_ADAPTER_CLEANUP_UNPROVEN')
                    stopped, samples = _r4d_stop_and_sample(
                        job,
                        run,
                        cleanup_proven=result['cleanup_proven'],
                        sleep=sleep,
                    )
                    result['vm_stopped'] = stopped
                    result['stopped_samples'] = samples
                    interlock.update(
                        vm_stopped=stopped,
                        stopped_samples=samples,
                        recorded_at=time.time(),
                    )
                    _r4d_recovery_reservation(job, reservation_id)
                    _original, final_receipt_digest = _r4d_original_receipt(
                        job, private, reservation_id
                    )
                    result['reservation_same'] = True
                    interlock['reservation_same'] = True
                    if final_receipt_digest != receipt_digest:
                        raise JobError('R4D_RECOVERY_HISTORICAL_RECEIPT_CHANGED')
                    _r4d_original_attestation(job, private, reservation_id)
                    if not (result['cleanup_proven'] and stopped and samples == 2):
                        raise JobError('R4D_RECOVERY_CLEANUP_OR_STOP_UNPROVEN')
                    result['cleanup_recovered'] = True
                    result['outcome'] = (
                        'CLEANUP_RECOVERED_PRODUCT_PASSED'
                        if result['product_passed']
                        else 'CLEANUP_RECOVERED_PRODUCT_BLOCKED'
                    )
                    interlock.update(
                        state='RECOVERED',
                        phase='COMPLETE',
                        cleanup_recovered=True,
                        outcome=result['outcome'],
                        recorded_at=time.time(),
                    )
                    write_document(private, R4D_RECOVERY_NAME, interlock)
                    result.update(interlock)
                    write_document(recovery_private, 'receipt.json', result)
                    write_document(recovery_public, 'receipt.json', result)
                    return result
        except (OSError, ValueError, TypeError, KeyError, AttributeError, JobError,
                subprocess.TimeoutExpired) as error:
            message = str(error) if isinstance(error, JobError) else type(error).__name__
            result['state'] = 'BLOCKED'
            result['error'] = message
            if interlock is not None:
                interlock.update(
                    state='BLOCKED',
                    phase='FAIL_CLOSED',
                    error=message,
                    recorded_at=time.time(),
                )
                write_document(private, R4D_RECOVERY_NAME, interlock)
            return result


PG_RECONCILIATION_NAME = 'reconcile-pg-lab.json'


def _recovery_action(case, exit_code, started):
    return {
        'case': case,
        'exit': exit_code,
        'elapsed_ms': int((time.monotonic() - started) * 1000),
    }


def _recovery_call(native, case, args, actions, *, timeout, deadline, data=None):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return None
    started = time.monotonic()
    try:
        process = native(*args, timeout=min(timeout, remaining), data=data)
    except (OSError, subprocess.TimeoutExpired):
        actions.append(_recovery_action(case, 124, started))
        return None
    actions.append(_recovery_action(case, process.returncode, started))
    return process


def _pg_recovery_guest_json(native, uuid, case, script, arguments, actions, deadline):
    process = _recovery_call(
        native,
        case,
        (
            'exec', '--hide', uuid, '--cmd', '/usr/bin/python3', '-c',
            script, *arguments,
        ),
        actions,
        timeout=25,
        deadline=deadline,
    )
    if process is None or process.returncode != 0:
        raise JobError(f'PG_RECONCILIATION_{case.upper().replace("-", "_")}_FAILED')
    if len(process.stdout) > 64 * 1024:
        raise JobError('PG_RECONCILIATION_GUEST_OUTPUT_TOO_LARGE')
    try:
        value = json.loads(process.stdout)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise JobError('PG_RECONCILIATION_GUEST_JSON_INVALID') from error
    if not isinstance(value, dict):
        raise JobError('PG_RECONCILIATION_GUEST_JSON_INVALID')
    return value


def _pg_recovery_process_scan(native, uuid, case, script, arguments, actions, deadline):
    process = _recovery_call(
        native,
        case,
        (
            'exec', '--hide', uuid, '--cmd', '/usr/bin/python3', '-c',
            script, *arguments,
        ),
        actions,
        timeout=25,
        deadline=deadline,
    )
    if process is None or process.returncode != 0:
        raise JobError(f'PG_RECONCILIATION_{case.upper().replace("-", "_")}_FAILED')


def _pg_recovery_reservation(job, reservation_id):
    with open_dir(job.root, ('tasks', 'runtime')) as runtime:
        state = read_document(runtime, 'admission.json', limit=16 * 1024 * 1024)
    wanted = {
        'packet_sha256': job.digest,
        'project_id': job.packet['project_id'],
        'attempt': job.attempt,
        'lab_environment': job.target[1],
    }
    if any(state.get('tasks', {}).get(job.task_id, {}).get(key) != value
           for key, value in wanted.items()):
        raise JobError('PG_RECONCILIATION_ADMISSION_MISMATCH')
    reservations = state.get('reservations', {})
    record = reservations.get(reservation_id)
    claim = f'lab:environment:{job.target[1]}'
    if (not isinstance(record, dict) or record.get('state') != 'launched'
            or record.get('released_at') is not None
            or record.get('task_id') != job.task_id
            or record.get('project_id') != job.packet['project_id']
            or record.get('attempt') != job.attempt
            or record.get('resource_claims', {}).get(claim) != 'EXCLUSIVE'):
        raise JobError('PG_RECONCILIATION_RELEASE_NOT_ACTIVE')
    others = [
        key for key, candidate in reservations.items()
        if key != reservation_id and isinstance(candidate, dict)
        and candidate.get('state') in {'reserved', 'launched'}
        and candidate.get('resource_claims', {}).get(claim) == 'EXCLUSIVE'
    ]
    if others:
        raise JobError('PG_RECONCILIATION_PARALLEL_RESERVATION')
    return record


def _pg_original_receipt(job, private, reservation_id):
    with open_dir(job.task_dir, ('vm-job', f'attempt-{job.attempt}')) as public:
        public_payload = read_at(public, 'receipt.json', limit=256 * 1024)
    private_payload = read_at(private, 'receipt.json', limit=256 * 1024)
    if public_payload != private_payload:
        raise JobError('PG_RECONCILIATION_RECEIPT_COPY_MISMATCH')
    try:
        receipt = json.loads(public_payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise JobError('PG_RECONCILIATION_RECEIPT_INVALID') from error
    if not isinstance(receipt, dict) or set(receipt) != {
        'oracles', 'published', 'release_cleanup_proven', 'reservation_id',
        'scope', 'status', 'transport_completed',
    }:
        raise JobError('PG_RECONCILIATION_RECEIPT_LAYOUT_MISMATCH')
    if receipt.get('scope') != job.scope():
        raise JobError('PG_RECONCILIATION_RECEIPT_IDENTITY_MISMATCH')
    if (receipt.get('reservation_id') != reservation_id
            or receipt.get('status') != 'CLEANUP_PENDING'
            or receipt.get('release_cleanup_proven') is not False
            or receipt.get('published') != {}
            or receipt.get('transport_completed') is not True):
        raise JobError('PG_RECONCILIATION_RECEIPT_STATE_MISMATCH')
    oracles = receipt.get('oracles')
    if (not isinstance(oracles, dict) or set(oracles) != {
            'actions', 'capabilities', 'cleanup', 'error', 'passed',
            'provenance', 'recipe', 'transfer_integrity',
        }
            or oracles.get('passed') is not False
            or oracles.get('cleanup') != 'PENDING'
            or oracles.get('error') != 'TimeoutExpired'
            or oracles.get('recipe') != PG_LAB_RECIPE):
        raise JobError('PG_RECONCILIATION_ORACLE_STATE_MISMATCH')
    capabilities = oracles.get('capabilities')
    expected_capabilities = {
        'arch': 'arm64',
        'inputs': 'single-pinned-official-archive',
        'network': 'fresh-loopback-namespace',
        'platform': 'ubuntu',
        'postgres_version': '14.24',
        'role': 'qa',
        'tls_only': True,
    }
    if capabilities != expected_capabilities:
        raise JobError('PG_RECONCILIATION_CAPABILITIES_MISMATCH')
    provenance = oracles.get('provenance')
    expected_provenance = {
        'archive_sha256': PG_ARCHIVE_SHA256,
        'archive_url': PG_ARCHIVE_URL,
        'guest_script_sha256': PG_ORIGINAL_RUNNER_SHA256,
    }
    if provenance != expected_provenance:
        raise JobError('PG_RECONCILIATION_PROVENANCE_MISMATCH')
    integrity = oracles.get('transfer_integrity')
    expected_script = {
        'bytes': PG_ORIGINAL_RUNNER_BYTES,
        'sha256': PG_ORIGINAL_RUNNER_SHA256,
        'verified_before_execution': False,
    }
    expected_archive = {
        'bytes': PG_ARCHIVE_BYTES,
        'sha256': PG_ARCHIVE_SHA256,
        'verified_before_extraction': False,
    }
    if (not isinstance(integrity, dict)
            or set(integrity) != {'archive', 'script'}
            or integrity.get('script') != expected_script
            or integrity.get('archive') != expected_archive):
        raise JobError('PG_RECONCILIATION_TRANSFER_IDENTITY_MISMATCH')
    actions = oracles.get('actions')
    expected_actions = [
        ('guest-agent-ready', 1),
        ('guest-agent-ready', 1),
        ('guest-agent-ready', 0),
        ('make-workspace', 0),
        ('push-runner', 0),
        ('cleanup-process-scan', 1),
    ]
    if not isinstance(actions, list) or len(actions) != len(expected_actions):
        raise JobError('PG_RECONCILIATION_RECEIPT_ACTIONS_MISMATCH')
    for action, (case, exit_code) in zip(actions, expected_actions):
        if (not isinstance(action, dict)
                or set(action) != {'case', 'elapsed_ms', 'exit'}
                or action.get('case') != case
                or action.get('exit') != exit_code
                or type(action.get('elapsed_ms')) is not int
                or action['elapsed_ms'] < 0):
            raise JobError('PG_RECONCILIATION_RECEIPT_ACTIONS_MISMATCH')
    if not any(action['case'] == 'cleanup-process-scan' and action['exit'] == 1
               for action in actions):
        raise JobError('PG_RECONCILIATION_RECEIPT_ACTIONS_MISMATCH')
    return receipt, hashlib.sha256(public_payload).hexdigest()


def _pg_original_attestation(job, private, reservation_id):
    attestation = read_document(private, 'attestation.json')
    if (attestation.get('scope') != job.scope()
            or attestation.get('reservation_id') != reservation_id
            or attestation.get('phase') != 'FINISHED'
            or attestation.get('journal_version') != 2
            or attestation.get('guest_cleanup_proven') is not False
            or attestation.get('cleanup_proven') is not False
            or attestation.get('vm_stopped') is not True):
        raise JobError('PG_RECONCILIATION_JOURNAL_CLASS_MISMATCH')
    return attestation


def _pg_workspace_proof(inspected, *, readonly):
    if set(inspected) != {
        'workspace_is_directory', 'workspace_symlink', 'workspace_uid',
        'workspace_links', 'workspace_mode', 'entries',
    }:
        raise JobError('PG_RECONCILIATION_WORKSPACE_PROBE_SHAPE')
    if (inspected.get('workspace_is_directory') is not True
            or inspected.get('workspace_symlink') is not False
            or inspected.get('workspace_uid') != 0
            or inspected.get('workspace_links') != 2):
        raise JobError('PG_RECONCILIATION_WORKSPACE_IDENTITY_MISMATCH')
    expected_mode = 0o555 if readonly else 0o755
    if inspected.get('workspace_mode') != expected_mode:
        raise JobError('PG_RECONCILIATION_WORKSPACE_MODE_MISMATCH')
    entries = inspected.get('entries')
    if not isinstance(entries, list):
        raise JobError('PG_RECONCILIATION_WORKSPACE_PROBE_SHAPE')
    allowed = {'runner.sh', PG_ARCHIVE_NAME}
    by_name = {}
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {
            'name', 'uid', 'mode', 'bytes', 'links', 'regular', 'symlink', 'sha256',
        }:
            raise JobError('PG_RECONCILIATION_WORKSPACE_PROBE_SHAPE')
        name = entry.get('name')
        if name in by_name:
            raise JobError('PG_RECONCILIATION_WORKSPACE_DUPLICATE_ENTRY')
        if name not in allowed:
            raise JobError('PG_RECONCILIATION_UNEXPECTED_WORKSPACE_ENTRY')
        if (entry.get('uid') != 0 or entry.get('links') != 1
                or entry.get('regular') is not True or entry.get('symlink') is not False
                or type(entry.get('bytes')) is not int or entry['bytes'] < 0):
            raise JobError('PG_RECONCILIATION_WORKSPACE_ENTRY_IDENTITY_MISMATCH')
        by_name[name] = entry
    runner = by_name.get('runner.sh')
    if (runner is None or runner.get('bytes') != PG_ORIGINAL_RUNNER_BYTES
            or runner.get('sha256') != PG_ORIGINAL_RUNNER_SHA256
            or (readonly and runner.get('mode') != 0o444)):
        raise JobError('PG_RECONCILIATION_RUNNER_IDENTITY_MISMATCH')
    archive = by_name.get(PG_ARCHIVE_NAME)
    if archive is not None:
        if archive.get('bytes') > PG_ARCHIVE_BYTES:
            raise JobError('PG_RECONCILIATION_ARCHIVE_SIZE_MISMATCH')
        if archive.get('bytes') == PG_ARCHIVE_BYTES and archive.get('sha256') != PG_ARCHIVE_SHA256:
            raise JobError('PG_RECONCILIATION_ARCHIVE_DIGEST_MISMATCH')
        if readonly and archive.get('mode') != 0o444:
            raise JobError('PG_RECONCILIATION_ARCHIVE_MODE_MISMATCH')
    return {
        'archive_present': archive is not None,
        'archive_bytes': None if archive is None else archive['bytes'],
        'runner_bytes': runner['bytes'],
        'runner_sha256': runner['sha256'],
        'workspace_mode': expected_mode,
    }


def _pg_stop_and_verify(run, uuid):
    try:
        if not is_stopped(run, uuid):
            run('stop', '--hide', uuid, '--request', timeout=30)
        deadline = time.monotonic() + 80
        stopped = False
        while time.monotonic() < deadline:
            if is_stopped(run, uuid):
                stopped = True
                break
            time.sleep(2)
        if not stopped:
            return False
        time.sleep(2)
        return is_stopped(run, uuid)
    except (OSError, subprocess.TimeoutExpired):
        return False


def reconcile_pg_lab(job, *, run=run_utm, retry_without_existing_proof=False):
    """Recover only the exact scoped PG LAB workspace while retaining its lease."""
    receipt = {
        'schema_version': 1,
        'scope': job.scope(),
        'reservation_id': None,
        'status': 'BLOCKED',
        'actions': [],
        'workspace_count': None,
        'deletion_performed': False,
        'receipt_immutable_sha256': None,
    }
    recovered = False
    booted = False
    boot_attempted = False
    validated_scope = False
    existing_recovered_bytes = None
    existing_recovered_receipt = None
    with locked(job) as private:
        try:
            try:
                existing_bytes = read_at(private, PG_RECONCILIATION_NAME, limit=256 * 1024)
                existing = json.loads(existing_bytes)
                if not isinstance(existing, dict):
                    raise JobError('PG_RECONCILIATION_EXISTING_RECEIPT_INVALID')
                if existing.get('status') == 'RECOVERED':
                    if existing.get('scope') != job.scope():
                        raise JobError('PG_RECONCILIATION_EXISTING_RECEIPT_SCOPE_MISMATCH')
                    existing_recovered_bytes = existing_bytes
                    existing_recovered_receipt = existing
            except FileNotFoundError:
                pass
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                raise JobError('PG_RECONCILIATION_EXISTING_RECEIPT_INVALID') from error
            job.validate(require_fresh=False)
            if (job.task_id != PG_EXPECTED_TASK_ID
                    or job.recipe != PG_LAB_RECIPE
                    or job.target[0] != UBUNTU_UUID
                    or job.target[1] != UBUNTU_ENV):
                raise JobError('PG_RECONCILIATION_SCOPE_MISMATCH')
            validated_scope = True
            reservation_id = reservation(job, allow_reserved=True)
            receipt['reservation_id'] = reservation_id
            _pg_recovery_reservation(job, reservation_id)
            _original, receipt_digest = _pg_original_receipt(job, private, reservation_id)
            receipt['receipt_immutable_sha256'] = receipt_digest
            _pg_original_attestation(job, private, reservation_id)
            if not is_stopped(run, job.target[0]):
                raise JobError('PG_RECONCILIATION_VM_NOT_STOPPED')
            _pg_recovery_reservation(job, reservation_id)

            started_at = time.monotonic()
            boot_attempted = True
            started = run('start', '--hide', job.target[0], timeout=50)
            receipt['actions'].append(_recovery_action('start', started.returncode, started_at))
            if started.returncode != 0:
                raise JobError('PG_RECONCILIATION_START_FAILED')
            status = run('status', job.target[0])
            if status.returncode != 0 or status.stdout.strip() not in {b'started', b'starting'}:
                raise JobError('PG_RECONCILIATION_START_NOT_ACKNOWLEDGED')
            booted = True

            deadline = time.monotonic() + 300
            ready = False
            for _ in range(7):
                check = _recovery_call(
                    run,
                    'guest-agent-ready',
                    ('exec', '--hide', job.target[0], '--cmd', '/usr/bin/uname', '-m'),
                    receipt['actions'],
                    timeout=20,
                    deadline=deadline,
                )
                if check is not None and check.returncode == 0 and check.stdout.strip() == b'aarch64':
                    ready = True
                    break
                time.sleep(4)
            if not ready:
                raise JobError('PG_RECONCILIATION_GUEST_AGENT_UNAVAILABLE')

            scan = _pg_recovery_guest_json(
                run,
                job.target[0],
                'scan-workspaces',
                PG_WORKSPACE_SCAN,
                (job.task_id, str(job.attempt)),
                receipt['actions'],
                deadline,
            )
            if (set(scan) != {'status', 'workspaces', 'ambiguous_count'}
                    or not isinstance(scan.get('workspaces'), list)
                    or type(scan.get('ambiguous_count')) is not int):
                raise JobError('PG_RECONCILIATION_SCAN_SHAPE_INVALID')
            if scan.get('status') == 'AMBIGUOUS':
                raise JobError('PG_RECONCILIATION_WORKSPACE_AMBIGUOUS')
            if scan.get('status') == 'ZERO':
                if scan['workspaces'] or scan['ambiguous_count'] != 0:
                    raise JobError('PG_RECONCILIATION_SCAN_INCONSISTENT')
                _pg_recovery_process_scan(
                    run,
                    job.target[0],
                    'prove-no-prefix-writers',
                    PG_PREFIX_PROCESS_SCAN,
                    (job.task_id, str(job.attempt)),
                    receipt['actions'],
                    deadline,
                )
                receipt['workspace_count'] = 0
                receipt['workspace_proof'] = {'status': 'ZERO', 'writers_absent': True}
                recovered = True
            elif scan.get('status') == 'ONE':
                workspaces = scan['workspaces']
                if (len(workspaces) != 1 or not isinstance(workspaces[0], str)
                        or not PG_WORKSPACE_NAME_RE.fullmatch(workspaces[0])):
                    raise JobError('PG_RECONCILIATION_SCAN_INCONSISTENT')
                workspace = workspaces[0]
                receipt['workspace_count'] = 1
                receipt['workspace_name'] = workspace.rsplit('/', 1)[1]
                inspected = _pg_recovery_guest_json(
                    run,
                    job.target[0],
                    'inspect-workspace',
                    PG_WORKSPACE_INSPECT,
                    (workspace,),
                    receipt['actions'],
                    deadline,
                )
                initial_proof = _pg_workspace_proof(inspected, readonly=False)
                if initial_proof['archive_present']:
                    files = (workspace + '/runner.sh', workspace + '/' + PG_ARCHIVE_NAME)
                else:
                    files = (workspace + '/runner.sh',)
                _pg_recovery_process_scan(
                    run,
                    job.target[0],
                    'prove-no-workspace-writers',
                    PG_PROCESS_SCAN,
                    (workspace,),
                    receipt['actions'],
                    deadline,
                )
                for case, arguments in (
                    ('make-workspace-readonly', ('/usr/bin/chmod', '0555', '--', workspace)),
                    ('make-files-readonly', ('/usr/bin/chmod', '0444', '--', *files)),
                ):
                    process = _recovery_call(
                        run,
                        case,
                        ('exec', '--hide', job.target[0], '--cmd', *arguments),
                        receipt['actions'],
                        timeout=20,
                        deadline=deadline,
                    )
                    if process is None or process.returncode != 0:
                        raise JobError('PG_RECONCILIATION_READONLY_PROOF_FAILED')
                readonly = _pg_recovery_guest_json(
                    run,
                    job.target[0],
                    'verify-readonly-workspace',
                    PG_WORKSPACE_INSPECT,
                    (workspace,),
                    receipt['actions'],
                    deadline,
                )
                final_proof = _pg_workspace_proof(readonly, readonly=True)
                _pg_recovery_process_scan(
                    run,
                    job.target[0],
                    'recheck-no-workspace-writers',
                    PG_PROCESS_SCAN,
                    (workspace,),
                    receipt['actions'],
                    deadline,
                )
                if _pg_recovery_reservation(job, reservation_id) is None:
                    raise JobError('PG_RECONCILIATION_RELEASE_NOT_ACTIVE')
                removed = _recovery_call(
                    run,
                    'remove-audit-workspace',
                    (
                        'exec', '--hide', job.target[0], '--cmd',
                        '/bin/rm', '-rf', '--', workspace,
                    ),
                    receipt['actions'],
                    timeout=30,
                    deadline=deadline,
                )
                if removed is None or removed.returncode != 0:
                    raise JobError('PG_RECONCILIATION_WORKSPACE_DELETE_FAILED')
                absent = _recovery_call(
                    run,
                    'verify-workspace-absent',
                    (
                        'exec', '--hide', job.target[0], '--cmd',
                        '/usr/bin/test', '!', '-e', workspace,
                    ),
                    receipt['actions'],
                    timeout=15,
                    deadline=deadline,
                )
                if absent is None or absent.returncode != 0:
                    raise JobError('PG_RECONCILIATION_WORKSPACE_ABSENCE_UNPROVEN')
                _pg_recovery_process_scan(
                    run,
                    job.target[0],
                    'verify-no-prefix-writers-after-delete',
                    PG_PREFIX_PROCESS_SCAN,
                    (job.task_id, str(job.attempt)),
                    receipt['actions'],
                    deadline,
                )
                after = _pg_recovery_guest_json(
                    run,
                    job.target[0],
                    'verify-workspace-scan-empty',
                    PG_WORKSPACE_SCAN,
                    (job.task_id, str(job.attempt)),
                    receipt['actions'],
                    deadline,
                )
                if after.get('status') != 'ZERO' or after.get('workspaces') or after.get('ambiguous_count') != 0:
                    raise JobError('PG_RECONCILIATION_WORKSPACE_SCAN_NOT_EMPTY')
                receipt['workspace_proof'] = {
                    'status': 'RECOVERED',
                    'initial': initial_proof,
                    'readonly': final_proof,
                    'writers_absent': True,
                    'absence_verified': True,
                }
                receipt['deletion_performed'] = True
                recovered = True
            else:
                raise JobError('PG_RECONCILIATION_SCAN_STATUS_INVALID')
        except (OSError, ValueError, TypeError, KeyError, AttributeError, JobError,
                subprocess.TimeoutExpired) as error:
            receipt['error'] = str(error) if isinstance(error, JobError) else type(error).__name__
            recovered = False
        finally:
            if booted:
                stopped = _pg_stop_and_verify(run, job.target[0])
            elif boot_attempted:
                stopped = _pg_stop_and_verify(run, job.target[0])
            elif validated_scope:
                try:
                    stopped = is_stopped(run, job.target[0])
                except (OSError, subprocess.TimeoutExpired):
                    stopped = False
            else:
                stopped = False
            receipt['vm_stopped'] = stopped
            if recovered and stopped:
                try:
                    if _pg_recovery_reservation(job, receipt['reservation_id']) is None:
                        raise JobError('PG_RECONCILIATION_RELEASE_NOT_ACTIVE')
                    receipt['status'] = 'RECOVERED'
                    write_document(private, PG_RECONCILIATION_NAME, receipt)
                    journal = {
                        **read_document(private, 'attestation.json'),
                        'phase': 'FINISHED',
                        'journal_version': 2,
                        'cleanup_proven': True,
                        'guest_cleanup_proven': True,
                        'vm_stopped': True,
                        'reconciled_pg_lab': True,
                        'recorded_at': time.time(),
                    }
                    write_document(private, 'attestation.json', journal)
                except (OSError, ValueError, TypeError, KeyError, AttributeError, JobError,
                        subprocess.TimeoutExpired) as error:
                    receipt['status'] = 'BLOCKED'
                    receipt['error'] = (
                        str(error) if isinstance(error, JobError) else type(error).__name__
                    )
                    recovered = False
            if not recovered or not stopped:
                receipt['status'] = 'BLOCKED'
                if not stopped and boot_attempted:
                    if receipt.get('error') and receipt.get('error') != 'PG_RECONCILIATION_VM_STOP_UNPROVEN':
                        receipt['recovery_error'] = receipt['error']
                    receipt['error'] = 'PG_RECONCILIATION_VM_STOP_UNPROVEN'
            preserve_existing = (
                receipt['status'] != 'RECOVERED'
                and existing_recovered_bytes is not None
                and retry_without_existing_proof is not True
            )
            if preserve_existing:
                write_at(private, PG_RECONCILIATION_NAME, existing_recovered_bytes)
                output = {
                    'status': 'BLOCKED',
                    'preserved_recovery_receipt': existing_recovered_receipt,
                    'replay_error': receipt.get('error') or receipt['status'],
                }
            else:
                write_document(private, PG_RECONCILIATION_NAME, receipt)
                output = receipt
        print(json.dumps(output, sort_keys=True))
        return 0 if output['status'] == 'RECOVERED' else 2


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument(
        'mode',
        choices=[
            'serve',
            'serve-scheduled',
            'request',
            'serve-attached-r4d',
            'reconcile-start',
            'recover-guest-precreate',
            'recover-guest-workspace',
            'recover-windows-installation',
            'recover-macos-c-activation',
            'reconcile-pg-lab',
            'recover-r4d-ui',
        ],
    )
    cli.add_argument('packet')
    cli.add_argument('approval', nargs='?')
    args = cli.parse_args()
    try:
        recovery = args.mode == 'recover-r4d-ui'
        reconciliation = args.mode in {
            'reconcile-start', 'reconcile-pg-lab', 'recover-guest-precreate', 'recover-guest-workspace',
            'recover-windows-installation',
            'recover-macos-c-activation',
        } or recovery
        job = load_job(
            args.packet,
            require_fresh=not reconciliation,
            allow_archived=reconciliation,
        )
        if job.is_windows_guest_login and args.mode not in {'serve-scheduled', 'reconcile-start'}:
            raise JobError('WINDOWS_LOGIN_SCHEDULED_ONLY')
        if args.mode == 'request':
            return request(job)
        if args.mode == 'serve-attached-r4d':
            _r4d_attach_scope(job)
            from devroom_vm_macos_product import execute
            return serve_attached_r4d(job, execute)
        if args.mode == 'reconcile-start':
            return reconcile_start(job)
        if args.mode == 'recover-guest-precreate':
            return recover_guest_precreate(job)
        if args.mode == 'recover-guest-workspace':
            return recover_guest_workspace(job)
        if args.mode == 'recover-windows-installation':
            return recover_windows_installation(job, cleanup_evidence=args.approval)
        if args.mode == 'recover-macos-c-activation':
            return recover_macos_c_activation(job, cleanup_evidence=args.approval)
        if args.mode == 'reconcile-pg-lab':
            return reconcile_pg_lab(job)
        if recovery:
            if not args.approval:
                raise JobError('R4D_RECOVERY_APPROVAL_REQUIRED')
            receipt = recover_r4d_ui(
                job,
                load_r4d_recovery_approval(args.approval),
            )
            print(json.dumps(receipt, sort_keys=True))
            return 0 if receipt.get('state') == 'RECOVERED' else 2
        if job.is_r4d_ui:
            from devroom_vm_macos_product import execute
        elif job.is_windows_session1_synthetic:
            from devroom_vm_windows_product import (
                execute_windows_session1_synthetic_observer,
            )
            execute = execute_windows_session1_synthetic_observer
        elif job.recipe in PRODUCT_RECIPES:
            from devroom_vm_windows_product import is_transport_request
            if is_transport_request(job.packet):
                from devroom_vm_windows_product import execute_windows_product
                execute = execute_windows_product
            else:
                from devroom_vm_product import execute_product
                execute = execute_product
        elif job.recipe == PG_LAB_RECIPE:
            from devroom_vm_pg_lab import execute
        elif job.is_guest_cli_readiness:
            from devroom_vm_guest_cli import execute
        elif job.is_guest_text_pilot:
            from devroom_vm_guest_text_pilot import execute
        elif job.is_macos_guest_activation:
            from devroom_vm_macos_activate import execute
        elif job.is_windows_guest_activation:
            from devroom_vm_windows_activate import execute
        elif job.is_guest_workload:
            from devroom_vm_guest_workload import execute
        elif job.is_windows_guest_login:
            from devroom_vm_windows_login import execute
        elif job.recipe == "ubuntu-qga-c":
            from devroom_vm_linux import execute
        elif job.recipe == MACOS_RECIPE:
            from devroom_vm_macos import execute
        else:
            from devroom_vm_windows import execute
        if args.mode == 'serve-scheduled':
            return serve_scheduled(job, execute)
        return serve(job, execute)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, JobError, ImportError,
            subprocess.TimeoutExpired) as error:
        print(str(error) if isinstance(error, JobError) else type(error).__name__)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
