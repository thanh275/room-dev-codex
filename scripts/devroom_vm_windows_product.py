"""Exact Windows product transport plus a synthetic Session 1 UIA observer.

The adapter stages one fixed, approved ARM64 product ZIP. It never extracts or
starts the product, accepts no caller commands, and leaves the product bytes in
the per-attempt private directory. A separate non-product qualification recipe
builds one benign fixture and one passive observer; it never claims product
execution and remains ineligible for production until LIVE qualification.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import time

from devroom_vm_product import (
    ProductError,
    inspect_artifact,
    validate_product_packet,
    validate_windows_startup_request,
)
from devroom_vm_windows import AdapterError, WindowsJob


TRANSPORT_KIND = 'windows-qga-product-v1'
TRANSPORT_SCHEMA = 1
TRANSFER_RECIPE = 'windows-electron-arm64-artifact-transfer'
WINDOWS_UUID = '00000002-1234-4ABC-8000-000000000002'
WINDOWS_ENV = 'utm-winlab'

# An installation needs its own reviewed product archive and digest.
APPROVED_PRODUCT_BYTES = 144_204_917
APPROVED_PRODUCT_SHA256 = '717fc80943535e6c0778a4bff853f7301182158b6b111779e6dd3e7c7ecce3af'
APPROVED_PRODUCT_NAME = 'sample-windows-arm64.zip'
APPROVED_EXECUTABLE = 'ExampleDesktop.exe'

CHUNK_BYTES = 1024 * 1024
HOST_COPY_CHUNK_BYTES = 1024 * 1024
MAX_CHUNK_BYTES = 4 * 1024 * 1024
MAX_GUEST_JSON = 64 * 1024
SUMMARY_NAME = 'product-summary.json'
JOURNAL_NAME = 'windows-product-transport.json'
COMPONENT = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z')
WINDOWS_SESSION1_OBSERVER_RECIPE = 'windows-session1-synthetic-observer-v1'
OBSERVER_COMPONENT = 'windows-session1-uia-observer-v1'
OBSERVER_FIXTURE_COMPONENT = 'windows-session1-synthetic-fixture-v1'
OBSERVER_RESULT_NAME = 'observer-result.json'
OBSERVER_REQUEST_NAME = 'observer-request.json'
OBSERVER_FIXTURE_IDENTITY_NAME = 'fixture-identity.json'
OBSERVER_OBSERVER_SOURCE_NAME = 'session1_observer.cs'
OBSERVER_FIXTURE_SOURCE_NAME = 'session1_fixture.cs'
OBSERVER_OBSERVER_EXE_NAME = 'qa.exe'
OBSERVER_FIXTURE_EXE_NAME = 'fixture.exe'
OBSERVER_TIMEOUT_MS = 20_000
OBSERVER_MAX_REQUEST_BYTES = 16 * 1024
OBSERVER_MAX_RESULT_BYTES = 16 * 1024
OBSERVER_MAX_VISIBLE_WINDOWS = 16
OBSERVER_ACTION_MAX_SECONDS = 90
OBSERVER_TASK_SECONDS = 30
OBSERVER_FIXTURE_TASK_SECONDS = 90


class ProductTransportError(RuntimeError):
    pass


class TransportAmbiguous(ProductTransportError):
    pass


@dataclass(frozen=True)
class Chunk:
    index: int
    offset: int
    size: int


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def windows_session1_observer_status():
    """Describe the staged synthetic route without making a LIVE claim."""
    return {
        'component': OBSERVER_COMPONENT,
        'fixture_component': OBSERVER_FIXTURE_COMPONENT,
        'recipe': WINDOWS_SESSION1_OBSERVER_RECIPE,
        'schema_version': 1,
        'implementation_status': 'SOURCE_VALIDATED',
        'live_qualified': False,
        'production_eligible': False,
        'product_route_state': 'BLOCKED_LIVE_QUALIFICATION_REQUIRED',
        'error': 'WINDOWS_SESSION1_OBSERVER_LIVE_QUALIFICATION_REQUIRED',
        'required_authorization': [
            'exact reviewed borrower packet',
            'launched EXCLUSIVE utm-winlab runner reservation',
            'interactive Session 1 for the task-owned synthetic fixture',
            'independent LIVE qualification before production eligibility',
        ],
    }


def _normalized_process_creation_time(value):
    if not isinstance(value, str):
        raise ProductTransportError('WINDOWS_PRODUCT_OBSERVER_CREATION_TIME_INVALID')
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError as error:
        raise ProductTransportError(
            'WINDOWS_PRODUCT_OBSERVER_CREATION_TIME_INVALID'
        ) from error
    if parsed.tzinfo is None:
        raise ProductTransportError('WINDOWS_PRODUCT_OBSERVER_CREATION_TIME_INVALID')
    return parsed.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')


def validate_windows_session1_synthetic_packet(
    packet,
    *,
    expected_uuid=None,
    expected_env=None,
    now=None,
    require_fresh=True,
):
    """Accept only the fixed, backend-free synthetic observer recipe."""
    if not isinstance(packet, dict):
        raise ProductTransportError('INVALID_WINDOWS_PRODUCT_PACKET')
    vm_job = packet.get('vm_job')
    if not isinstance(vm_job, dict):
        raise ProductTransportError('PRODUCT_VM_JOB_REQUIRED')
    if set(vm_job) != {'protocol', 'recipe', 'expires_at', 'outputs'}:
        raise ProductTransportError('WINDOWS_SESSION1_OBSERVER_VM_JOB_SHAPE')
    if vm_job.get('protocol') != 'devroom-vm-job-v1':
        raise ProductTransportError('PRODUCT_PROTOCOL_MISMATCH')
    if vm_job.get('recipe') != WINDOWS_SESSION1_OBSERVER_RECIPE:
        raise ProductTransportError('WINDOWS_SESSION1_OBSERVER_RECIPE_MISMATCH')
    if packet.get('role') != 'qa' or packet.get('provider') != 'deepseek':
        raise ProductTransportError('PRODUCT_CALLER_ROLE_NOT_ELIGIBLE')
    if ((expected_uuid is not None and expected_uuid != WINDOWS_UUID)
            or (expected_env is not None and expected_env != WINDOWS_ENV)):
        raise ProductTransportError('WINDOWS_PRODUCT_RUNNER_MISMATCH')
    lab = packet.get('lab')
    if not isinstance(lab, dict) or lab.get('runner') != WINDOWS_UUID:
        raise ProductTransportError('WINDOWS_PRODUCT_RUNNER_MISMATCH')
    if (not isinstance(packet.get('task_id'), str)
            or not COMPONENT.fullmatch(packet['task_id'])
            or not isinstance(packet.get('project_id'), str)
            or not COMPONENT.fullmatch(packet['project_id'])
            or type(packet.get('attempt')) is not int
            or packet['attempt'] < 1):
        raise ProductTransportError('INVALID_PACKET_SCOPE')
    if vm_job.get('outputs') != [OBSERVER_RESULT_NAME]:
        raise ProductTransportError('WINDOWS_SESSION1_OBSERVER_OUTPUT_MISMATCH')
    expiry = vm_job.get('expires_at')
    if not isinstance(expiry, str):
        raise ProductTransportError('INVALID_PRODUCT_EXPIRY')
    try:
        parsed = datetime.fromisoformat(expiry.replace('Z', '+00:00'))
    except ValueError as error:
        raise ProductTransportError('INVALID_PRODUCT_EXPIRY') from error
    if parsed.tzinfo is None:
        raise ProductTransportError('INVALID_PRODUCT_EXPIRY')
    if require_fresh and parsed <= (now or datetime.now(timezone.utc)):
        raise ProductTransportError('WINDOWS_PRODUCT_EXPIRED')
    return {
        'schema_version': 1,
        'kind': OBSERVER_FIXTURE_COMPONENT,
        'recipe': WINDOWS_SESSION1_OBSERVER_RECIPE,
        'outputs': [OBSERVER_RESULT_NAME],
        'uuid': WINDOWS_UUID,
        'environment': WINDOWS_ENV,
        'gui_session': 'session-1',
        'caller_argv': 'rejected',
    }


def _transport_marker(packet):
    if not isinstance(packet, dict):
        return None
    vm_job = packet.get('vm_job')
    if not isinstance(vm_job, dict):
        return None
    return vm_job.get('product_transport')


def is_transport_request(packet):
    """Select the adapter only for the dedicated recipe and fixed marker."""
    marker = _transport_marker(packet)
    vm_job = packet.get('vm_job') if isinstance(packet, dict) else None
    return (
        isinstance(vm_job, dict)
        and vm_job.get('recipe') == TRANSFER_RECIPE
        and isinstance(marker, dict)
        and marker.get('kind') == TRANSPORT_KIND
    )


def _validated_pin(packet):
    vm_job = packet['vm_job']
    pin = vm_job.get('pinned_inputs')
    if not isinstance(pin, list) or len(pin) != 1:
        raise ProductTransportError('WINDOWS_PRODUCT_SINGLE_PIN_REQUIRED')
    pin = pin[0]
    if not isinstance(pin, dict) or set(pin) != {'name', 'path', 'sha256'}:
        raise ProductTransportError('WINDOWS_PRODUCT_PIN_SHAPE')
    name, raw, digest = pin.get('name'), pin.get('path'), pin.get('sha256')
    if name != APPROVED_PRODUCT_NAME:
        raise ProductTransportError('WINDOWS_PRODUCT_IDENTITY_MISMATCH')
    parts = raw.split('/') if isinstance(raw, str) else ()
    if not parts or any(not COMPONENT.fullmatch(part) for part in parts):
        raise ProductTransportError('WINDOWS_PRODUCT_PIN_PATH_INVALID')
    if raw.rsplit('/', 1)[-1] != APPROVED_PRODUCT_NAME:
        raise ProductTransportError('WINDOWS_PRODUCT_PIN_PATH_MISMATCH')
    if digest != APPROVED_PRODUCT_SHA256:
        raise ProductTransportError('WINDOWS_PRODUCT_SHA256_MISMATCH')
    return pin


def _internal_artifact_manifest():
    return {
        'recipe': {'id': 'windows-electron-arm64'},
        'artifact': {
            'format': 'zip',
            'name': APPROVED_PRODUCT_NAME,
            'size': APPROVED_PRODUCT_BYTES,
            'sha256': APPROVED_PRODUCT_SHA256,
            'executable_member': APPROVED_EXECUTABLE,
        },
    }


def validate_transport_packet(
    packet,
    *,
    expected_uuid,
    expected_env,
    now=None,
    require_fresh=True,
):
    marker = _transport_marker(packet)
    if marker != {'kind': TRANSPORT_KIND, 'schema_version': TRANSPORT_SCHEMA}:
        raise ProductTransportError('WINDOWS_PRODUCT_TRANSPORT_MARKER_MISMATCH')
    if not isinstance(packet, dict):
        raise ProductTransportError('INVALID_WINDOWS_PRODUCT_PACKET')
    vm_job = packet.get('vm_job')
    if not isinstance(vm_job, dict):
        raise ProductTransportError('PRODUCT_VM_JOB_REQUIRED')
    if set(vm_job) != {
        'protocol', 'recipe', 'expires_at', 'outputs', 'product_transport', 'pinned_inputs',
    }:
        raise ProductTransportError('WINDOWS_PRODUCT_VM_JOB_SHAPE')
    if vm_job.get('recipe') != TRANSFER_RECIPE:
        raise ProductTransportError('WINDOWS_PRODUCT_RECIPE_MISMATCH')
    if vm_job.get('protocol') != 'devroom-vm-job-v1':
        raise ProductTransportError('PRODUCT_PROTOCOL_MISMATCH')
    if packet.get('role') != 'qa' or packet.get('provider') != 'deepseek':
        raise ProductTransportError('PRODUCT_CALLER_ROLE_NOT_ELIGIBLE')
    if expected_uuid != WINDOWS_UUID or expected_env != WINDOWS_ENV:
        raise ProductTransportError('WINDOWS_PRODUCT_RUNNER_MISMATCH')
    if packet.get('lab', {}).get('runner') != WINDOWS_UUID:
        raise ProductTransportError('WINDOWS_PRODUCT_RUNNER_MISMATCH')
    if vm_job.get('outputs') != [SUMMARY_NAME]:
        raise ProductTransportError('WINDOWS_PRODUCT_OUTPUT_MISMATCH')
    _validated_pin(packet)
    expires_at = vm_job.get('expires_at')
    if not isinstance(expires_at, str):
        raise ProductTransportError('INVALID_PRODUCT_EXPIRY')
    try:
        expiry = datetime.fromisoformat(expires_at.replace('Z', '+00:00'))
    except ValueError as error:
        raise ProductTransportError('INVALID_PRODUCT_EXPIRY') from error
    if expiry.tzinfo is None:
        raise ProductTransportError('INVALID_PRODUCT_EXPIRY')
    if require_fresh:
        current = now or datetime.now(timezone.utc)
        if expiry <= current:
            raise ProductTransportError('WINDOWS_PRODUCT_EXPIRED')
    return _internal_artifact_manifest()


def chunk_plan(total_bytes, *, chunk_bytes=CHUNK_BYTES):
    if type(total_bytes) is not int or total_bytes < 0:
        raise ProductTransportError('INVALID_PRODUCT_TOTAL_BYTES')
    if type(chunk_bytes) is not int or not 4096 <= chunk_bytes <= MAX_CHUNK_BYTES:
        raise ProductTransportError('INVALID_PRODUCT_CHUNK_BYTES')
    chunks = []
    offset = 0
    while offset < total_bytes:
        size = min(chunk_bytes, total_bytes - offset)
        chunks.append(Chunk(len(chunks), offset, size))
        offset += size
    return tuple(chunks)


def _atomic_json(path, value, *, exclusive=False):
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = path.parent / f'.{path.name}-{secrets.token_hex(8)}.tmp'
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        payload = (_canonical(value) + b'\n')
        with os.fdopen(fd, 'wb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        if exclusive:
            os.link(temporary, path, follow_symlinks=False)
        else:
            os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _open_relative_regular(root, parts):
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for component in parts[:-1]:
            child = os.open(
                component,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=directory,
            )
            os.close(directory)
            directory = child
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode):
            os.close(fd)
            raise ProductTransportError('WINDOWS_PRODUCT_INPUT_NOT_REGULAR')
        return fd, metadata
    finally:
        os.close(directory)


def snapshot_product_input(task_dir, private, packet, *, chunk_bytes=HOST_COPY_CHUNK_BYTES):
    """Stream the exact approved input into private state without a 32 MiB cap."""
    if type(chunk_bytes) is not int or not 4096 <= chunk_bytes <= HOST_COPY_CHUNK_BYTES:
        raise ProductTransportError('INVALID_PRODUCT_SNAPSHOT_CHUNK')
    pin = _validated_pin(packet)
    expected_bytes = APPROVED_PRODUCT_BYTES
    expected_sha256 = APPROVED_PRODUCT_SHA256
    source, metadata = _open_relative_regular(task_dir, tuple(pin['path'].split('/')))
    destination = Path(private) / ('input-' + APPROVED_PRODUCT_NAME)
    temporary = Path(private) / ('.' + destination.name + '-' + secrets.token_hex(8) + '.tmp')
    output_fd = None
    try:
        if metadata.st_size != expected_bytes:
            raise ProductTransportError('WINDOWS_PRODUCT_SOURCE_SIZE_MISMATCH')
        output_fd = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
        )
        digest = hashlib.sha256()
        observed = 0
        while True:
            chunk = os.read(source, chunk_bytes)
            if not chunk:
                break
            observed += len(chunk)
            if observed > expected_bytes:
                raise ProductTransportError('WINDOWS_PRODUCT_SOURCE_SIZE_MISMATCH')
            digest.update(chunk)
            view = memoryview(chunk)
            while view:
                written = os.write(output_fd, view)
                view = view[written:]
        os.fsync(output_fd)
        after = os.fstat(source)
        if (observed != expected_bytes or digest.hexdigest() != expected_sha256
                or after.st_size != metadata.st_size
                or after.st_mtime_ns != metadata.st_mtime_ns):
            raise ProductTransportError('WINDOWS_PRODUCT_SOURCE_CHANGED_OR_MISMATCH')
        os.close(output_fd)
        output_fd = None
        os.link(temporary, destination, follow_symlinks=False)
        directory = os.open(private, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if output_fd is not None:
            os.close(output_fd)
        os.close(source)
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
    return {APPROVED_PRODUCT_NAME: destination}


class TransportJournal:
    """Host-side cursor. The Guest cursor remains authoritative on reconnect."""

    def __init__(self, private, identity):
        self.path = Path(private) / JOURNAL_NAME
        self.identity = identity

    def _load_default(self):
        return {
            'schema_version': 1,
            'job_id': self.identity['job_id'],
            'workspace': self.identity['workspace'],
            'bytes': self.identity['bytes'],
            'sha256': self.identity['sha256'],
            'chunk_bytes': self.identity['chunk_bytes'],
            'cursor': 0,
            'status': 'PREPARED',
            'reconnects': [],
        }

    def load(self):
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return None
        try:
            with os.fdopen(fd, 'rb') as stream:
                metadata = os.fstat(stream.fileno())
                if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_GUEST_JSON:
                    raise ProductTransportError('UNSAFE_TRANSPORT_JOURNAL')
                value = json.load(stream)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ProductTransportError('INVALID_TRANSPORT_JOURNAL') from error
        self._validate(value)
        return value

    def _validate(self, state):
        if not isinstance(state, dict):
            raise ProductTransportError('INVALID_TRANSPORT_JOURNAL')
        for key in ('job_id', 'workspace', 'bytes', 'sha256', 'chunk_bytes'):
            if state.get(key) != self.identity.get(key):
                raise ProductTransportError('TRANSPORT_JOURNAL_IDENTITY_MISMATCH')
        if not isinstance(state.get('reconnects'), list):
            raise ProductTransportError('INVALID_TRANSPORT_JOURNAL')
        if type(state['cursor']) is not int or not 0 <= state['cursor'] <= state['bytes']:
            raise ProductTransportError('INVALID_TRANSPORT_CURSOR')

    def initialize(self):
        state = self.load()
        if state is None:
            state = self._load_default()
            try:
                _atomic_json(self.path, state, exclusive=True)
            except FileExistsError:
                state = self.load()
        return state

    def record_cursor(self, cursor, *, reconciled=False):
        state = self.load()
        if state is None:
            raise ProductTransportError('TRANSPORT_JOURNAL_NOT_INITIALIZED')
        if type(cursor) is not int or not state['cursor'] <= cursor <= state['bytes']:
            raise ProductTransportError('TRANSPORT_CURSOR_MISMATCH')
        state['cursor'] = cursor
        state['status'] = 'READY' if cursor == state['bytes'] else 'TRANSFERRING'
        if reconciled:
            state['reconciled_cursor'] = cursor
        _atomic_json(self.path, state)
        return state

    def record_reconnect(self, cursor, wrapper_instance):
        state = self.load()
        if state is None or state.get('cursor') != cursor:
            raise ProductTransportError('TRANSPORT_RECONNECT_CURSOR_MISMATCH')
        state['reconnects'].append({
            'at_cursor': cursor,
            'wrapper_instance': wrapper_instance,
        })
        _atomic_json(self.path, state)
        return state

    def record_final(self, receipt):
        state = self.load()
        if state is None or state.get('cursor') != state.get('bytes'):
            raise ProductTransportError('TRANSPORT_NOT_COMPLETE')
        state['status'] = 'COMPLETED'
        state['receipt'] = receipt
        _atomic_json(self.path, state)
        return state


STATUS_SCRIPT = r'''
$ErrorActionPreference='Stop'
$workspace=__WORKSPACE__
$jobId=__JOB_ID__
$expectedBytes=__BYTES__
$expectedSha=__SHA__
$chunkBytes=__CHUNK_BYTES__
$statePath=Join-Path $workspace 'transport-state.json'
$partPath=Join-Path $workspace 'product.zip.part'
$markerPath=Join-Path $workspace '.pdx-owner'
if(!(Test-Path -LiteralPath $workspace)){$ErrorActionPreference='Continue'; [Console]::WriteLine('{"status":"MISSING"}'); exit 3}
if(!(Test-Path -LiteralPath $markerPath) -or [IO.File]::ReadAllText($markerPath) -ne $jobId){exit 31}
if(!(Test-Path -LiteralPath $statePath)){exit 32}
$s=Get-Content -Raw -LiteralPath $statePath | ConvertFrom-Json
if($s.job_id -ne $jobId -or [long]$s.bytes -ne $expectedBytes -or $s.sha256 -ne $expectedSha){exit 33}
$partLength=0
if(Test-Path -LiteralPath $partPath){$partLength=(Get-Item -LiteralPath $partPath).Length}
$cursor=[long]$s.cursor
if($partLength -lt $cursor){exit 41}
if($partLength -gt $cursor){
  $index=[math]::Floor($cursor / $chunkBytes)
  $chunkPath=Join-Path $workspace ('chunk-{0:D6}.part' -f $index)
  if(!(Test-Path -LiteralPath $chunkPath)){exit 42}
  $chunkLength=(Get-Item -LiteralPath $chunkPath).Length
  if($chunkLength -le 0 -or $chunkLength -gt 4194304 -or $chunkLength -ne ($partLength-$cursor)){exit 43}
  $actual=(Get-FileHash -Algorithm SHA256 -LiteralPath $chunkPath).Hash.ToLowerInvariant()
  $part=[IO.File]::Open($partPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
  try{
    $part.Seek($cursor,[IO.SeekOrigin]::Begin)|Out-Null
    $buf=New-Object byte[] $chunkLength
    $read=0
    while($read -lt $chunkLength){
      $count=$part.Read($buf,$read,$chunkLength-$read)
      if($count -le 0){exit 44}
      $read += $count
    }
  }finally{$part.Dispose()}
  $sha=[Security.Cryptography.SHA256]::Create()
  try{$tail=[BitConverter]::ToString($sha.ComputeHash($buf)).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
  if($tail -ne $actual){exit 45}
  $cursor=$partLength
  $s.cursor=$cursor
  $tmp=$statePath+'.tmp'
  $json=$s | ConvertTo-Json -Compress
  [IO.File]::WriteAllText($tmp,$json)
  Move-Item -LiteralPath $tmp -Destination $statePath -Force
}
[pscustomobject]@{status='OK';cursor=$cursor;part_bytes=$partLength;job_id=$jobId} | ConvertTo-Json -Compress
'''


COMMIT_SCRIPT = r'''
$ErrorActionPreference='Stop'
$workspace=__WORKSPACE__
$jobId=__JOB_ID__
$index=__INDEX__
$offset=__OFFSET__
$expectedBytes=__SIZE__
$expectedSha=__SHA__
$chunkPath=Join-Path $workspace ('chunk-{0:D6}.part' -f $index)
$statePath=Join-Path $workspace 'transport-state.json'
$partPath=Join-Path $workspace 'product.zip.part'
$markerPath=Join-Path $workspace '.pdx-owner'
if(!(Test-Path -LiteralPath $markerPath) -or [IO.File]::ReadAllText($markerPath) -ne $jobId){exit 31}
if(!(Test-Path -LiteralPath $chunkPath)){exit 32}
$item=Get-Item -LiteralPath $chunkPath
if($item.Length -ne $expectedBytes){exit 33}
$actual=(Get-FileHash -Algorithm SHA256 -LiteralPath $chunkPath).Hash.ToLowerInvariant()
if($actual -ne $expectedSha){exit 34}
$s=Get-Content -Raw -LiteralPath $statePath | ConvertFrom-Json
if($s.job_id -ne $jobId){exit 35}
if([long]$s.cursor -eq ($offset+$expectedBytes)){
  Remove-Item -LiteralPath $chunkPath -Force
  [pscustomobject]@{status='COMMITTED';cursor=[long]$s.cursor;job_id=$jobId} | ConvertTo-Json -Compress
  exit 0
}
if([long]$s.cursor -ne $offset){exit 36}
$part=[IO.File]::Open($partPath,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
$chunkStream=[IO.File]::OpenRead($chunkPath)
try{$part.Seek($offset,[IO.SeekOrigin]::Begin)|Out-Null; $chunkStream.CopyTo($part); $part.Flush($true); $length=$part.Length}finally{$chunkStream.Dispose();$part.Dispose()}
if($length -ne ($offset+$expectedBytes)){exit 37}
$s.cursor=$offset+$expectedBytes
$tmp=$statePath+'.tmp'
[IO.File]::WriteAllText($tmp,($s | ConvertTo-Json -Compress))
Move-Item -LiteralPath $tmp -Destination $statePath -Force
Remove-Item -LiteralPath $chunkPath -Force
[pscustomobject]@{status='COMMITTED';cursor=[long]$s.cursor;job_id=$jobId} | ConvertTo-Json -Compress
'''


INITIALIZE_SCRIPT = r'''
$ErrorActionPreference='Stop'
$workspace=__WORKSPACE__
$jobId=__JOB_ID__
$expectedBytes=__BYTES__
$expectedSha=__SHA__
$markerPath=Join-Path $workspace '.pdx-owner'
$statePath=Join-Path $workspace 'transport-state.json'
$partPath=Join-Path $workspace 'product.zip.part'
if(!(Test-Path -LiteralPath $markerPath) -or [IO.File]::ReadAllText($markerPath) -ne $jobId){exit 31}
if(Test-Path -LiteralPath $statePath){
  $s=Get-Content -Raw -LiteralPath $statePath | ConvertFrom-Json
  if($s.job_id -ne $jobId -or [long]$s.bytes -ne $expectedBytes -or $s.sha256 -ne $expectedSha){exit 32}
}else{
  if(Test-Path -LiteralPath $partPath){exit 33}
  [pscustomobject]@{job_id=$jobId;bytes=$expectedBytes;sha256=$expectedSha;cursor=0;status='TRANSFERRING'} | ConvertTo-Json -Compress | Set-Content -LiteralPath $statePath -NoNewline
}
[pscustomobject]@{status='INITIALIZED';job_id=$jobId} | ConvertTo-Json -Compress
'''


FINALIZE_SCRIPT = r'''
$ErrorActionPreference='Stop'
$workspace=__WORKSPACE__
$jobId=__JOB_ID__
$expectedBytes=__BYTES__
$expectedSha=__SHA__
$statePath=Join-Path $workspace 'transport-state.json'
$partPath=Join-Path $workspace 'product.zip.part'
$s=Get-Content -Raw -LiteralPath $statePath | ConvertFrom-Json
if($s.job_id -ne $jobId -or [long]$s.cursor -ne $expectedBytes){exit 51}
if(!(Test-Path -LiteralPath $partPath)){exit 52}
if((Get-Item -LiteralPath $partPath).Length -ne $expectedBytes){exit 53}
$actual=(Get-FileHash -Algorithm SHA256 -LiteralPath $partPath).Hash.ToLowerInvariant()
if($actual -ne $expectedSha){exit 54}
[pscustomobject]@{status='READY';cursor=$expectedBytes;bytes=$expectedBytes;sha256=$actual;job_id=$jobId} | ConvertTo-Json -Compress
'''


PROCESS_SCAN_SCRIPT = r'''
$ErrorActionPreference='Stop'
$workspace=__WORKSPACE__
$markerPath=Join-Path $workspace '.pdx-owner'
$jobId=__JOB_ID__
if(Test-Path -LiteralPath $workspace){
  if(!(Test-Path -LiteralPath $markerPath) -or [IO.File]::ReadAllText($markerPath) -ne $jobId){exit 61}
  $prefix=$workspace+'\'
  $live=@(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase) })
  if($live.Count -ne 0){exit 62}
}
if(Get-ScheduledTask -TaskName $jobId -ErrorAction SilentlyContinue){exit 63}
[Console]::WriteLine('PROCESS_CLEAN')
'''


def _powershell_template(template, replacements):
    body = template
    for name, value in replacements.items():
        body = body.replace(name, value)
    return body


class WindowsQgaBridge(WindowsJob):
    """Fixed QGA calls; the Worker packet cannot provide a command or argv."""

    def __init__(self, context, *, reconnect_instance=1):
        super().__init__(context)
        scope = {
            'task_id': self.packet['task_id'],
            'project_id': self.packet['project_id'],
            'attempt': self.packet['attempt'],
            'recipe': self.packet['vm_job']['recipe'],
            'packet_sha256': context.get('packet_sha256'),
        }
        self.job_id = 'pdx-product-' + hashlib.sha256(_canonical(scope)).hexdigest()[:32]
        self.name = self.job_id
        self.path = 'C:\\Users\\Public\\Documents\\PDX-WP-' + self.job_id[-24:].upper()
        self.nonce = self.job_id
        self.reconnect_instance = reconnect_instance
        self.deadline = time.monotonic() + 1800

    @property
    def workspace_path(self):
        return self.path

    @property
    def ownership_marker(self):
        return self.nonce

    def _script(self, template, replacements):
        escaped = {
            '__WORKSPACE__': "'" + self.path + "'",
            '__JOB_ID__': "'" + self.job_id + "'",
        }
        escaped.update(replacements)
        return _powershell_template(template, escaped)

    def _json_call(self, label, body, *, timeout=30):
        result = self.ps(label, body, timeout=timeout)
        if result.returncode != 0:
            raise TransportAmbiguous(label.upper().replace('-', '_') + '_UNKNOWN')
        if len(result.stdout) > MAX_GUEST_JSON:
            raise ProductTransportError('WINDOWS_PRODUCT_GUEST_OUTPUT_TOO_LARGE')
        try:
            value = json.loads(result.stdout)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ProductTransportError('WINDOWS_PRODUCT_GUEST_JSON_INVALID') from error
        if not isinstance(value, dict) or value.get('job_id') not in {None, self.job_id}:
            raise ProductTransportError('WINDOWS_PRODUCT_JOB_ID_MISMATCH')
        return value

    def create_workspace(self):
        super().workspace(False)

    def initialize(self, expected_bytes, expected_sha256):
        return self._json_call(
            'windows-product-initialize',
            self._script(INITIALIZE_SCRIPT, {
                '__BYTES__': str(expected_bytes),
                '__SHA__': "'" + expected_sha256 + "'",
            }),
        )

    def upload(self, chunk, payload):
        remote = self.path + '\\chunk-%06d.part' % chunk.index
        return self.run(
            'file', 'push', '--hide', self.uuid, remote,
            data=payload,
            timeout=self.remaining(30),
        )

    def commit(self, chunk, payload):
        digest = hashlib.sha256(payload).hexdigest()
        return self._json_call(
            'windows-product-commit-%06d' % chunk.index,
            self._script(COMMIT_SCRIPT, {
                '__INDEX__': str(chunk.index),
                '__OFFSET__': str(chunk.offset),
                '__SIZE__': str(chunk.size),
                '__SHA__': "'" + digest + "'",
            }),
            timeout=35,
        )

    def reconcile(self, expected_bytes, expected_sha256):
        if type(CHUNK_BYTES) is not int or not 4096 <= CHUNK_BYTES <= MAX_CHUNK_BYTES:
            raise ProductTransportError('INVALID_PRODUCT_CHUNK_BYTES')
        return self._json_call(
            'windows-product-reconcile',
            self._script(STATUS_SCRIPT, {
                '__BYTES__': str(expected_bytes),
                '__SHA__': "'" + expected_sha256 + "'",
                '__CHUNK_BYTES__': str(CHUNK_BYTES),
            }),
            timeout=30,
        )

    def finalize(self, expected_bytes, expected_sha256):
        return self._json_call(
            'windows-product-finalize',
            self._script(FINALIZE_SCRIPT, {
                '__BYTES__': str(expected_bytes),
                '__SHA__': "'" + expected_sha256 + "'",
            }),
            timeout=90,
        )

    def cleanup_transport(self):
        scan = self.ps(
            'windows-product-process-scan',
            self._script(PROCESS_SCAN_SCRIPT, {}),
            timeout=25,
        )
        if scan.returncode != 0 or scan.stdout.strip() != b'PROCESS_CLEAN':
            return 'PENDING'
        return super().cleanup()


OBSERVER_FIXTURE_SOURCE = r'''
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Text;
using System.Web.Script.Serialization;
using System.Windows.Forms;

internal static class SyntheticSession1Fixture
{
    private const string Component = "windows-session1-synthetic-fixture-v1";
    private const string IdentityName = "fixture-identity.json";

    private static void WriteIdentity(
        string path,
        int pid,
        string creation,
        string executable,
        string title)
    {
        Dictionary<string, object> identity = new Dictionary<string, object>
        {
            { "schema_version", 1 },
            { "component", Component },
            { "pid", pid },
            { "process_creation_time", creation },
            { "guest_executable", executable },
            { "window_title", title }
        };
        JavaScriptSerializer serializer = new JavaScriptSerializer();
        string temporary = path + ".tmp";
        File.WriteAllText(
            temporary,
            serializer.Serialize(identity),
            new UTF8Encoding(false));
        if (File.Exists(path))
        {
            File.Delete(path);
        }
        File.Move(temporary, path);
    }

    [STAThread]
    private static int Main()
    {
        string root = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
        string identityPath = Path.Combine(root, IdentityName);
        string title = "PDX Session 1 Synthetic Observer " + Path.GetFileName(root);
        using (Process current = Process.GetCurrentProcess())
        using (Form form = new Form())
        {
            form.Text = title;
            form.StartPosition = FormStartPosition.CenterScreen;
            form.Width = 360;
            form.Height = 220;
            form.ShowInTaskbar = true;
            form.FormBorderStyle = FormBorderStyle.FixedSingle;
            form.MaximizeBox = false;
            form.MinimizeBox = false;
            form.Controls.Add(new Label
            {
                AutoSize = false,
                Dock = DockStyle.Fill,
                TextAlign = System.Drawing.ContentAlignment.MiddleCenter,
                Text = "PDX synthetic observer fixture"
            });
            form.Shown += delegate
            {
                WriteIdentity(
                    identityPath,
                    current.Id,
                    current.StartTime.ToUniversalTime().ToString(
                        "o",
                        CultureInfo.InvariantCulture),
                    Path.GetFullPath(current.MainModule.FileName),
                    title);
            };
            Application.Run(form);
        }
        return 0;
    }
}
'''


OBSERVER_SOURCE = r'''
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;
using System.Windows.Automation;

internal static class Session1PassiveObserver
{
    private const string Component = "windows-session1-uia-observer-v1";
    private const string RequestName = "observer-request.json";
    private const string ResultName = "observer-result.json";
    private const int TimeoutMilliseconds = 20000;
    private const int MaximumRequestBytes = 16384;
    private const int MaximumVisibleWindows = 16;

    private delegate bool EnumWindowsProc(IntPtr window, IntPtr parameter);

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowsProc callback, IntPtr parameter);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);

    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr window);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowTextLength(IntPtr window);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowText(
        IntPtr window,
        StringBuilder text,
        int maximumCount);

    private static Dictionary<string, object> DefaultResult()
    {
        return new Dictionary<string, object>
        {
            { "schema_version", 1 },
            { "component", Component },
            { "status", "FAIL_CLOSED" },
            { "error", "OBSERVER_BINDING_NOT_ESTABLISHED" },
            { "observer_session_id", -1 },
            { "target_session_id", -1 },
            { "pid_match", false },
            { "path_match", false },
            { "sha256_match", false },
            { "creation_time_match", false },
            { "visible_window_count", 0 },
            { "window_handle", "0x0000000000000000" },
            { "window_same_process", false },
            { "uia_root_available", false },
            { "uia_process_match", false },
            { "timeout_ms", TimeoutMilliseconds }
        };
    }

    private static void Fail(Dictionary<string, object> result, string code)
    {
        result["status"] = "FAIL_CLOSED";
        result["error"] = code;
    }

    private static string Sha256File(string path)
    {
        using (FileStream stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            1024 * 1024,
            FileOptions.SequentialScan))
        using (SHA256 sha = SHA256.Create())
        {
            byte[] digest = sha.ComputeHash(stream);
            return BitConverter.ToString(digest).Replace("-", "").ToLowerInvariant();
        }
    }

    private static string WindowTitle(IntPtr window)
    {
        int length = GetWindowTextLength(window);
        if (length <= 0 || length > 512)
        {
            return String.Empty;
        }
        StringBuilder text = new StringBuilder(length + 1);
        return GetWindowText(window, text, text.Capacity) > 0
            ? text.ToString()
            : String.Empty;
    }

    private static int CountMatchingWindows(
        int pid,
        string expectedTitle,
        out IntPtr matching)
    {
        IntPtr found = IntPtr.Zero;
        int visibleCount = 0;
        EnumWindows(delegate(IntPtr window, IntPtr parameter)
        {
            uint owner;
            GetWindowThreadProcessId(window, out owner);
            if (owner == (uint)pid && IsWindowVisible(window))
            {
                visibleCount++;
                if (found == IntPtr.Zero
                    && String.Equals(
                        WindowTitle(window),
                        expectedTitle,
                        StringComparison.Ordinal))
                {
                    found = window;
                }
            }
            return true;
        }, IntPtr.Zero);
        matching = found;
        return visibleCount;
    }

    private static void WriteResult(string path, Dictionary<string, object> result)
    {
        JavaScriptSerializer serializer = new JavaScriptSerializer();
        string temporary = path + ".tmp";
        File.WriteAllText(
            temporary,
            serializer.Serialize(result),
            new UTF8Encoding(false));
        if (File.Exists(path))
        {
            File.Delete(path);
        }
        File.Move(temporary, path);
    }

    [STAThread]
    private static int Main()
    {
        Dictionary<string, object> result = DefaultResult();
        string root = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
        string requestPath = Path.Combine(root, RequestName);
        string resultPath = Path.Combine(root, ResultName);
        try
        {
            result["observer_session_id"] = Process.GetCurrentProcess().SessionId;
            FileInfo requestInfo = new FileInfo(requestPath);
            if (!requestInfo.Exists || requestInfo.Length <= 0
                || requestInfo.Length > MaximumRequestBytes)
            {
                Fail(result, "OBSERVER_REQUEST_INVALID");
                return 2;
            }

            JavaScriptSerializer serializer = new JavaScriptSerializer();
            Dictionary<string, object> request =
                serializer.Deserialize<Dictionary<string, object>>(
                    File.ReadAllText(requestPath, Encoding.UTF8));
            int pid = Convert.ToInt32(
                request["target_pid"],
                CultureInfo.InvariantCulture);
            string expectedPath = Convert.ToString(
                request["guest_executable"],
                CultureInfo.InvariantCulture);
            string expectedSha = Convert.ToString(
                request["executable_sha256"],
                CultureInfo.InvariantCulture);
            string expectedTitle = Convert.ToString(
                request["window_title"],
                CultureInfo.InvariantCulture);
            DateTimeOffset expectedCreation = DateTimeOffset.Parse(
                Convert.ToString(
                    request["process_creation_time"],
                    CultureInfo.InvariantCulture),
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);

            using (Process target = Process.GetProcessById(pid))
            {
                result["target_session_id"] = target.SessionId;
                result["pid_match"] = target.Id == pid;
                string actualPath = Path.GetFullPath(target.MainModule.FileName);
                string normalizedExpectedPath = Path.GetFullPath(expectedPath);
                result["path_match"] = String.Equals(
                    actualPath,
                    normalizedExpectedPath,
                    StringComparison.OrdinalIgnoreCase);
                DateTimeOffset actualCreation =
                    new DateTimeOffset(target.StartTime.ToUniversalTime());
                result["creation_time_match"] =
                    Math.Abs((actualCreation - expectedCreation).Ticks)
                    <= TimeSpan.FromMilliseconds(2).Ticks;

                if ((bool)result["path_match"])
                {
                    result["sha256_match"] = String.Equals(
                        Sha256File(actualPath),
                        expectedSha,
                        StringComparison.Ordinal);
                }
            }

            IntPtr matchingWindow;
            int visible = CountMatchingWindows(
                pid,
                expectedTitle,
                out matchingWindow);
            result["visible_window_count"] = Math.Min(
                visible,
                MaximumVisibleWindows);
            result["window_same_process"] =
                visible > 0 && matchingWindow != IntPtr.Zero;
            if (matchingWindow != IntPtr.Zero)
            {
                result["window_handle"] = String.Format(
                    CultureInfo.InvariantCulture,
                    "0x{0:X16}",
                    matchingWindow.ToInt64());
                AutomationElement uiaRoot = AutomationElement.FromHandle(
                    matchingWindow);
                result["uia_root_available"] = uiaRoot != null;
                result["uia_process_match"] =
                    uiaRoot != null && uiaRoot.Current.ProcessId == pid;
            }

            bool complete =
                (int)result["observer_session_id"] == 1
                && (int)result["target_session_id"] == 1
                && (bool)result["pid_match"]
                && (bool)result["path_match"]
                && (bool)result["sha256_match"]
                && (bool)result["creation_time_match"]
                && (int)result["visible_window_count"] > 0
                && (bool)result["window_same_process"]
                && (bool)result["uia_root_available"]
                && (bool)result["uia_process_match"];
            if (complete)
            {
                result["status"] = "PASS";
                result["error"] = null;
            }
            else
            {
                Fail(result, "OBSERVER_EXACT_BINDING_INCOMPLETE");
            }
        }
        catch
        {
            Fail(result, "OBSERVER_EXECUTION_FAILED");
        }
        finally
        {
            try
            {
                WriteResult(resultPath, result);
            }
            catch
            {
                // A missing or malformed result is fail-closed on the host.
            }
        }
        return (string)result["status"] == "PASS" ? 0 : 2;
    }
}
'''


def transfer_chunks(
    journal,
    session_factory,
    source,
    *,
    expected_bytes,
    expected_sha256,
    chunk_bytes=CHUNK_BYTES,
    reconnect_after_first=True,
):
    """Transfer with Guest-cursor reconciliation and one forced reconnect."""
    plan = chunk_plan(expected_bytes, chunk_bytes=chunk_bytes)
    journal.initialize()
    session = session_factory(1)
    if session.job_id != journal.identity['job_id']:
        raise ProductTransportError('WINDOWS_PRODUCT_JOB_ID_MISMATCH')
    state = session.reconcile(expected_bytes, expected_sha256)
    cursor = state.get('cursor')
    if type(cursor) is not int or not 0 <= cursor <= expected_bytes:
        raise ProductTransportError('WINDOWS_PRODUCT_GUEST_CURSOR_INVALID')
    if cursor and all(cursor != chunk.offset + chunk.size for chunk in plan):
        raise ProductTransportError('WINDOWS_PRODUCT_CURSOR_MISMATCH')
    if cursor > journal.load()['cursor']:
        journal.record_cursor(cursor, reconciled=True)
    with open(source, 'rb') as stream:
        for chunk in plan:
            observed_cursor = journal.load()['cursor']
            end = chunk.offset + chunk.size
            if end <= observed_cursor:
                continue
            if observed_cursor != chunk.offset:
                raise ProductTransportError('WINDOWS_PRODUCT_CURSOR_MISMATCH')
            stream.seek(chunk.offset)
            payload = stream.read(chunk.size)
            if len(payload) != chunk.size:
                raise ProductTransportError('WINDOWS_PRODUCT_SOURCE_CHANGED')
            uploaded = session.upload(chunk, payload)
            if getattr(uploaded, 'returncode', 1) != 0:
                state = session.reconcile(expected_bytes, expected_sha256)
                if state.get('cursor') == end:
                    journal.record_cursor(end, reconciled=True)
                    continue
                if state.get('cursor') != chunk.offset:
                    raise TransportAmbiguous('WINDOWS_PRODUCT_UPLOAD_CURSOR_MISMATCH')
                state = session.commit(chunk, payload)
            else:
                try:
                    state = session.commit(chunk, payload)
                except TransportAmbiguous:
                    state = session.reconcile(expected_bytes, expected_sha256)
            if state.get('cursor') != end:
                raise TransportAmbiguous('WINDOWS_PRODUCT_COMMIT_CURSOR_MISMATCH')
            journal.record_cursor(end)
            if reconnect_after_first and chunk.index == 0 and end < expected_bytes:
                fresh = session_factory(2)
                if fresh.job_id != journal.identity['job_id']:
                    raise ProductTransportError('WINDOWS_PRODUCT_RECONNECT_ID_MISMATCH')
                observed = fresh.reconcile(expected_bytes, expected_sha256)
                if observed.get('cursor') != end:
                    raise ProductTransportError('WINDOWS_PRODUCT_RECONNECT_CURSOR_MISMATCH')
                journal.record_reconnect(end, 2)
                session = fresh
    final = session.finalize(expected_bytes, expected_sha256)
    if (final.get('status') != 'READY' or final.get('bytes') != expected_bytes
            or final.get('sha256') != expected_sha256):
        raise ProductTransportError('WINDOWS_PRODUCT_CONTENT_HASH_MISMATCH')
    journal.record_final(final)
    return final


def _write_summary(private, *, identity, transfer, bridge):
    summary = {
        'schema_version': 1,
        'status': 'TRANSFER_PASS',
        'product_live': False,
        'product_started': False,
        'product_extracted': False,
        'transport': TRANSPORT_KIND,
        'job_id': bridge.job_id,
        'workspace': bridge.workspace_path,
        'reservation_id': bridge.reservation_id,
        'artifact': identity,
        'guest': transfer,
        'cleanup': 'PENDING_UNTIL_PROCESS_AND_WORKSPACE_ABSENCE',
    }
    destination = Path(private) / SUMMARY_NAME
    _atomic_json(destination, summary, exclusive=True)
    return destination


def _finalize_summary(path, cleanup):
    if path is None:
        return None
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_GUEST_JSON:
            raise ProductTransportError('UNSAFE_PRODUCT_SUMMARY')
        with os.fdopen(fd, 'rb') as stream:
            fd = None
            summary = json.load(stream)
    finally:
        if fd is not None:
            os.close(fd)
    if not isinstance(summary, dict):
        raise ProductTransportError('INVALID_PRODUCT_SUMMARY')
    summary['cleanup'] = cleanup
    if cleanup != 'PASS':
        summary['status'] = 'TRANSFER_PASS_CLEANUP_PENDING'
    _atomic_json(path, summary)
    payload = path.read_bytes()
    return {
        'bytes': len(payload),
        'sha256': hashlib.sha256(payload).hexdigest(),
    }


class WindowsSession1SyntheticObserver(WindowsJob):
    """Run one fixed benign fixture and one fixed passive UIA observer."""

    def __init__(self, context):
        super().__init__(context)
        scope = {
            'task_id': self.packet['task_id'],
            'project_id': self.packet['project_id'],
            'attempt': self.packet['attempt'],
            'recipe': self.packet['vm_job']['recipe'],
            'packet_sha256': context.get('packet_sha256'),
            'component': OBSERVER_COMPONENT,
        }
        self.observer_id = (
            'pdx-session1-' + hashlib.sha256(_canonical(scope)).hexdigest()[:32]
        )
        self.name = self.observer_id
        self.fixture_task_name = self.observer_id + '-fixture'
        self.path = (
            'C:\\Users\\Public\\Documents\\PDX-S1-'
            + self.observer_id[-24:].upper()
        )
        self.nonce = self.observer_id
        self.deadline = time.monotonic() + OBSERVER_ACTION_MAX_SECONDS
        self.fixture_source_sha256 = None
        self.fixture_sha256 = None

    def _push_fixed(self, name, payload):
        if not isinstance(payload, bytes) or not payload:
            raise ProductTransportError('WINDOWS_PRODUCT_OBSERVER_FIXED_INPUT_INVALID')
        remote = self.path + '\\' + name
        sent = self.run(
            'file',
            'push',
            '--hide',
            self.uuid,
            remote,
            data=payload,
            timeout=self.remaining(20),
        )
        self.actions.append({'case': 'observer-push-' + name, 'exit': sent.returncode})
        digest = self.exact(
            'observer-hash-' + name,
            f"(Get-FileHash -Algorithm SHA256 -LiteralPath '{remote}')."
            "Hash.ToLowerInvariant()",
            timeout=20,
        )
        expected = hashlib.sha256(payload).hexdigest()
        if sent.returncode or digest.strip().decode(errors='replace') != expected:
            raise ProductTransportError('WINDOWS_PRODUCT_OBSERVER_INPUT_MISMATCH')

    def _guest_file_sha256(self, remote, label):
        raw = self.exact(
            label,
            f"(Get-FileHash -Algorithm SHA256 -LiteralPath '{remote}')."
            "Hash.ToLowerInvariant()",
            timeout=20,
        )
        try:
            digest = raw.strip().decode('ascii')
        except UnicodeDecodeError as error:
            raise ProductTransportError(
                'WINDOWS_PRODUCT_OBSERVER_SHA256_INVALID'
            ) from error
        if not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise ProductTransportError(
                'WINDOWS_PRODUCT_OBSERVER_SHA256_INVALID'
            )
        return digest

    def create_workspace(self):
        super().workspace(True)

    def _registered_task_script(self, name, executable, seconds):
        return (
            "$u=(Get-CimInstance Win32_ComputerSystem).UserName; if(!$u){exit 44}; "
            f"if(Get-ScheduledTask -TaskName '{name}' "
            "-ErrorAction SilentlyContinue){exit 5}; "
            f"$a=New-ScheduledTaskAction -Execute '{executable}'; "
            "$p=New-ScheduledTaskPrincipal -UserId $u -LogonType Interactive "
            "-RunLevel Limited; "
            "$s=New-ScheduledTaskSettingsSet -ExecutionTimeLimit "
            f"(New-TimeSpan -Seconds {seconds}); "
            f"Register-ScheduledTask -TaskName '{name}' -Action $a "
            "-Principal $p -Settings $s | Out-Null; "
            f"Start-ScheduledTask -TaskName '{name}'"
        )

    def launch_fixture(self):
        self.exact(
            'session1-synthetic-fixture-start',
            self._registered_task_script(
                self.fixture_task_name,
                self.path + '\\' + OBSERVER_FIXTURE_EXE_NAME,
                OBSERVER_FIXTURE_TASK_SECONDS,
            ),
            timeout=25,
        )

    def launch_observer(self):
        self.exact(
            'session1-passive-observer-start',
            self._registered_task_script(
                self.name,
                self.path + '\\' + OBSERVER_OBSERVER_EXE_NAME,
                OBSERVER_TASK_SECONDS,
            ),
            timeout=25,
        )

    def _await_fixture_identity(self):
        remote = self.path + '\\' + OBSERVER_FIXTURE_IDENTITY_NAME
        body = (
            f"$p='{remote}'; if(!(Test-Path -LiteralPath $p)){{exit 3}}; "
            f"$i=Get-Item -LiteralPath $p; if($i.Length -le 0 -or "
            f"$i.Length -gt {OBSERVER_MAX_REQUEST_BYTES}){{exit 4}}; "
            "Get-Content -Raw -LiteralPath $p"
        )
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            response = self.ps(
                'session1-synthetic-fixture-identity',
                body,
                timeout=5,
            )
            if response.returncode == 0:
                if len(response.stdout) > OBSERVER_MAX_REQUEST_BYTES:
                    raise ProductTransportError(
                        'WINDOWS_PRODUCT_OBSERVER_FIXTURE_IDENTITY_TOO_LARGE'
                    )
                try:
                    value = json.loads(response.stdout)
                except (UnicodeDecodeError, json.JSONDecodeError) as error:
                    raise ProductTransportError(
                        'WINDOWS_PRODUCT_OBSERVER_FIXTURE_IDENTITY_INVALID'
                    ) from error
                return _validated_fixture_identity(
                    value,
                    expected_executable=(
                        self.path + '\\' + OBSERVER_FIXTURE_EXE_NAME
                    ),
                    expected_title=_fixture_window_title(self.path),
                )
            if response.returncode != 3:
                raise ProductTransportError(
                    'WINDOWS_PRODUCT_OBSERVER_FIXTURE_IDENTITY_UNKNOWN'
                )
            time.sleep(0.25)
        raise ProductTransportError(
            'WINDOWS_PRODUCT_OBSERVER_FIXTURE_IDENTITY_TIMEOUT'
        )

    def prepare(self, _reservation_id):
        fixture_payload = OBSERVER_FIXTURE_SOURCE.encode('utf-8')
        observer_payload = OBSERVER_SOURCE.encode('utf-8')
        self.fixture_source_sha256 = hashlib.sha256(fixture_payload).hexdigest()
        self._push_fixed(OBSERVER_FIXTURE_SOURCE_NAME, fixture_payload)
        self._push_fixed(OBSERVER_OBSERVER_SOURCE_NAME, observer_payload)
        self.build(
            [OBSERVER_FIXTURE_SOURCE_NAME],
            OBSERVER_FIXTURE_EXE_NAME,
            gui=True,
        )
        self.build(
            [OBSERVER_OBSERVER_SOURCE_NAME],
            OBSERVER_OBSERVER_EXE_NAME,
            gui=True,
        )
        self.fixture_sha256 = self._guest_file_sha256(
            self.path + '\\' + OBSERVER_FIXTURE_EXE_NAME,
            'observer-fixture-executable-hash',
        )
        self.launch_fixture()
        identity = self._await_fixture_identity()
        request = {
            'schema_version': 1,
            'component': OBSERVER_COMPONENT,
            'target_pid': identity['pid'],
            'process_creation_time': identity['process_creation_time'],
            'guest_executable': identity['guest_executable'],
            'executable_sha256': self.fixture_sha256,
            'window_title': identity['window_title'],
            'timeout_ms': OBSERVER_TIMEOUT_MS,
        }
        payload = _canonical(request) + b'\n'
        if len(payload) > OBSERVER_MAX_REQUEST_BYTES:
            raise ProductTransportError(
                'WINDOWS_PRODUCT_OBSERVER_REQUEST_TOO_LARGE'
            )
        self._push_fixed(OBSERVER_REQUEST_NAME, payload)
        return request

    def observe(self):
        self.launch_observer()
        poll_deadline = time.monotonic() + (OBSERVER_TIMEOUT_MS / 1000) + 5
        remote = self.path + '\\' + OBSERVER_RESULT_NAME
        body = (
            f"$p='{remote}'; if(!(Test-Path -LiteralPath $p)){{exit 3}}; "
            f"$i=Get-Item -LiteralPath $p; if($i.Length -le 0 -or "
            f"$i.Length -gt {OBSERVER_MAX_RESULT_BYTES}){{exit 4}}; "
            "[Console]::WriteLine('OBSERVER_RESULT_READY')"
        )
        while time.monotonic() < poll_deadline:
            response = self.ps(
                'session1-passive-observer',
                body,
                timeout=5,
            )
            if (response.returncode == 0
                    and response.stdout.strip() == b'OBSERVER_RESULT_READY'):
                guest_sha256 = self._guest_file_sha256(
                    remote,
                    'observer-result-guest-hash',
                )
                artifact = self.fetch(OBSERVER_RESULT_NAME)
                local_payload = (self.out / OBSERVER_RESULT_NAME).read_bytes()
                local_sha256 = hashlib.sha256(local_payload).hexdigest()
                if (artifact['sha256'] != guest_sha256
                        or local_sha256 != guest_sha256):
                    raise ProductTransportError(
                        'WINDOWS_PRODUCT_OBSERVER_RESULT_CHANGED'
                    )
                try:
                    local_value = json.loads(local_payload)
                except (UnicodeDecodeError, json.JSONDecodeError) as error:
                    raise ProductTransportError(
                        'WINDOWS_PRODUCT_OBSERVER_RESULT_INVALID'
                    ) from error
                return _validated_observer_result(local_value), artifact
            if response.returncode != 3:
                if response.returncode == 4:
                    raise ProductTransportError(
                        'WINDOWS_PRODUCT_OBSERVER_RESULT_SIZE_INVALID'
                    )
                raise ProductTransportError(
                    'WINDOWS_PRODUCT_OBSERVER_RESULT_UNKNOWN'
                )
            time.sleep(0.25)
        raise ProductTransportError('WINDOWS_PRODUCT_OBSERVER_TIMEOUT')

    def cleanup(self):
        marker = self.path + '\\.pdx-owner'
        fixture = self.path + '\\' + OBSERVER_FIXTURE_EXE_NAME
        observer = self.path + '\\' + OBSERVER_OBSERVER_EXE_NAME
        answer = self.ps(
            'guest-cleanup',
            f"if(!(Test-Path -LiteralPath '{self.path}'))"
            "{[Console]::WriteLine('LAB_CLEAN'); exit 0}; "
            f"if(!(Test-Path -LiteralPath '{marker}') -or "
            f"[IO.File]::ReadAllText('{marker}') -ne '{self.nonce}'){{exit 6}}; "
            f"$pairs=@(@('{self.fixture_task_name}','{fixture}'),"
            f"@('{self.name}','{observer}')); "
            "foreach($pair in $pairs){$n=$pair[0];$e=$pair[1];"
            "$t=Get-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue; "
            "if($t){if(@($t.Actions).Count -ne 1 -or "
            "$t.Actions[0].Execute -ne $e){exit 7}; "
            "if($t.State -eq 'Running'){Stop-ScheduledTask -TaskName $n}; "
            "Unregister-ScheduledTask -TaskName $n -Confirm:$false}}; "
            "if(Get-ScheduledTask -TaskName "
            f"'{self.fixture_task_name}' -ErrorAction SilentlyContinue){{exit 8}}; "
            "if(Get-ScheduledTask -TaskName "
            f"'{self.name}' -ErrorAction SilentlyContinue){{exit 8}}; "
            "$live=@(); for($i=0;$i -lt 8;$i++){"
            "$live=@(Get-CimInstance Win32_Process | Where-Object {"
            f"$_.ExecutablePath -eq '{fixture}' -or "
            f"$_.ExecutablePath -eq '{observer}'}}); "
            "if($live.Count -eq 0){break}; Start-Sleep -Milliseconds 250}; "
            "if($live.Count -ne 0){exit 9}; "
            f"Remove-Item -LiteralPath '{self.path}' -Recurse -Force; "
            f"if(Test-Path -LiteralPath '{self.path}'){{exit 10}}; "
            "[Console]::WriteLine('LAB_CLEAN')",
            timeout=30,
        )
        return (
            'PASS'
            if answer.returncode == 0 and answer.stdout.strip() == b'LAB_CLEAN'
            else 'PENDING'
        )


def _fixture_window_title(workspace):
    return 'PDX Session 1 Synthetic Observer ' + workspace.rsplit('\\', 1)[-1]


def _validated_fixture_identity(
    value,
    *,
    expected_executable,
    expected_title,
):
    keys = {
        'schema_version',
        'component',
        'pid',
        'process_creation_time',
        'guest_executable',
        'window_title',
    }
    if not isinstance(value, dict) or set(value) != keys:
        raise ProductTransportError(
            'WINDOWS_PRODUCT_OBSERVER_FIXTURE_IDENTITY_SHAPE'
        )
    if (type(value['schema_version']) is not int
            or value['schema_version'] != 1
            or value['component'] != OBSERVER_FIXTURE_COMPONENT
            or type(value['pid']) is not int
            or not 0 < value['pid'] <= 0xFFFFFFFF):
        raise ProductTransportError(
            'WINDOWS_PRODUCT_OBSERVER_FIXTURE_IDENTITY_INVALID'
        )
    creation_time = _normalized_process_creation_time(
        value['process_creation_time']
    )
    if (value['guest_executable'] != expected_executable
            or value['window_title'] != expected_title):
        raise ProductTransportError(
            'WINDOWS_PRODUCT_OBSERVER_FIXTURE_IDENTITY_MISMATCH'
        )
    return {
        'schema_version': 1,
        'component': OBSERVER_FIXTURE_COMPONENT,
        'pid': value['pid'],
        'process_creation_time': creation_time,
        'guest_executable': expected_executable,
        'window_title': expected_title,
    }


_OBSERVER_RESULT_KEYS = {
    'schema_version',
    'component',
    'status',
    'error',
    'observer_session_id',
    'target_session_id',
    'pid_match',
    'path_match',
    'sha256_match',
    'creation_time_match',
    'visible_window_count',
    'window_handle',
    'window_same_process',
    'uia_root_available',
    'uia_process_match',
    'timeout_ms',
}
_OBSERVER_BOOLEAN_KEYS = {
    'pid_match',
    'path_match',
    'sha256_match',
    'creation_time_match',
    'window_same_process',
    'uia_root_available',
    'uia_process_match',
}


def _validated_observer_result(value):
    """Accept only the bounded, content-free observer evidence shape."""
    if not isinstance(value, dict) or set(value) != _OBSERVER_RESULT_KEYS:
        raise ProductTransportError('WINDOWS_PRODUCT_OBSERVER_RESULT_SHAPE')
    if (type(value['schema_version']) is not int
            or value['schema_version'] != 1
            or value['component'] != OBSERVER_COMPONENT
            or value['status'] not in {'PASS', 'FAIL_CLOSED'}
            or type(value['observer_session_id']) is not int
            or type(value['target_session_id']) is not int
            or type(value['visible_window_count']) is not int
            or not 0 <= value['visible_window_count'] <= OBSERVER_MAX_VISIBLE_WINDOWS
            or not isinstance(value['window_handle'], str)
            or not re.fullmatch(r'0x[0-9A-F]{16}', value['window_handle'])
            or type(value['timeout_ms']) is not int
            or value['timeout_ms'] != OBSERVER_TIMEOUT_MS):
        raise ProductTransportError('WINDOWS_PRODUCT_OBSERVER_RESULT_INVALID')
    if any(type(value[key]) is not bool for key in _OBSERVER_BOOLEAN_KEYS):
        raise ProductTransportError('WINDOWS_PRODUCT_OBSERVER_RESULT_INVALID')
    error = value['error']
    if error is not None and (
        not isinstance(error, str)
        or not re.fullmatch(r'[A-Z][A-Z0-9_]{0,63}', error)
    ):
        raise ProductTransportError('WINDOWS_PRODUCT_OBSERVER_RESULT_INVALID')
    complete = (
        value['observer_session_id'] == 1
        and value['target_session_id'] == 1
        and all(value[key] for key in _OBSERVER_BOOLEAN_KEYS)
        and value['visible_window_count'] > 0
        and value['window_handle'] != '0x0000000000000000'
    )
    if value['status'] == 'PASS' and (error is not None or not complete):
        raise ProductTransportError('WINDOWS_PRODUCT_OBSERVER_RESULT_INVALID')
    if value['status'] == 'FAIL_CLOSED' and error is None:
        raise ProductTransportError('WINDOWS_PRODUCT_OBSERVER_RESULT_INVALID')
    return {key: value[key] for key in sorted(_OBSERVER_RESULT_KEYS)}


def _bounded_error_code(error, fallback):
    value = str(error)
    return (
        value
        if re.fullmatch(r'[A-Z][A-Z0-9_]{0,95}', value)
        else fallback
    )


def execute_windows_product(context, *, bridge_factory=WindowsQgaBridge):
    """Controller adapter for the exact transport packet; no product execution."""
    packet = context.get('packet', {})
    private = Path(context['attempt_dir'])
    checks = {
        'passed': False,
        'cleanup': 'PASS',
        'product_live': False,
        'product_passed': False,
        'transport_passed': False,
        'workspace_created': False,
        'actions': [],
    }
    bridge = None
    workspace_attempted = False
    summary_path = None
    try:
        marker = _transport_marker(packet)
        if not is_transport_request(packet) or marker != {
                'kind': TRANSPORT_KIND, 'schema_version': TRANSPORT_SCHEMA}:
            raise ProductTransportError('WINDOWS_PRODUCT_TRANSPORT_MARKER_MISMATCH')
        _validated_pin(packet)
        manifest = validate_transport_packet(
            packet,
            expected_uuid=context['uuid'],
            expected_env=context['lab_environment'],
        )
        reservation_id = context.get('reservation_id')
        if not isinstance(reservation_id, str) or not COMPONENT.fullmatch(reservation_id):
            raise ProductTransportError('WINDOWS_PRODUCT_RESERVATION_MISSING')
        source = context.get('inputs', {}).get(APPROVED_PRODUCT_NAME)
        if source is None:
            raise ProductTransportError('WINDOWS_PRODUCT_PRIVATE_INPUT_MISSING')
        inspected = inspect_artifact(source, manifest, chunk_size=HOST_COPY_CHUNK_BYTES)
        if (inspected.get('bytes') != APPROVED_PRODUCT_BYTES
                or inspected.get('sha256') != APPROVED_PRODUCT_SHA256):
            raise ProductTransportError('WINDOWS_PRODUCT_IDENTITY_MISMATCH')
        identity = {
            'bytes': APPROVED_PRODUCT_BYTES,
            'sha256': APPROVED_PRODUCT_SHA256,
            'chunk_bytes': CHUNK_BYTES,
            'job_id': None,
            'workspace': None,
        }

        def create_bridge(instance):
            session = bridge_factory({
                **context,
                'packet_sha256': hashlib.sha256(_canonical(packet)).hexdigest(),
            }, reconnect_instance=instance)
            session.reservation_id = reservation_id
            if instance == 1:
                identity['job_id'] = session.job_id
                identity['workspace'] = session.workspace_path
            return session

        bridge = create_bridge(1)
        identity['job_id'] = bridge.job_id
        identity['workspace'] = bridge.workspace_path
        journal = TransportJournal(private, identity)
        if not bridge.ready():
            raise ProductTransportError('GUEST_AGENT_UNAVAILABLE')
        workspace_attempted = True
        bridge.create_workspace()
        checks['workspace_created'] = True
        bridge.initialize(APPROVED_PRODUCT_BYTES, APPROVED_PRODUCT_SHA256)

        def factory(instance):
            if instance == 1:
                return bridge
            return create_bridge(instance)

        transfer = transfer_chunks(
            journal,
            factory,
            source,
            expected_bytes=APPROVED_PRODUCT_BYTES,
            expected_sha256=APPROVED_PRODUCT_SHA256,
            chunk_bytes=CHUNK_BYTES,
        )
        summary_path = _write_summary(
            private,
            identity={
                'name': APPROVED_PRODUCT_NAME,
                'bytes': APPROVED_PRODUCT_BYTES,
                'sha256': APPROVED_PRODUCT_SHA256,
            },
            transfer=transfer,
            bridge=bridge,
        )
        payload = summary_path.read_bytes()
        checks['artifacts'] = {
            SUMMARY_NAME: {
                'bytes': len(payload),
                'sha256': hashlib.sha256(payload).hexdigest(),
            }
        }
        checks['transport_passed'] = True
        checks['passed'] = True
    except (ProductError, ProductTransportError, TransportAmbiguous, OSError,
            ValueError, KeyError, TypeError, AttributeError, subprocess.TimeoutExpired) as error:
        checks['error'] = str(error) if isinstance(
            error, (ProductError, ProductTransportError)
        ) else type(error).__name__
    finally:
        if workspace_attempted and bridge is not None:
            try:
                checks['cleanup'] = bridge.cleanup_transport()
            except (OSError, ValueError, subprocess.TimeoutExpired) as error:
                checks['cleanup'] = 'PENDING'
                checks['cleanup_error'] = type(error).__name__
        if summary_path is not None:
            try:
                metadata = _finalize_summary(summary_path, checks['cleanup'])
                if metadata is not None:
                    checks['artifacts'] = {SUMMARY_NAME: metadata}
            except (OSError, ValueError, TypeError, ProductTransportError) as error:
                checks['error'] = (
                    str(error) if isinstance(error, ProductTransportError)
                    else type(error).__name__
                )
                checks['passed'] = False
        if checks['cleanup'] != 'PASS':
            checks['passed'] = False
        checks['actions'] = list(getattr(bridge, 'actions', [])) if bridge is not None else []
    return checks


def execute_windows_session1_synthetic_observer(
    context,
    *,
    observer_factory=WindowsSession1SyntheticObserver,
):
    """Run the non-product synthetic qualification route, fail closed."""
    packet = context.get('packet') if isinstance(context, dict) else None
    checks = {
        'passed': False,
        'cleanup': 'PASS',
        'product_live': False,
        'product_passed': False,
        'observer_passed': False,
        'production_eligible': False,
        'workspace_created': False,
        'actions': [],
        'artifacts': {},
        'observer_status': windows_session1_observer_status(),
    }
    observer = None
    workspace_attempted = False
    try:
        if not isinstance(context, dict):
            raise ProductTransportError('WINDOWS_PRODUCT_CONTEXT_REQUIRED')
        if not isinstance(packet, dict):
            raise ProductTransportError('INVALID_WINDOWS_PRODUCT_PACKET')
        validate_windows_session1_synthetic_packet(
            packet,
            expected_uuid=context.get('uuid'),
            expected_env=context.get('lab_environment'),
        )
        reservation_id = context.get('reservation_id')
        if (not isinstance(reservation_id, str)
                or not COMPONENT.fullmatch(reservation_id)):
            raise ProductTransportError('WINDOWS_PRODUCT_RESERVATION_MISSING')
        observer = observer_factory({
            **context,
            'packet_sha256': hashlib.sha256(_canonical(packet)).hexdigest(),
        })
        if not observer.ready():
            raise ProductTransportError('GUEST_AGENT_UNAVAILABLE')
        workspace_attempted = True
        observer.create_workspace()
        checks['workspace_created'] = True
        observer.prepare(reservation_id)
        source_sha256 = getattr(observer, 'fixture_source_sha256', None)
        executable_sha256 = getattr(observer, 'fixture_sha256', None)
        if (not isinstance(source_sha256, str)
                or not re.fullmatch(r'[0-9a-f]{64}', source_sha256)
                or not isinstance(executable_sha256, str)
                or not re.fullmatch(r'[0-9a-f]{64}', executable_sha256)):
            raise ProductTransportError(
                'WINDOWS_SESSION1_OBSERVER_DIGEST_EVIDENCE_INVALID'
            )
        checks['fixture_source_sha256'] = source_sha256
        checks['fixture_executable_sha256'] = executable_sha256
        observed, artifact = observer.observe()
        checks['observer_result'] = observed
        checks['artifacts'] = {OBSERVER_RESULT_NAME: artifact}
        checks['observer_passed'] = observed['status'] == 'PASS'
        if not checks['observer_passed']:
            checks['error'] = 'WINDOWS_SESSION1_OBSERVER_FAIL_CLOSED'
    except (
        ProductError,
        ProductTransportError,
        TransportAmbiguous,
        AdapterError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        subprocess.TimeoutExpired,
    ) as error:
        checks['error'] = _bounded_error_code(
            error,
            'WINDOWS_SESSION1_OBSERVER_FAILED',
        )
    finally:
        if workspace_attempted and observer is not None:
            try:
                checks['cleanup'] = observer.cleanup()
            except (OSError, ValueError, subprocess.TimeoutExpired) as error:
                checks['cleanup'] = 'PENDING'
                checks['cleanup_error'] = type(error).__name__
        if checks['cleanup'] != 'PASS':
            checks['observer_passed'] = False
        checks['passed'] = bool(checks['observer_passed'])
        checks['actions'] = (
            list(getattr(observer, 'actions', []))
            if observer is not None
            else []
        )
    return checks


def execute_windows_manifest_product(context):
    """Validate the shared Session 1 route and stop at the missing GUI bridge."""
    packet = context.get('packet') if isinstance(context, dict) else None
    checks = {
        'passed': False,
        'cleanup': 'PASS',
        'product_live': False,
        'product_passed': False,
        'startup_observed': False,
        'workspace_created': False,
        'actions': [],
        'recipe': (
            packet.get('vm_job', {}).get('recipe')
            if isinstance(packet, dict) and isinstance(packet.get('vm_job'), dict)
            else None
        ),
    }
    try:
        if not isinstance(context, dict):
            raise ProductError('WINDOWS_PRODUCT_CONTEXT_REQUIRED')
        recipe, _manifest = validate_product_packet(
            packet,
            expected_uuid=context.get('uuid'),
            expected_env=context.get('lab_environment'),
        )
        approved = validate_windows_startup_request(
            packet,
            context.get('startup_request'),
        )
        if (recipe.recipe_id not in
                {'windows-electron-arm64', 'windows-qt-arm64'}):
            raise ProductError('UNSUPPORTED_WINDOWS_STARTUP_RECIPE')
        reservation_id = context.get('reservation_id')
        if (not isinstance(reservation_id, str)
                or reservation_id != approved['reservation_id']):
            raise ProductError('WINDOWS_PRODUCT_RESERVATION_MISMATCH')
        checks['approved_startup'] = approved
        checks['missing_component'] = {
            'id': 'windows-session1-uia-observer-v1',
            'reason': (
                'The existing Windows guest bridge launches its pinned qa.exe '
                'and reads a scroll oracle; it cannot observe an approved '
                'existing Electron/Qt executable in interactive Session 1.'
            ),
            'required_evidence': [
                'exact-existing-executable-sha256',
                'session-1-process-start-fingerprint',
                'exact-owner-window',
                'approved-passive-uia-observation',
                'process-and-window-cleanup',
            ],
        }
        checks['error'] = 'WINDOWS_PRODUCT_SESSION1_OBSERVER_REQUIRED'
    except (ProductError, OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        checks['error'] = (
            str(error) if isinstance(error, ProductError) else type(error).__name__
        )
    return checks


execute = execute_windows_product
execute_manifest = execute_windows_manifest_product
