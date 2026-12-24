"""Fixed, read-only Guest CLI readiness adapters for admitted VM jobs."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess


WINDOWS_RECIPE = 'windows-guest-cli-readiness-v1'
UBUNTU_RECIPE = 'ubuntu-guest-cli-readiness-v1'
READINESS_RECIPES = frozenset({WINDOWS_RECIPE, UBUNTU_RECIPE})
READINESS_ARTIFACT = 'guest-cli-readiness.json'

WINDOWS_UUID = '00000002-1234-4ABC-8000-000000000002'
WINDOWS_ENV = 'utm-winlab'
UBUNTU_UUID = '00000001-1234-4ABC-8000-000000000001'
UBUNTU_ENV = 'utm-ubuntu'

MAX_GUEST_OUTPUT = 64 * 1024
MAX_ARTIFACT = 64 * 1024
SAFE_RESERVATION = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:@+\-]{0,159}\Z')
VM_JOB_KEYS = {
    'protocol',
    'recipe',
    'expires_at',
    'outputs',
    'pinned_inputs',
    'read_only',
}
WINDOWS_BINARY_NAMES = (
    'codex.exe',
    'codex.cmd',
    'powershell.exe',
    'git.exe',
    'node.exe',
    'npm.cmd',
)
WINDOWS_OUTPUT_KEYS = {
    'os_caption',
    'os_version',
    'effective_architecture',
    'disk_total_bytes',
    'disk_free_bytes',
    'binaries',
    'session1_process_count',
    'session1_explorer_count',
    'interactive_logon_count',
    'latest_interactive_logon_utc',
}
UBUNTU_PATH = (
    '/home/roomuser/.local/share/phong-dev-worker/'
    'codex-0.175.0-linux-arm64/bin/codex'
)
UBUNTU_PATH_BINARIES = ('git', 'node', 'npm')
UBUNTU_PATH_ENV = '/usr/local/bin:/usr/bin:/bin'

# This is the complete Guest program for the Windows recipe. It neither accepts
# caller input nor reads credential/configuration files.
WINDOWS_READINESS_SCRIPT = r'''
$ErrorActionPreference='Stop'
$os=Get-CimInstance -ClassName Win32_OperatingSystem
$disk=Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='C:'"
$arch=$env:PROCESSOR_ARCHITECTURE
if($env:PROCESSOR_ARCHITEW6432){$arch=$env:PROCESSOR_ARCHITEW6432}
$binaries=[ordered]@{}
foreach($name in @('codex.exe','codex.cmd','powershell.exe','git.exe','node.exe','npm.cmd')){
  $found=@(Get-Command -Name $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1)
  $binaries[$name]=[bool]($found.Count -eq 1)
}
$sessionProcesses=@(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq 1 })
$sessionExplorer=@($sessionProcesses | Where-Object { $_.ProcessName -eq 'explorer' })
$interactive=@(Get-CimInstance -ClassName Win32_LogonSession -ErrorAction SilentlyContinue | Where-Object { $_.LogonType -eq 2 })
$latest=$null
if($interactive.Count -gt 0){
  $newest=$interactive | Sort-Object StartTime -Descending | Select-Object -First 1
  if($newest.StartTime){$latest=$newest.StartTime.ToUniversalTime().ToString('o')}
}
[ordered]@{
  os_caption=[string]$os.Caption
  os_version=[string]$os.Version
  effective_architecture=[string]$arch
  disk_total_bytes=[int64]$disk.Size
  disk_free_bytes=[int64]$disk.FreeSpace
  binaries=$binaries
  session1_process_count=$sessionProcesses.Count
  session1_explorer_count=$sessionExplorer.Count
  interactive_logon_count=$interactive.Count
  latest_interactive_logon_utc=$latest
} | ConvertTo-Json -Compress -Depth 4
'''.strip()


class ReadinessError(ValueError):
    pass


def _canonical(value):
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(',', ':'),
    ).encode('utf-8')


def _expected_scope(recipe):
    if recipe == WINDOWS_RECIPE:
        return WINDOWS_UUID, WINDOWS_ENV
    if recipe == UBUNTU_RECIPE:
        return UBUNTU_UUID, UBUNTU_ENV
    raise ReadinessError('GUEST_CLI_RECIPE_MISMATCH')


def validate_packet(packet, *, recipe, expected_uuid, expected_env):
    if not isinstance(packet, dict):
        raise ReadinessError('GUEST_CLI_PACKET_INVALID')
    wanted_uuid, wanted_env = _expected_scope(recipe)
    vm_job = packet.get('vm_job')
    lab = packet.get('lab')
    if not isinstance(vm_job, dict) or not isinstance(lab, dict):
        raise ReadinessError('GUEST_CLI_PACKET_SHAPE')
    if vm_job.get('recipe') != recipe or vm_job.get('protocol') != 'devroom-vm-job-v1':
        raise ReadinessError('GUEST_CLI_RECIPE_MISMATCH')
    if set(vm_job) - VM_JOB_KEYS:
        raise ReadinessError('GUEST_CLI_VM_JOB_EXTRA_FIELD')
    if vm_job.get('read_only') is not True:
        raise ReadinessError('GUEST_CLI_READ_ONLY_OPT_IN_REQUIRED')
    pinned = vm_job.get('pinned_inputs')
    if pinned not in (None, []):
        raise ReadinessError('GUEST_CLI_PINNED_INPUTS_FORBIDDEN')
    if vm_job.get('outputs') != [READINESS_ARTIFACT]:
        raise ReadinessError('GUEST_CLI_OUTPUT_MISMATCH')
    if (packet.get('provider') != 'deepseek'
            or packet.get('role') not in {'developer', 'qa'}):
        raise ReadinessError('GUEST_CLI_ROLE_MISMATCH')
    if expected_uuid != wanted_uuid or expected_env != wanted_env:
        raise ReadinessError('GUEST_CLI_RUNNER_MISMATCH')
    if lab.get('runner') != wanted_uuid:
        raise ReadinessError('GUEST_CLI_RUNNER_MISMATCH')


def _validate_context(context, recipe):
    wanted_uuid, wanted_env = _expected_scope(recipe)
    validate_packet(
        context.get('packet'),
        recipe=recipe,
        expected_uuid=context.get('uuid'),
        expected_env=context.get('lab_environment'),
    )
    reservation_id = context.get('reservation_id')
    if not isinstance(reservation_id, str) or not SAFE_RESERVATION.fullmatch(reservation_id):
        raise ReadinessError('GUEST_CLI_RESERVATION_REQUIRED')
    if context.get('inputs') not in (None, {}):
        raise ReadinessError('GUEST_CLI_PINNED_INPUTS_FORBIDDEN')
    attempt_dir = context.get('attempt_dir')
    if not isinstance(attempt_dir, (str, os.PathLike)):
        raise ReadinessError('GUEST_CLI_ATTEMPT_DIR_REQUIRED')
    if context.get('uuid') != wanted_uuid or context.get('lab_environment') != wanted_env:
        raise ReadinessError('GUEST_CLI_RUNNER_MISMATCH')
    run = context.get('run_utm')
    if not callable(run):
        raise ReadinessError('GUEST_CLI_TRANSPORT_REQUIRED')
    return Path(attempt_dir), run


def _bounded_bytes(value, *, limit=MAX_GUEST_OUTPUT):
    if not isinstance(value, bytes):
        raise ReadinessError('GUEST_CLI_OUTPUT_INVALID')
    if len(value) > limit:
        raise ReadinessError('GUEST_CLI_OUTPUT_TOO_LARGE')
    return value


def _bounded_stdout(result):
    return _bounded_bytes(getattr(result, 'stdout', None)).decode(
        'utf-8', errors='replace'
    )


def _atomic_json(path, value):
    payload = _canonical(value) + b'\n'
    if len(payload) > MAX_ARTIFACT:
        raise ReadinessError('GUEST_CLI_ARTIFACT_TOO_LARGE')
    directory = path.parent
    temporary = directory / f'.{path.name}-{secrets.token_hex(8)}'
    fd = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
    )
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
    return payload


def _checked_at():
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace('+00:00', 'Z')
    )


def _finish(recipe, attempt_dir, checks, error=None):
    failed_checks = [
        name
        for name, passed in checks.get('passed_checks', {}).items()
        if passed is not True
    ]
    passed = error is None and not failed_checks
    readiness = {
        'schema_version': 1,
        'recipe': recipe,
        'status': 'PASS' if passed else 'FAIL',
        'checked_at_utc': _checked_at(),
        'checks': {
            key: value
            for key, value in checks.items()
            if key != 'passed_checks'
        },
        'failed_checks': failed_checks,
        'error': error,
    }
    if error is not None:
        readiness['checks'] = checks.get('partial', {})
        readiness['failed_checks'] = ['adapter']
    artifact = attempt_dir / READINESS_ARTIFACT
    payload = _atomic_json(artifact, readiness)
    digest = hashlib.sha256(payload).hexdigest()
    return {
        'passed': passed,
        'cleanup': 'PASS',
        'error': error,
        'artifact': {
            'bytes': len(payload),
            'sha256': digest,
            'path': str(artifact),
        },
        'artifacts': {
            READINESS_ARTIFACT: {
                'bytes': len(payload),
                'sha256': digest,
                'path': str(artifact),
            }
        },
    }


def _failure(error):
    return {
        'passed': False,
        'cleanup': 'PASS',
        'error': str(error),
    }


def _is_int(value):
    return type(value) is int


def _parse_windows_output(raw):
    if not isinstance(raw, str) or len(raw) > MAX_GUEST_OUTPUT:
        raise ReadinessError('WINDOWS_GUEST_JSON_SIZE_INVALID')
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as error:
        raise ReadinessError('WINDOWS_GUEST_JSON_INVALID') from error
    if not isinstance(value, dict) or set(value) != WINDOWS_OUTPUT_KEYS:
        raise ReadinessError('WINDOWS_GUEST_JSON_SHAPE_INVALID')
    binaries = value.get('binaries')
    if not isinstance(binaries, dict) or set(binaries) != set(WINDOWS_BINARY_NAMES):
        raise ReadinessError('WINDOWS_GUEST_BINARY_SHAPE_INVALID')
    if any(type(available) is not bool for available in binaries.values()):
        raise ReadinessError('WINDOWS_GUEST_BINARY_VALUE_INVALID')
    if (not isinstance(value['os_caption'], str)
            or not isinstance(value['os_version'], str)
            or not isinstance(value['effective_architecture'], str)):
        raise ReadinessError('WINDOWS_GUEST_TOPOLOGY_VALUE_INVALID')
    for key in (
        'disk_total_bytes',
        'disk_free_bytes',
        'session1_process_count',
        'session1_explorer_count',
        'interactive_logon_count',
    ):
        if not _is_int(value[key]) or value[key] < 0:
            raise ReadinessError('WINDOWS_GUEST_COUNT_INVALID')
    latest = value['latest_interactive_logon_utc']
    if latest is not None and (not isinstance(latest, str) or len(latest) > 64):
        raise ReadinessError('WINDOWS_GUEST_LOGIN_STATE_INVALID')
    return value


def _windows_checks(value):
    binaries = value['binaries']
    codex = binaries['codex.exe'] or binaries['codex.cmd']
    path_ready = (
        codex
        and binaries['powershell.exe']
        and binaries['git.exe']
        and binaries['node.exe']
        and binaries['npm.cmd']
    )
    topology_passed = (
        value['os_caption'].startswith('Microsoft Windows 11')
        and value['os_version'].startswith('10.0.')
        and value['effective_architecture'] == 'ARM64'
    )
    disk_passed = (
        value['disk_total_bytes'] > 0
        and 0 < value['disk_free_bytes'] <= value['disk_total_bytes']
    )
    session_passed = (
        value['session1_process_count'] > 0
        and value['session1_explorer_count'] > 0
        and value['interactive_logon_count'] > 0
    )
    return {
        'topology': {
            'platform': 'windows',
            'os_caption': value['os_caption'],
            'os_version': value['os_version'],
            'effective_architecture': value['effective_architecture'],
            'passed': topology_passed,
        },
        'disk': {
            'total_bytes': value['disk_total_bytes'],
            'free_bytes': value['disk_free_bytes'],
            'passed': disk_passed,
        },
        'path_binaries': {
            'available': binaries,
            'required': [
                'codex.exe-or-codex.cmd',
                'powershell.exe',
                'git.exe',
                'node.exe',
                'npm.cmd',
            ],
            'passed': bool(path_ready),
        },
        'session1': {
            'process_count': value['session1_process_count'],
            'explorer_count': value['session1_explorer_count'],
            'interactive_logon_count': value['interactive_logon_count'],
            'latest_interactive_logon_utc': value['latest_interactive_logon_utc'],
            'passed': session_passed,
        },
        'passed_checks': {
            'topology': topology_passed,
            'disk': disk_passed,
            'path_binaries': bool(path_ready),
            'session1': session_passed,
        },
    }


def execute_windows_readiness(context):
    attempt_dir = None
    try:
        attempt_dir, run = _validate_context(context, WINDOWS_RECIPE)
        result = run(
            'exec',
            '--hide',
            WINDOWS_UUID,
            '--cmd',
            'powershell.exe',
            '-NoProfile',
            '-NonInteractive',
            '-Command',
            WINDOWS_READINESS_SCRIPT,
            timeout=45,
        )
        if result.returncode != 0:
            return _finish(
                WINDOWS_RECIPE,
                attempt_dir,
                {'partial': {'action': {'exit': result.returncode}}},
                error='WINDOWS_GUEST_READINESS_COMMAND_FAILED',
            )
        parsed = _parse_windows_output(_bounded_stdout(result))
        return _finish(WINDOWS_RECIPE, attempt_dir, _windows_checks(parsed))
    except (
        OSError,
        ReadinessError,
        ValueError,
        TypeError,
        subprocess.TimeoutExpired,
    ) as error:
        if attempt_dir is not None:
            return _finish(
                WINDOWS_RECIPE,
                attempt_dir,
                {'partial': {}},
                error=str(error),
            )
        return _failure(error)


def _ubuntu_command(run, case, argv, *, timeout=20, allow_failure=False):
    result = run(
        'exec',
        '--hide',
        UBUNTU_UUID,
        '--cmd',
        *argv,
        timeout=timeout,
    )
    if result.returncode != 0 and not allow_failure:
        raise ReadinessError(case.upper().replace('-', '_') + '_FAILED')
    _bounded_stdout(result)
    return result


def _run_as_roomuser(*argv):
    return ('/usr/sbin/runuser', '-u', 'roomuser', '--', *argv)


def _parse_os_release(raw):
    if not isinstance(raw, str) or len(raw) > MAX_GUEST_OUTPUT:
        raise ReadinessError('UBUNTU_OS_RELEASE_INVALID')
    values = {}
    for line in raw.splitlines():
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, value = line.split('=', 1)
        if not re.fullmatch(r'[A-Z0-9_]+', key):
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]
        values[key] = value[:200]
    if values.get('ID') != 'ubuntu' or not values.get('VERSION_ID'):
        raise ReadinessError('UBUNTU_OS_ID_MISMATCH')
    return {
        'id': values['ID'],
        'name': values.get('NAME', ''),
        'version_id': values['VERSION_ID'],
    }


def _parse_df(raw):
    lines = [line for line in raw.splitlines() if line.strip()]
    if len(lines) < 2:
        raise ReadinessError('UBUNTU_DISK_OUTPUT_INVALID')
    fields = lines[-1].split()
    if len(fields) < 6:
        raise ReadinessError('UBUNTU_DISK_OUTPUT_INVALID')
    try:
        total, available = int(fields[1]), int(fields[3])
    except ValueError as error:
        raise ReadinessError('UBUNTU_DISK_OUTPUT_INVALID') from error
    if total <= 0 or available < 0 or available > total:
        raise ReadinessError('UBUNTU_DISK_OUTPUT_INVALID')
    return total, available


def _ubuntu_checks(uid, effective_uid, os_release, machine, disk, binaries, version):
    topology_passed = (
        os_release['id'] == 'ubuntu'
        and machine == 'aarch64'
    )
    identity_passed = (
        uid > 0
        and effective_uid == uid
    )
    path_passed = all(binaries[name] for name in UBUNTU_PATH_BINARIES)
    disk_passed = disk[0] > 0 and 0 < disk[1] <= disk[0]
    codex_passed = bool(version)
    return {
        'topology': {
            'platform': 'linux',
            'os': os_release,
            'effective_architecture': machine,
            'passed': topology_passed,
        },
        'disk': {
            'total_bytes': disk[0],
            'free_bytes': disk[1],
            'passed': disk_passed,
        },
        'path_binaries': {
            'path': UBUNTU_PATH_ENV,
            'available': binaries,
            'required': list(UBUNTU_PATH_BINARIES),
            'passed': path_passed,
        },
        'identity': {
            'user': 'roomuser',
            'uid': uid,
            'effective_uid': effective_uid,
            'non_root': uid > 0,
            'passed': identity_passed,
        },
        'codex_cli': {
            'path': UBUNTU_PATH,
            'version': version,
            'passed': codex_passed,
        },
        'passed_checks': {
            'topology': topology_passed,
            'disk': disk_passed,
            'path_binaries': path_passed,
            'identity': identity_passed,
            'codex_cli': codex_passed,
        },
    }


def execute_ubuntu_readiness(context):
    attempt_dir = None
    try:
        attempt_dir, run = _validate_context(context, UBUNTU_RECIPE)
        uid_result = _ubuntu_command(
            run,
            'check-roomuser-uid',
            ('/usr/bin/id', '-u', 'roomuser'),
        )
        uid_text = _bounded_stdout(uid_result).strip()
        if not uid_text.isdigit():
            raise ReadinessError('UBUNTU_LAB_UID_INVALID')
        uid = int(uid_text)
        if uid <= 0:
            return _finish(
                UBUNTU_RECIPE,
                attempt_dir,
                {
                    'partial': {
                        'identity': {
                            'user': 'roomuser',
                            'uid': uid,
                            'non_root': False,
                        }
                    }
                },
                error='UBUNTU_LAB_UID_NOT_NON_ROOT',
            )
        effective_uid_result = _ubuntu_command(
            run,
            'check-effective-roomuser-uid',
            _run_as_roomuser('/usr/bin/id', '-u'),
        )
        effective_uid_text = _bounded_stdout(effective_uid_result).strip()
        if not effective_uid_text.isdigit():
            raise ReadinessError('UBUNTU_EFFECTIVE_UID_INVALID')
        effective_uid = int(effective_uid_text)
        os_result = _ubuntu_command(
            run,
            'check-os-release',
            _run_as_roomuser('/usr/bin/cat', '/etc/os-release'),
        )
        os_release = _parse_os_release(_bounded_stdout(os_result))
        machine_result = _ubuntu_command(
            run,
            'check-architecture',
            _run_as_roomuser('/usr/bin/uname', '-m'),
        )
        machine = _bounded_stdout(machine_result).strip()
        disk_result = _ubuntu_command(
            run,
            'check-disk',
            _run_as_roomuser('/usr/bin/df', '-P', '-B1', '--', '/'),
        )
        disk = _parse_df(_bounded_stdout(disk_result))
        binaries = {}
        for name in UBUNTU_PATH_BINARIES:
            located = _ubuntu_command(
                run,
                'check-path-' + name,
                _run_as_roomuser(
                    '/usr/bin/env',
                    '-i',
                    'PATH=' + UBUNTU_PATH_ENV,
                    '/usr/bin/which',
                    name,
                ),
                allow_failure=True,
            )
            binaries[name] = (
                located.returncode == 0
                and bool(_bounded_stdout(located).strip())
            )
        codex_result = _ubuntu_command(
            run,
            'check-codex-version',
            _run_as_roomuser(UBUNTU_PATH, '--version'),
            timeout=30,
            allow_failure=True,
        )
        version = (
            ' '.join(_bounded_stdout(codex_result).split())[:200]
            if codex_result.returncode == 0
            else ''
        )
        return _finish(
            UBUNTU_RECIPE,
            attempt_dir,
            _ubuntu_checks(
                uid,
                effective_uid,
                os_release,
                machine,
                disk,
                binaries,
                version,
            ),
        )
    except (
        OSError,
        ReadinessError,
        ValueError,
        TypeError,
        subprocess.TimeoutExpired,
    ) as error:
        if attempt_dir is not None:
            return _finish(
                UBUNTU_RECIPE,
                attempt_dir,
                {'partial': {}},
                error=str(error),
            )
        return _failure(error)


def execute(context):
    packet = context.get('packet') if isinstance(context, dict) else None
    vm_job = packet.get('vm_job') if isinstance(packet, dict) else None
    recipe = vm_job.get('recipe') if isinstance(vm_job, dict) else None
    if recipe == WINDOWS_RECIPE:
        return execute_windows_readiness(context)
    if recipe == UBUNTU_RECIPE:
        return execute_ubuntu_readiness(context)
    return _failure(ReadinessError('GUEST_CLI_RECIPE_MISMATCH'))
