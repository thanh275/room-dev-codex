"""Fail-closed Windows Login qualification candidate.

This module is the runtime copy intended for ``scripts/devroom_vm_windows_login.py``
after BOSS review. It consumes only controller-prepared context and never owns
VM admission, VM power, credentials, or production routing.
"""
from __future__ import annotations

import base64
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import threading
import time
from types import MappingProxyType
from typing import Any, Mapping, Protocol


PROJECT_ID = "room-demo-000000000001"
LEGACY_TASK_ID = "COMPLETION-WIN-GUEST-LOGIN"
R2_TASK_ID = "COMPLETION-WIN-GUEST-LOGIN-R2"
TASK_ID = "DEMO-WIN-GUEST-LOGIN"
GROUP_TASK_ID = "DEMO-WINDOWS-GROUP-EXEC"
GROUP_REPAIR_TASK_ID = "DEMO-WINDOWS-GROUP-FIX"
GROUP_LAUNCH_TASK_ID = "DEMO-WINDOWS-GROUP-LAUNCH"
LIVE_GROUP_TASK_ID = "LEAN-WINDOWS-LIVE-GROUP"
GROUP_TASK_IDS = {
    GROUP_TASK_ID,
    GROUP_REPAIR_TASK_ID,
    GROUP_LAUNCH_TASK_ID,
    LIVE_GROUP_TASK_ID,
}
GROUP_WORKLOAD_KIND = "DEMO-WINDOWS-GROUP-EXEC"
DENIED_TASK_ID = "COMPLETION-WIN-GUEST-DEEPSEEK"
PROVIDER = "openai-login"
LOGIN_KEY_ID = "openai-login-account"
LOGIN_MODEL = "gpt-5.1-codex"
RECIPE = "windows-guest-workload-v1"
PROTOCOL = "devroom-vm-job-v1"
WINDOWS_UUID = "00000002-1234-4ABC-8000-000000000002"
WINDOWS_ENV = "utm-winlab"
LENDER_PROJECT_ID = "sample-chat-000000000003"
LENDER_TASK_ID = "SAMPLE-LAB-DESKTOP"
LENDER_GENERATION = 1
ACCOUNT = "RoomSampleUser"
DESKTOP = r"WinSta0\Default"
ALLOWED_SESSIONS = frozenset({1, 2})

JOB_ROOT = r"C:\Users\Public\Documents\PDX-WINDOWS-WORKLOAD"
CODEX_EXE = (
    r"C:\Users\RoomSampleUser\.phong-dev-room\codex\0.175.0"
    r"\codex-aarch64-pc-windows-msvc.exe"
)
CODEX_VERSION = "0.175.0"
CODEX_VERSION_OUTPUT = "codex-cli 0.175.0"
CODEX_SHA256 = "db572c5dc7f3a45e53c6db7a88eabfde4190ca8af586e03e89ad99c484c5afa2"
LOGIN_HOME = r"C:\Users\RoomSampleUser\.phong-dev-room\homes\chatgpt"
VS_ROOT = r"C:\ProgramData\ROOM-LAB-EXAMPLE\VS2026"
VCVARSALL = VS_ROOT + r"\VC\Auxiliary\Build\vcvarsall.bat"
COMPILER = (
    VS_ROOT + r"\VC\Tools\MSVC\14.52.37025\bin\Hostarm64\arm64\cl.exe"
)
COMPILER_FILE_VERSION = "19.52.37032.0"
COMPILER_BANNER_VERSION = "19.52.37032"
WINDOWS_SDK = "10.0.26100.0"

FIXTURE_INITIAL_SHA256 = (
    "9a60b7f83b0b8ac702e7424f27b8277747b1328493f79c791e45f1d1d7b0edf0"
)
FIXTURE_EXPECTED_SHA256 = (
    "dea27618636e0d67a69cd37f213ff521cf09553c90c2ca3b6ac96c677267c399"
)
PROMPT_SHA256 = "0e58d02b297e69ed6ab21ef2869eb3c0cf738cb97063e9254af6ecd139e6f220"
LEGACY_RUNNER_SHA256 = (
    "f07c2d42d3de6e7b4715461746ecc1642e3e1abc2b493662b4852a47f0069c7e"
)
R2_RUNNER_SHA256 = (
    "fa421e2fd4de791019d9b78d6378f94140bcde4d4fa8ae1f631add581e06a97f"
)
ACTOR_RUNNER_SHA256 = (
    "be5b621014e713b3aae8d8dec0ed0f7a2cb5045d97b2a9737877fff24c557880"
)
RUNNER_SHA256 = ACTOR_RUNNER_SHA256
WRAPPER_SHA256 = "a481edba37a68f380cee68403784a3fae10249db719a386163e1e7d6a75fbd64"
ORACLE_ID = "pdx-windows-c-live-v1"
ORACLE_MARKER = "PDX-WINDOWS-C-ARM64-OK"
ORACLE_PE_MACHINE = "0xAA64"

@dataclass(frozen=True)
class TaskConfig:
    attempt: int
    initial_sha256: str
    expected_sha256: str
    runner_sha256: str
    execution: str
    wrapper_sha256: str = WRAPPER_SHA256


TASK_CONFIGS = MappingProxyType(
    {
        LEGACY_TASK_ID: TaskConfig(
            attempt=1,
            initial_sha256=FIXTURE_INITIAL_SHA256,
            expected_sha256=FIXTURE_EXPECTED_SHA256,
            runner_sha256=LEGACY_RUNNER_SHA256,
            execution="SEALED_RECOVERY_ONLY",
        ),
        R2_TASK_ID: TaskConfig(
            attempt=1,
            initial_sha256=FIXTURE_INITIAL_SHA256,
            expected_sha256=FIXTURE_EXPECTED_SHA256,
            runner_sha256=R2_RUNNER_SHA256,
            execution="SEALED_HISTORICAL_RETRY_ONLY",
        ),
        TASK_ID: TaskConfig(
            attempt=1,
            initial_sha256=FIXTURE_INITIAL_SHA256,
            expected_sha256=FIXTURE_EXPECTED_SHA256,
            runner_sha256=RUNNER_SHA256,
            execution="QUALIFICATION_RETRY_ONLY",
        ),
        GROUP_TASK_ID: TaskConfig(
            attempt=1,
            initial_sha256=FIXTURE_INITIAL_SHA256,
            expected_sha256=FIXTURE_EXPECTED_SHA256,
            runner_sha256=RUNNER_SHA256,
            execution="GROUP_PARENT_ONLY",
        ),
        GROUP_REPAIR_TASK_ID: TaskConfig(
            attempt=1,
            initial_sha256=FIXTURE_INITIAL_SHA256,
            expected_sha256=FIXTURE_EXPECTED_SHA256,
            runner_sha256="f8cc06fff73ea0ad6170a683956654050f9e468afdb5c77e98448d1c96747014",
            execution="GROUP_PARENT_ONLY",
        ),
        GROUP_LAUNCH_TASK_ID: TaskConfig(
            attempt=1,
            initial_sha256=FIXTURE_INITIAL_SHA256,
            expected_sha256=FIXTURE_EXPECTED_SHA256,
            runner_sha256="1190ef3453badf18f146c517e23f657dcafbeb11fa5c03d83fb7fa4c434574c0",
            execution="GROUP_PARENT_ONLY",
            wrapper_sha256="dc13ba7483802cd743192b7a0505d29d5e1ba5083514a893f2226524ff7b4244",
        ),
        LIVE_GROUP_TASK_ID: TaskConfig(
            attempt=1,
            initial_sha256=FIXTURE_INITIAL_SHA256,
            expected_sha256=FIXTURE_EXPECTED_SHA256,
            runner_sha256="82a4caf145b02093ee7532d6821ed5363a81b232d5ae067c93aacab03d549bf8",
            execution="LIVE_GROUP_DRAFT_ONLY",
            wrapper_sha256="53a842836387e292f3c49d510a213939449849d0848159e1344e2a10fffcffa7",
        ),
    }
)
# Compatibility aliases for existing offline callers.
SOURCE_INITIAL_SHA256 = FIXTURE_INITIAL_SHA256
SOURCE_EXPECTED_SHA256 = FIXTURE_EXPECTED_SHA256
ATTEMPT = TASK_CONFIGS[TASK_ID].attempt

RUNNER_RELATIVE = "controller/run-workload.ps1"
WRAPPER_RELATIVE = "controller/scheduled-wrapper.ps1"
REQUEST_RELATIVE = "controller/request.json"
PROMPT_RELATIVE = "controller/prompt.txt"
SOURCE_RELATIVE = "work/main.c"
RECEIPT_RELATIVE = "reports/receipt.json"
ARTIFACT_RELATIVE = "work/candidate.exe"
RESULT_ARTIFACT = "windows-guest-result.json"
JOURNAL_ARTIFACT = "windows-login-journal.json"
FIXED_INPUTS = frozenset(
    {SOURCE_RELATIVE, PROMPT_RELATIVE, RUNNER_RELATIVE, WRAPPER_RELATIVE}
)
PINNED_INPUT_NAMES = {
    "login-main.c": SOURCE_RELATIVE,
    "prompt.txt": PROMPT_RELATIVE,
    "run-workload.ps1": RUNNER_RELATIVE,
    "scheduled-wrapper.ps1": WRAPPER_RELATIVE,
}
STAGE_ALLOWLIST = FIXED_INPUTS | {REQUEST_RELATIVE}
CONTEXT_KEYS = frozenset(
    {
        "packet",
        "reservation",
        "handoff",
        "boss_binding",
        "tool_recheck",
        "fixed_inputs",
        "expires_at",
        "attempt_dir",
        "qga_call",
        "file_pull",
        "admission_guard",
    }
)

SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
JOB_ID_RE = re.compile(r"pdx-win-work-[0-9a-f]{32}\Z")
SID_RE = re.compile(r"S-1-5-21-\d+-\d+-\d+-\d+\Z")
COMPONENT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
SECRET_FIELD_RE = re.compile(
    r"(?i)(?:^|_)(?:api[_-]?key|authorization|credential|password|private[_-]?key|secret|token)(?:$|_)"
)
MAX_CONTROL_BYTES = 1024 * 1024
MAX_RECEIPT_BYTES = 2 * 1024 * 1024
MAX_ARTIFACT_BYTES = 8 * 1024 * 1024


class WindowsLoginError(RuntimeError):
    def __init__(
        self,
        code: str,
        *,
        retryable: bool = False,
        cause: str | None = None,
    ) -> None:
        super().__init__(code)
        self.code = code
        self.retryable = retryable
        self.cause = cause


class QgaCall(Protocol):
    def __call__(
        self, script: str, *, data: bytes | None = None, timeout: int = 35
    ) -> Mapping[str, Any] | bytes | str:
        ...


class FilePull(Protocol):
    def __call__(self, remote_path: str, *, timeout: int = 45) -> bytes:
        ...


class AdmissionGuard(Protocol):
    def __call__(self, expected: Mapping[str, Any]) -> Mapping[str, Any] | bool:
        ...


@dataclass(frozen=True)
class ReservationBinding:
    reservation_id: str
    vm_uuid: str
    environment: str
    state: str
    expires_at: str
    key_id: str
    provider: str
    task_id: str
    project_id: str
    attempt: int
    packet_sha256: str
    lab_handoff_id: str
    resource_claims: Mapping[str, Any]

    def evidence(self) -> dict[str, Any]:
        return {
            "reservation_id": self.reservation_id,
            "vm_uuid": self.vm_uuid,
            "environment": self.environment,
            "state": self.state,
            "expires_at": self.expires_at,
            "key_id": self.key_id,
            "provider": self.provider,
            "task_id": self.task_id,
            "project_id": self.project_id,
            "attempt": self.attempt,
            "packet_sha256": self.packet_sha256,
            "lab_handoff_id": self.lab_handoff_id,
            "resource_claims": deepcopy(dict(self.resource_claims)),
        }


@dataclass(frozen=True)
class BoundJob:
    reservation: ReservationBinding
    request: Mapping[str, Any]
    job_id: str
    root: str
    session_id: int
    bind_sha256: str


DESKTOP_PROBE_SCRIPT = r"""# WINDOWS_LOGIN_DESKTOP_PROBE
$ErrorActionPreference='Stop'
function Write-Result([string]$Status,[string]$Cause,$Payload){
    $value=[ordered]@{schema_version=1;check='desktop';status=$Status;cause=$Cause}
    if($Payload){foreach($key in $Payload.Keys){$value[$key]=$Payload[$key]}}
    $value|ConvertTo-Json -Depth 5 -Compress
}
try {
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    if($identity.User.Value -ne 'S-1-5-18'){
        Write-Result 'FAIL' 'QGA_SYSTEM_REQUIRED' $null
        exit 0
    }
    try {
        $u=Get-CimInstance Win32_UserAccount -Filter "Name='RoomSampleUser' AND LocalAccount=True"
        $desktop=(Get-CimInstance Win32_ComputerSystem).UserName
        $sessions=@(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" | Where-Object {
            $_.SessionId -in @(1,2) -and
            (Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid).Sid -eq $u.SID
        })
        $cpu=@(Get-CimInstance Win32_Processor)[0]
    } catch [System.Management.Automation.CommandNotFoundException] {
        Write-Result 'FAIL' 'WINDOWS_PREFLIGHT_CIM_UNAVAILABLE' $null
        exit 0
    } catch {
        Write-Result 'FAIL' 'WINDOWS_PREFLIGHT_CIM_ERROR' $null
        exit 0
    }
    if(!$u){
        Write-Result 'PENDING' 'LAB_ACCOUNT_PENDING' $null
        exit 0
    }
    if($u.Disabled){
        Write-Result 'FAIL' 'LAB_ACCOUNT_DISABLED' $null
        exit 0
    }
    $identityPayload=[ordered]@{
        identity=[ordered]@{account=$u.Name;sid=$u.SID;session_id=$null;
            interactive=$true;desktop='WinSta0\Default'}
        architecture=$null;architecture_code=$null
    }
    if($sessions.Count -ne 1 -or $desktop -ine ($u.Domain+'\'+$u.Name)){
        Write-Result 'PENDING' 'ACTIVE_DESKTOP_PENDING' $identityPayload
        exit 0
    }
    if(!$cpu -or [int]$cpu.Architecture -ne 12){
        Write-Result 'FAIL' 'WINDOWS_NATIVE_ARM64_REQUIRED' $identityPayload
        exit 0
    }
    $payload=[ordered]@{
        identity=[ordered]@{account=$u.Name;sid=$u.SID;session_id=[int]$sessions[0].SessionId;
            interactive=$true;desktop='WinSta0\Default'}
        architecture='ARM64';architecture_code=[int]$cpu.Architecture
    }
    Write-Result 'PASS' 'EXACT_LAB_DESKTOP_OBSERVED' $payload
} catch [UnauthorizedAccessException] {
    Write-Result 'FAIL' 'WINDOWS_PREFLIGHT_ACL_ERROR' $null
} catch {
    Write-Result 'FAIL' 'WINDOWS_PREFLIGHT_DESKTOP_ERROR' $null
}
"""


TOOLCHAIN_PROBE_SCRIPT = r"""# WINDOWS_LOGIN_TOOLCHAIN_PROBE
$ErrorActionPreference='Stop'
function Write-Result([string]$Status,[string]$Cause,$Payload){
    $value=[ordered]@{schema_version=1;check='toolchain';status=$Status;cause=$Cause}
    if($Payload){foreach($key in $Payload.Keys){$value[$key]=$Payload[$key]}}
    $value|ConvertTo-Json -Depth 5 -Compress
}
function Get-Sha256([string]$Path){
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}
function Test-LabReadOnly([string]$Path,[string]$Sid){
    $descriptor=Get-Acl -LiteralPath $Path
    foreach($rule in $descriptor.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($rule.AccessControlType -eq 'Allow' -and
           ($rule.IdentityReference.Value -eq $Sid) -and
           ($rule.FileSystemRights.ToString() -match 'Write|Modify|FullControl|Delete|ChangePermissions|TakeOwnership|AppendData')){
            return $false
        }
    }
    return $true
}
$phase='ACCOUNT'
try {
    $u=Get-CimInstance Win32_UserAccount -Filter "Name='RoomSampleUser' AND LocalAccount=True"
    if(!$u){
        Write-Result 'FAIL' 'LAB_ACCOUNT_PENDING' $null
        exit 0
    }
    $phase='PATH'
    foreach($path in @('__VCVARSALL__','__COMPILER__')){
        if(!(Test-Path -LiteralPath $path -PathType Leaf)){
            Write-Result 'FAIL' 'MSVC_PATH_MISSING' $null
            exit 0
        }
        if((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint){
            Write-Result 'FAIL' 'MSVC_PATH_REPARSE' $null
            exit 0
        }
    }
    $phase='VCVARS_HASH'
    $vcvarsSha=Get-Sha256 '__VCVARSALL__'
    $phase='COMPILER_HASH'
    $compilerSha=Get-Sha256 '__COMPILER__'
    $phase='VERSION'
    $compilerFileVersion=(Get-Item -LiteralPath '__COMPILER__').VersionInfo.FileVersion
    if($compilerFileVersion -cne '__COMPILER_FILE_VERSION__'){
        Write-Result 'FAIL' 'MSVC_FILE_VERSION_MISMATCH' $null
        exit 0
    }
    $phase='ACL'
    $readOnly=(Test-LabReadOnly '__VCVARSALL__' $u.SID) -and (Test-LabReadOnly '__COMPILER__' $u.SID)
    if(!$readOnly){
        Write-Result 'FAIL' 'TOOLCHAIN_NOT_READ_ONLY' $null
        exit 0
    }
    Write-Result 'PASS' 'MSVC_PIN_VERSION_AND_ACL_VERIFIED' ([ordered]@{
        toolchain=[ordered]@{vcvarsall_sha256=$vcvarsSha;compiler_sha256=$compilerSha;
            compiler_file_version=$compilerFileVersion;msvc_files_read_only=$readOnly}
    })
} catch [System.UnauthorizedAccessException] {
    Write-Result 'FAIL' 'TOOLCHAIN_ACL_DENIED' $null
} catch [System.IO.IOException] {
    Write-Result 'FAIL' 'TOOLCHAIN_FILE_IO_ERROR' $null
} catch {
    Write-Result 'FAIL' ('WINDOWS_PREFLIGHT_TOOLCHAIN_'+$phase+'_ERROR') $null
}
"""


CREATE_SCRIPT = r"""# WINDOWS_LOGIN_CREATE
$ErrorActionPreference='Stop'
$job='__JOB__'
$root='__ROOT__'
$expectedSession=__SESSION__
$created=$false
try {
    if($job -notmatch '^pdx-win-work-[a-f0-9]{32}$'){throw 'WINDOWS_LOGIN_JOB_ID_INVALID'}
    if($root -cne ('C:\Users\Public\Documents\PDX-WINDOWS-WORKLOAD\'+$job)){throw 'WINDOWS_LOGIN_ROOT_INVALID'}
    if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'QGA_SYSTEM_REQUIRED'}
    $u=Get-CimInstance Win32_UserAccount -Filter "Name='RoomSampleUser' AND LocalAccount=True"
    $desktop=(Get-CimInstance Win32_ComputerSystem).UserName
    $sessions=@(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" | Where-Object {
        $_.SessionId -eq $expectedSession -and
        (Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid).Sid -eq $u.SID
    })
    if($sessions.Count -ne 1 -or $desktop -ine ($u.Domain+'\'+$u.Name)){throw 'EXACT_LAB_SESSION_REQUIRED'}
    if(Test-Path -LiteralPath $root){throw 'WINDOWS_LOGIN_SCRATCH_EXISTS'}
    $null=New-Item -ItemType Directory -Path $root
    $created=$true
    [IO.File]::WriteAllText((Join-Path $root '.pdx-owner'),$job,[Text.UTF8Encoding]::new($false))
    & icacls.exe $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' ('*'+$u.SID+':(OI)(CI)RX') | Out-Null
    if($LASTEXITCODE){throw 'WINDOWS_LOGIN_ROOT_ACL'}
    foreach($pair in @(@('controller','RX'),@('work','M'),@('reports','M'))){
        $name=$pair[0]
        $rights=$pair[1]
        $path=Join-Path $root $name
        $null=New-Item -ItemType Directory -Path $path
        & icacls.exe $path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' ('*'+$u.SID+':(OI)(CI)'+$rights) | Out-Null
        if($LASTEXITCODE){throw ('WINDOWS_LOGIN_'+$name.ToUpperInvariant()+'_ACL')}
        if($rights -eq 'M'){
            & icacls.exe $path /setowner ('*'+$u.SID) | Out-Null
            if($LASTEXITCODE){throw ('WINDOWS_LOGIN_'+$name.ToUpperInvariant()+'_OWNER')}
        }
    }
    [ordered]@{job_id=$job;root=$root;created=$true;session_id=$expectedSession;lab_sid=$u.SID}|ConvertTo-Json -Compress
} catch {
    if($created -and (Test-Path -LiteralPath $root) -and
       ((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0){
        Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    }
    throw
}
"""


UPLOAD_SCRIPT = r"""# WINDOWS_LOGIN_UPLOAD
$ErrorActionPreference='Stop'
$job='__JOB__'
$root='__ROOT__'
if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'QGA_SYSTEM_REQUIRED'}
if($job -notmatch '^pdx-win-work-[a-f0-9]{32}$' -or
   $root -cne ('C:\Users\Public\Documents\PDX-WINDOWS-WORKLOAD\'+$job)){throw 'WINDOWS_LOGIN_SCOPE'}
if(([IO.File]::ReadAllText((Join-Path $root '.pdx-owner'))).Trim() -cne $job){throw 'WINDOWS_LOGIN_OWNER_MARKER'}
$entry=([Console]::ReadLine()|ConvertFrom-Json)
$relative=[string]$entry.relative_path
$allowed=@('work/main.c','controller/request.json','controller/prompt.txt',
    'controller/run-workload.ps1','controller/scheduled-wrapper.ps1')
if($relative -cnotin $allowed){throw 'WINDOWS_LOGIN_UPLOAD_PATH_REJECTED'}
$path=Join-Path $root ($relative.Replace('/','\'))
$payload=[Convert]::FromBase64String([string]$entry.data)
if($payload.Length -lt 1 -or $payload.Length -gt 1048576){throw 'WINDOWS_LOGIN_UPLOAD_SIZE'}
$digest=([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($payload))).Replace('-','').ToLowerInvariant()
if($digest -cne [string]$entry.sha256){throw 'WINDOWS_LOGIN_UPLOAD_DIGEST'}
if(Test-Path -LiteralPath $path){
    $item=Get-Item -LiteralPath $path
    if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'WINDOWS_LOGIN_UPLOAD_REPARSE'}
    if($item.Length -ne $payload.Length -or
       (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $digest){
        throw 'WINDOWS_LOGIN_UPLOAD_CONFLICT'
    }
    $created=$false
} else {
    $file=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {$file.Write($payload,0,$payload.Length);$file.Flush($true)} finally {$file.Dispose()}
    $created=$true
}
[ordered]@{job_id=$job;bytes=$payload.Length;sha256=$digest;created=$created}|ConvertTo-Json -Compress
"""


DISPATCH_SCRIPT = r"""# WINDOWS_LOGIN_DISPATCH
$ErrorActionPreference='Stop'
$job='__JOB__'
$root='__ROOT__'
$expectedSession=__SESSION__
if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'QGA_SYSTEM_REQUIRED'}
if($job -notmatch '^pdx-win-work-[a-f0-9]{32}$' -or
   $root -cne ('C:\Users\Public\Documents\PDX-WINDOWS-WORKLOAD\'+$job)){throw 'WINDOWS_LOGIN_SCOPE'}
if(([IO.File]::ReadAllText((Join-Path $root '.pdx-owner'))).Trim() -cne $job){throw 'WINDOWS_LOGIN_OWNER_MARKER'}
$u=Get-CimInstance Win32_UserAccount -Filter "Name='RoomSampleUser' AND LocalAccount=True"
$desktop=(Get-CimInstance Win32_ComputerSystem).UserName
$sessions=@(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" | Where-Object {
    $_.SessionId -eq $expectedSession -and
    (Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid).Sid -eq $u.SID
})
if($sessions.Count -ne 1 -or $desktop -ine ($u.Domain+'\'+$u.Name)){throw 'EXACT_LAB_SESSION_REQUIRED'}
$controller=Join-Path $root 'controller'
$runner=Join-Path $controller 'run-workload.ps1'
$wrapper=Join-Path $controller 'scheduled-wrapper.ps1'
$requestManifest=Join-Path $controller 'request.json'
$prompt=Join-Path $controller 'prompt.txt'
$source=Join-Path $root 'work\main.c'
foreach($file in @($runner,$wrapper,$requestManifest,$prompt,$source)){
    if(!(Test-Path -LiteralPath $file -PathType Leaf)){throw 'WINDOWS_LOGIN_STAGE_MISSING'}
}
$journal=Join-Path $controller 'dispatch.json'
$taskName='PDX-'+$job
if(Test-Path -LiteralPath $journal){
    if(Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue){
        [ordered]@{dispatched=$true;created=$false;session_id=$expectedSession}|ConvertTo-Json -Compress
        exit 0
    }
    throw 'WINDOWS_LOGIN_DISPATCH_AMBIGUOUS'
}
if(Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue){throw 'WINDOWS_LOGIN_TASK_EXISTS'}
$value=[ordered]@{schema_version=1;job_id=$job;request_sha256='__REQUEST_SHA__';
    runner_sha256='__RUNNER_SHA__';wrapper_sha256='__WRAPPER_SHA__';
    session_id=$expectedSession;provider='openai-login'}
[IO.File]::WriteAllText($journal,($value|ConvertTo-Json -Compress),[Text.UTF8Encoding]::new($false))
$arguments='-NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "'+$wrapper+'" -RequestManifest "'+$requestManifest+'"'
$action=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
    -Argument $arguments -WorkingDirectory $root
$principal=New-ScheduledTaskPrincipal -UserId $desktop -LogonType Interactive -RunLevel Limited
$settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 22) `
    -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$null=Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings
Start-ScheduledTask -TaskName $taskName
[ordered]@{dispatched=$true;created=$true;session_id=$expectedSession}|ConvertTo-Json -Compress
"""


STATUS_SCRIPT = r"""# WINDOWS_LOGIN_STATUS
$ErrorActionPreference='Stop'
$job='__JOB__'
$root='__ROOT__'
if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'QGA_SYSTEM_REQUIRED'}
if($job -notmatch '^pdx-win-work-[a-f0-9]{32}$' -or
   $root -cne ('C:\Users\Public\Documents\PDX-WINDOWS-WORKLOAD\'+$job)){throw 'WINDOWS_LOGIN_SCOPE'}
$task=Get-ScheduledTask -TaskName ('PDX-'+$job) -ErrorAction Stop
$taskInfo=Get-ScheduledTaskInfo -TaskName ('PDX-'+$job) -ErrorAction Stop
$path=Join-Path $root 'reports\receipt.json'
$item=Get-Item -LiteralPath $path -ErrorAction SilentlyContinue
$ready=$false
$hash=$null
if($item){
    if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
       $item.Length -le 0 -or $item.Length -gt 2097152){throw 'WINDOWS_LOGIN_RECEIPT_INVALID'}
    $hash=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    $ready=$true
}
[ordered]@{state=[string]$task.State;has_receipt=$ready;receipt_sha256=$hash;last_task_result=[long]$taskInfo.LastTaskResult;has_run=($taskInfo.LastRunTime.Year -gt 2000)}|ConvertTo-Json -Compress
"""


CLEANUP_SCRIPT = r"""# WINDOWS_LOGIN_CLEANUP
$ErrorActionPreference='Stop'
$job='__JOB__'
$root='__ROOT__'
if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'QGA_SYSTEM_REQUIRED'}
if($job -notmatch '^pdx-win-work-[a-f0-9]{32}$' -or
   $root -cne ('C:\Users\Public\Documents\PDX-WINDOWS-WORKLOAD\'+$job)){throw 'WINDOWS_LOGIN_CLEANUP_SCOPE'}
if(!(Test-Path -LiteralPath $root)){
    [ordered]@{job_id=$job;root_absent=$true;removed=$false;
        process_absent=$true;workspace_absent=$true}|ConvertTo-Json -Compress
    exit 0
}
if(([IO.File]::ReadAllText((Join-Path $root '.pdx-owner'))).Trim() -cne $job){
    throw 'WINDOWS_LOGIN_CLEANUP_OWNER'
}
$taskName='PDX-'+$job
$task=Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
if($task -and $task.State -eq 'Running'){
    [ordered]@{job_id=$job;root_absent=$false;removed=$false;
        process_absent=$false;workspace_absent=$false}|ConvertTo-Json -Compress
    exit 0
}
$processes=@(Get-CimInstance Win32_Process | Where-Object {
    $_.CommandLine -and $_.CommandLine.IndexOf($root,[StringComparison]::OrdinalIgnoreCase) -ge 0
})
if($processes.Count -ne 0){
    [ordered]@{job_id=$job;root_absent=$false;removed=$false;
        process_absent=$false;workspace_absent=$false}|ConvertTo-Json -Compress
    exit 0
}
if($task){Unregister-ScheduledTask -TaskName $taskName -Confirm:$false}
$pending=@($root)
while($pending.Count){
    $parent=$pending[0]
    $pending=@($pending|Select-Object -Skip 1)
    foreach($item in (Get-ChildItem -LiteralPath $parent -Force)){
        if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'WINDOWS_LOGIN_CLEANUP_REPARSE'}
        if($item.PSIsContainer){$pending+=$item.FullName}
    }
}
Remove-Item -LiteralPath $root -Recurse -Force
[ordered]@{job_id=$job;root_absent=!(Test-Path -LiteralPath $root);removed=$true;
    process_absent=$true;workspace_absent=$true}|ConvertTo-Json -Compress
"""


def _canonical(value: Any) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        + "\n"
    ).encode("utf-8")


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _object(value: Any, code: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise WindowsLoginError(code)
    return value


def normalize_qga_result(value: Any) -> Mapping[str, Any]:
    if hasattr(value, "returncode") and hasattr(value, "stdout"):
        if type(getattr(value, "returncode")) is not int or value.returncode != 0:
            raise WindowsLoginError("WINDOWS_QGA_PROCESS_FAILED")
        value = value.stdout
    if isinstance(value, Mapping):
        return value
    if isinstance(value, bytes):
        try:
            value = value.decode("utf-8-sig", "strict")
        except UnicodeDecodeError as error:
            raise WindowsLoginError("WINDOWS_QGA_RESPONSE_INVALID") from error
    if not isinstance(value, str):
        raise WindowsLoginError("WINDOWS_QGA_RESPONSE_INVALID")
    try:
        return _object(json.loads(value), "WINDOWS_QGA_RESPONSE_INVALID")
    except json.JSONDecodeError as error:
        raise WindowsLoginError("WINDOWS_QGA_RESPONSE_INVALID") from error


def _typed_preflight_result(
    value: Mapping[str, Any],
    *,
    expected_check: str,
) -> tuple[str, str, dict[str, Any]]:
    if (
        value.get("schema_version") != 1
        or value.get("check") != expected_check
        or value.get("status") not in {"PASS", "PENDING", "FAIL"}
        or not isinstance(value.get("cause"), str)
        or not COMPONENT_RE.fullmatch(value["cause"])
    ):
        raise WindowsLoginError("WINDOWS_PREFLIGHT_RESPONSE_INVALID")
    payload = dict(value)
    payload.pop("schema_version", None)
    payload.pop("check", None)
    payload.pop("status", None)
    payload.pop("cause", None)
    if value["status"] != "PASS":
        raise WindowsLoginError(
            value["cause"],
            retryable=value["status"] == "PENDING",
            cause=value["cause"],
        )
    return value["status"], value["cause"], payload


def _assert_no_secret_material(value: Any) -> None:
    if value is None or isinstance(value, (str, int, float, bool)):
        return
    if isinstance(value, bytes):
        raise WindowsLoginError("WINDOWS_LOGIN_CREDENTIAL_MATERIAL_FORBIDDEN")
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str) or SECRET_FIELD_RE.search(key):
                raise WindowsLoginError("WINDOWS_LOGIN_CREDENTIAL_MATERIAL_FORBIDDEN")
            _assert_no_secret_material(item)
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _assert_no_secret_material(item)
        return
    raise WindowsLoginError("WINDOWS_LOGIN_CREDENTIAL_MATERIAL_FORBIDDEN")


def _pe_machine(payload: bytes) -> str | None:
    if len(payload) < 256 or payload[:2] != b"MZ":
        return None
    offset = int.from_bytes(payload[0x3C:0x40], "little")
    if offset < 64 or offset + 26 > len(payload) or payload[offset:offset + 4] != b"PE\0\0":
        return None
    if int.from_bytes(payload[offset + 4:offset + 6], "little") != 0xAA64:
        return None
    if int.from_bytes(payload[offset + 24:offset + 26], "little") != 0x20B:
        return None
    return "0xAA64"


def _atomic_write(directory: str | os.PathLike[str], name: str, payload: bytes) -> dict[str, Any]:
    if not COMPONENT_RE.fullmatch(name):
        raise WindowsLoginError("WINDOWS_LOGIN_OUTPUT_NAME")
    root = Path(directory)
    root.mkdir(parents=True, exist_ok=True)
    metadata = root.lstat()
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise WindowsLoginError("WINDOWS_LOGIN_OUTPUT_DIRECTORY")
    temporary = root / ("." + name + "-" + secrets.token_hex(6))
    descriptor = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
    )
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, root / name)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
    return {"bytes": len(payload), "sha256": _sha256(payload)}


def _assert_no_prebinding(value: Any) -> None:
    forbidden = {
        "request",
        "handoff_id",
        "lab_handoff_id",
        "reservation_id",
        "packet_sha256",
        "session_id",
        "verified_tools",
        "key_id",
    }
    if isinstance(value, Mapping):
        overlap = forbidden.intersection(value)
        if overlap:
            raise WindowsLoginError("WINDOWS_LOGIN_PACKET_PREBINDING_FORBIDDEN")
        for item in value.values():
            _assert_no_prebinding(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _assert_no_prebinding(item)


def _task_config(task_id: Any) -> Mapping[str, Any]:
    if not isinstance(task_id, str) or task_id not in TASK_CONFIGS:
        raise WindowsLoginError("WINDOWS_LOGIN_TASK_DENIED")
    return TASK_CONFIGS[task_id]


def is_group_packet(packet: Mapping[str, Any]) -> bool:
    vm_job = packet.get("vm_job")
    if not isinstance(vm_job, Mapping):
        return False
    workload = vm_job.get("workload")
    return (
        isinstance(workload, Mapping)
        and workload.get("kind") == GROUP_WORKLOAD_KIND
        and packet.get("task_id") in GROUP_TASK_IDS
    )


def _expected_pins(task_id: str = TASK_ID) -> dict[str, str]:
    config = _task_config(task_id)
    return {
        "login-main.c": config.initial_sha256,
        "prompt.txt": PROMPT_SHA256,
        "run-workload.ps1": config.runner_sha256,
        "scheduled-wrapper.ps1": config.wrapper_sha256,
    }


def validate_packet(packet: Mapping[str, Any]) -> None:
    vm_job = _object(packet.get("vm_job"), "WINDOWS_LOGIN_PACKET_INVALID")
    task_id = packet.get("task_id")
    config = _task_config(task_id)
    if (
        packet.get("project_id") != PROJECT_ID
        or packet.get("attempt") != config.attempt
        or packet.get("provider") != PROVIDER
        or packet.get("role") != "developer"
        or not isinstance(packet.get("project_checkpoint"), str)
        or vm_job.get("recipe") != RECIPE
        or vm_job.get("protocol") != PROTOCOL
    ):
        raise WindowsLoginError("WINDOWS_LOGIN_TASK_DENIED")
    _assert_no_prebinding(packet)
    requested = vm_job.get("outputs")
    if is_group_packet(packet):
        approved = {
            ARTIFACT_RELATIVE.split("/")[-1], RESULT_ARTIFACT,
            "W03-case-receipt.json", "W04-case-receipt.json",
            "W05-case-receipt.json", "W05-capture.png",
        }
        valid_outputs = isinstance(requested, list) and set(requested) == approved
    else:
        valid_outputs = requested in (
            [ARTIFACT_RELATIVE.split("/")[-1], RESULT_ARTIFACT],
            [RESULT_ARTIFACT, ARTIFACT_RELATIVE.split("/")[-1]],
        )
    if not valid_outputs:
        raise WindowsLoginError("WINDOWS_LOGIN_OUTPUT_SCOPE")
    try:
        expiry = datetime.fromisoformat(
            str(vm_job.get("expires_at")).replace("Z", "+00:00")
        )
    except ValueError as error:
        raise WindowsLoginError("WINDOWS_LOGIN_PACKET_EXPIRY_INVALID") from error
    if expiry.tzinfo is None or expiry <= datetime.now(timezone.utc):
        raise WindowsLoginError("WINDOWS_LOGIN_PACKET_EXPIRED")
    pins = vm_job.get("pinned_inputs")
    if not isinstance(pins, list) or len(pins) != len(PINNED_INPUT_NAMES):
        raise WindowsLoginError("WINDOWS_LOGIN_PINNED_INPUT_SET")
    expected = _expected_pins(task_id)
    seen: set[str] = set()
    for item in pins:
        if not isinstance(item, Mapping):
            raise WindowsLoginError("WINDOWS_LOGIN_PINNED_INPUT_SET")
        name = item.get("name")
        path = item.get("path")
        digest = item.get("sha256")
        if (
            name not in expected
            or name in seen
            or not isinstance(path, str)
            or not path
            or digest != expected[name]
        ):
            raise WindowsLoginError("WINDOWS_LOGIN_PINNED_INPUT_SET")
        seen.add(name)
    if seen != set(PINNED_INPUT_NAMES):
        raise WindowsLoginError("WINDOWS_LOGIN_PINNED_INPUT_SET")


def load_pinned_inputs(
    pinned: Mapping[str, Any], task_id: str = TASK_ID
) -> dict[str, bytes]:
    if set(pinned) != set(PINNED_INPUT_NAMES):
        raise WindowsLoginError("WINDOWS_LOGIN_PINNED_INPUT_SNAPSHOT")
    result: dict[str, bytes] = {}
    expected = _expected_pins(task_id)
    for name, relative in PINNED_INPUT_NAMES.items():
        path = Path(pinned[name]).resolve(strict=True)
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            raise WindowsLoginError("WINDOWS_LOGIN_PINNED_INPUT_SNAPSHOT")
        payload = path.read_bytes()
        if not 0 < len(payload) <= MAX_CONTROL_BYTES or _sha256(payload) != expected[name]:
            raise WindowsLoginError("WINDOWS_LOGIN_PINNED_INPUT_SNAPSHOT")
        result[relative] = payload
    if task_id in {GROUP_LAUNCH_TASK_ID, LIVE_GROUP_TASK_ID}:
        validate_group_runner_task(result[RUNNER_RELATIVE], task_id)
    return result


def validate_group_runner_task(payload: bytes, task_id: str) -> None:
    """Check the reviewed runner's literal provider map before the VM starts."""
    try:
        source = payload.decode("utf-8-sig")
    except UnicodeError as exc:
        raise WindowsLoginError("WINDOWS_LOGIN_RUNNER_TASK_PIN") from exc
    provider_maps = re.findall(r"(?ms)^\$script:ProviderTasks[ \t]*=[ \t]*@\{([^}]*)\}", source)
    expected = f"'{PROVIDER}' = '{task_id}'"
    if len(provider_maps) != 1 or provider_maps[0].strip() != expected:
        raise WindowsLoginError("WINDOWS_LOGIN_RUNNER_TASK_PIN")


def validate_probe(
    probe: Mapping[str, Any],
) -> tuple[int, dict[str, str]]:
    identity = _object(probe.get("identity"), "WINDOWS_LOGIN_DESKTOP_INVALID")
    toolchain = _object(probe.get("toolchain"), "WINDOWS_LOGIN_TOOLCHAIN_INVALID")
    session_id = identity.get("session_id")
    if (
        identity.get("account") != ACCOUNT
        or not isinstance(identity.get("sid"), str)
        or not SID_RE.fullmatch(identity["sid"])
        or type(session_id) is not int
        or session_id not in ALLOWED_SESSIONS
        or identity.get("interactive") is not True
        or identity.get("desktop") != DESKTOP
        or probe.get("architecture") != "ARM64"
        or probe.get("architecture_code") != 12
    ):
        raise WindowsLoginError("WINDOWS_LOGIN_DESKTOP_INVALID")
    if (
        not isinstance(toolchain.get("vcvarsall_sha256"), str)
        or not SHA256_RE.fullmatch(toolchain["vcvarsall_sha256"])
        or not isinstance(toolchain.get("compiler_sha256"), str)
        or not SHA256_RE.fullmatch(toolchain["compiler_sha256"])
        or toolchain.get("compiler_file_version") != COMPILER_FILE_VERSION
        or toolchain.get("msvc_files_read_only") is not True
    ):
        raise WindowsLoginError("WINDOWS_LOGIN_TOOLCHAIN_INVALID")
    return session_id, {
        "codex_sha256": CODEX_SHA256,
        "codex_version": CODEX_VERSION,
        "codex_version_output": CODEX_VERSION_OUTPUT,
        "vcvarsall_sha256": toolchain["vcvarsall_sha256"],
        "compiler_sha256": toolchain["compiler_sha256"],
        "compiler_file_version": COMPILER_FILE_VERSION,
        "msvc_files_read_only": True,
    }


def build_request(
    packet: Mapping[str, Any],
    reservation: ReservationBinding,
    probe: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, str]]:
    task_id = packet.get("task_id")
    config = _task_config(task_id)
    session_id, tools = validate_probe(probe)
    job_id = "pdx-win-work-" + secrets.token_hex(16)
    request = {
        "schema_version": 1,
        "kind": "windows_guest_c_live_request_v1",
        "job_id": job_id,
        "scope": {
            "project_id": PROJECT_ID,
            "task_id": task_id,
            "attempt": config.attempt,
            "reservation_id": reservation.reservation_id,
            "vm_uuid": WINDOWS_UUID,
            "packet_sha256": reservation.packet_sha256,
        },
        "worker": {"provider": PROVIDER, "model": LOGIN_MODEL},
        "profile": {
            "account": ACCOUNT,
            "session_id": session_id,
            "codex_exe": CODEX_EXE,
            "codex_sha256": CODEX_SHA256,
            "codex_version": CODEX_VERSION,
            "codex_version_output": CODEX_VERSION_OUTPUT,
            "codex_home": LOGIN_HOME,
            "profile_isolated": True,
            "sandbox": "workspace-write",
        },
        "provider_binding": {"environment_name": ""},
        "prompt": {
            "path": PROMPT_RELATIVE,
            "sha256": PROMPT_SHA256,
            "encoding": "utf-8",
            "bom": False,
        },
        "input": {
            "name": "main.c",
            "staged_relative": SOURCE_RELATIVE,
            "initial_sha256": config.initial_sha256,
            "expected_sha256": config.expected_sha256,
        },
        "output": {"name": "candidate.exe", "max_bytes": MAX_ARTIFACT_BYTES},
        "toolchain": {
            "vs_root": VS_ROOT,
            "vcvarsall": VCVARSALL,
            "vcvarsall_sha256": tools["vcvarsall_sha256"],
            "compiler": COMPILER,
            "compiler_sha256": tools["compiler_sha256"],
            "compiler_file_version": COMPILER_FILE_VERSION,
            "compiler_banner_version": COMPILER_BANNER_VERSION,
            "windows_sdk": WINDOWS_SDK,
        },
        "oracle": {
            "id": ORACLE_ID,
            "marker": ORACLE_MARKER,
            "pe_machine": ORACLE_PE_MACHINE,
        },
        "limits": {
            "model_timeout_seconds": 900,
            "compile_timeout_seconds": 180,
            "run_timeout_seconds": 30,
            "model_stdout_bytes": 4194304,
            "model_stderr_bytes": 65536,
        },
        "cleanup": [],
    }
    return request, tools


def validate_request(
    request: Mapping[str, Any], reservation_id: str, packet_sha256: str
) -> int:
    if (
        request.get("schema_version") != 1
        or request.get("kind") != "windows_guest_c_live_request_v1"
        or not isinstance(request.get("job_id"), str)
        or not JOB_ID_RE.fullmatch(request["job_id"])
    ):
        raise WindowsLoginError("WINDOWS_LOGIN_REQUEST_INVALID")
    scope = _object(request.get("scope"), "WINDOWS_LOGIN_REQUEST_INVALID")
    task_id = scope.get("task_id")
    config = _task_config(task_id)
    if (
        scope.get("project_id") != PROJECT_ID
        or scope.get("attempt") != config.attempt
        or scope.get("reservation_id") != reservation_id
        or scope.get("vm_uuid") != WINDOWS_UUID
        or scope.get("packet_sha256") != packet_sha256
    ):
        raise WindowsLoginError("WINDOWS_LOGIN_REQUEST_SCOPE")
    worker = _object(request.get("worker"), "WINDOWS_LOGIN_REQUEST_INVALID")
    if (
        worker.get("provider") != PROVIDER
        or worker.get("model") != LOGIN_MODEL
    ):
        raise WindowsLoginError("WINDOWS_LOGIN_PROVIDER_DENIED")
    profile = _object(request.get("profile"), "WINDOWS_LOGIN_REQUEST_INVALID")
    session_id = profile.get("session_id")
    if (
        profile.get("account") != ACCOUNT
        or type(session_id) is not int
        or session_id not in ALLOWED_SESSIONS
        or profile.get("codex_exe") != CODEX_EXE
        or profile.get("codex_sha256") != CODEX_SHA256
        or profile.get("codex_version") != CODEX_VERSION
        or profile.get("codex_version_output") != CODEX_VERSION_OUTPUT
        or profile.get("codex_home") != LOGIN_HOME
        or profile.get("profile_isolated") is not True
        or profile.get("sandbox") != "workspace-write"
    ):
        raise WindowsLoginError("WINDOWS_LOGIN_ACTOR_OR_PROFILE_MISMATCH")
    binding = _object(request.get("provider_binding"), "WINDOWS_LOGIN_REQUEST_INVALID")
    if binding.get("environment_name") != "":
        raise WindowsLoginError("WINDOWS_LOGIN_PROVIDER_BINDING_MISMATCH")
    fixture = _object(request.get("input"), "WINDOWS_LOGIN_REQUEST_INVALID")
    prompt = _object(request.get("prompt"), "WINDOWS_LOGIN_REQUEST_INVALID")
    output = _object(request.get("output"), "WINDOWS_LOGIN_REQUEST_INVALID")
    toolchain = _object(request.get("toolchain"), "WINDOWS_LOGIN_REQUEST_INVALID")
    oracle = _object(request.get("oracle"), "WINDOWS_LOGIN_REQUEST_INVALID")
    limits = _object(request.get("limits"), "WINDOWS_LOGIN_REQUEST_INVALID")
    if (
        fixture.get("name") != "main.c"
        or fixture.get("staged_relative") != SOURCE_RELATIVE
        or fixture.get("initial_sha256") != config.initial_sha256
        or fixture.get("expected_sha256") != config.expected_sha256
        or prompt.get("path") != PROMPT_RELATIVE
        or prompt.get("sha256") != PROMPT_SHA256
        or prompt.get("encoding") != "utf-8"
        or prompt.get("bom") is not False
        or output.get("name") != "candidate.exe"
        or output.get("max_bytes") != MAX_ARTIFACT_BYTES
        or toolchain.get("vs_root") != VS_ROOT
        or toolchain.get("vcvarsall") != VCVARSALL
        or toolchain.get("compiler") != COMPILER
        or toolchain.get("compiler_file_version") != COMPILER_FILE_VERSION
        or toolchain.get("compiler_banner_version") != COMPILER_BANNER_VERSION
        or toolchain.get("windows_sdk") != WINDOWS_SDK
        or not isinstance(toolchain.get("vcvarsall_sha256"), str)
        or not SHA256_RE.fullmatch(toolchain["vcvarsall_sha256"])
        or not isinstance(toolchain.get("compiler_sha256"), str)
        or not SHA256_RE.fullmatch(toolchain["compiler_sha256"])
        or oracle.get("id") != ORACLE_ID
        or oracle.get("marker") != ORACLE_MARKER
        or oracle.get("pe_machine") != ORACLE_PE_MACHINE
        or limits.get("model_timeout_seconds") != 900
        or limits.get("compile_timeout_seconds") != 180
        or limits.get("run_timeout_seconds") != 30
        or limits.get("model_stdout_bytes") != 4194304
        or limits.get("model_stderr_bytes") != 65536
        or request.get("cleanup") != []
    ):
        raise WindowsLoginError("WINDOWS_LOGIN_FIXTURE_OR_LIMIT_MISMATCH")
    _assert_no_secret_material(request)
    return session_id


def validate_verified_tools(
    request: Mapping[str, Any], verified_tools: Mapping[str, Any]
) -> dict[str, str]:
    tools = _object(verified_tools, "WINDOWS_LOGIN_TOOL_INPUTS_INVALID")
    _assert_no_secret_material(tools)
    normalized = {
        "codex_sha256": tools.get("codex_sha256"),
        "codex_version": tools.get("codex_version"),
        "codex_version_output": tools.get("codex_version_output"),
        "vcvarsall_sha256": tools.get("vcvarsall_sha256"),
        "compiler_sha256": tools.get("compiler_sha256"),
        "compiler_file_version": tools.get("compiler_file_version"),
        "msvc_files_read_only": tools.get("msvc_files_read_only"),
    }
    toolchain = _object(request.get("toolchain"), "WINDOWS_LOGIN_REQUEST_INVALID")
    profile = _object(request.get("profile"), "WINDOWS_LOGIN_REQUEST_INVALID")
    if (
        normalized["codex_sha256"] != CODEX_SHA256
        or normalized["codex_sha256"] != profile.get("codex_sha256")
        or normalized["codex_version"] != CODEX_VERSION
        or normalized["codex_version_output"] != CODEX_VERSION_OUTPUT
        or normalized["vcvarsall_sha256"] != toolchain.get("vcvarsall_sha256")
        or normalized["compiler_sha256"] != toolchain.get("compiler_sha256")
        or normalized["compiler_file_version"] != COMPILER_FILE_VERSION
        or normalized["msvc_files_read_only"] is not True
    ):
        raise WindowsLoginError("WINDOWS_LOGIN_TOOL_INPUTS_INVALID")
    return normalized


def _validate_actor_verdict(
    receipt: Mapping[str, Any], request: Mapping[str, Any]
) -> dict[str, Any]:
    verdict = _object(
        receipt.get("actor_verdict"), "WINDOWS_LOGIN_ACTOR_VERDICT_INVALID"
    )
    codex = _object(
        verdict.get("codex"), "WINDOWS_LOGIN_ACTOR_VERDICT_INVALID"
    )
    profile = _object(request.get("profile"), "WINDOWS_LOGIN_REQUEST_INVALID")
    checks = {
        "schema": verdict.get("schema_version") == 1,
        "status": verdict.get("status") == "PASS",
        "owner": verdict.get("verification_owner") == "standard_lab_actor",
        "account": verdict.get("account") == ACCOUNT,
        "sid": (
            isinstance(verdict.get("sid"), str)
            and SID_RE.fullmatch(verdict["sid"]) is not None
        ),
        "session": (
            type(verdict.get("session_id")) is int
            and verdict.get("session_id") == profile.get("session_id")
        ),
        "interactive": verdict.get("interactive") is True,
        "not_elevated": verdict.get("elevated") is False,
        "console_owner": verdict.get("console_owner_matches") is True,
        "explorer_owner": verdict.get("explorer_owner_matches") is True,
        "architecture": (
            verdict.get("architecture") == "ARM64"
            and verdict.get("architecture_code") == 12
        ),
        "codex_path": codex.get("path") == CODEX_EXE,
        "codex_sha256": codex.get("sha256") == CODEX_SHA256,
        "codex_pe": codex.get("native_pe_machine") == ORACLE_PE_MACHINE,
        "codex_version_output": (
            codex.get("version_output") == CODEX_VERSION_OUTPUT
        ),
    }
    if not all(checks.values()):
        raise WindowsLoginError("WINDOWS_LOGIN_ACTOR_VERDICT_INVALID")
    return checks


def validate_terminal_result(
    receipt: Mapping[str, Any], artifact: bytes, request: Mapping[str, Any]
) -> dict[str, Any]:
    source = _object(receipt.get("source"), "WINDOWS_LOGIN_RESULT_INVALID")
    model = _object(receipt.get("model_summary"), "WINDOWS_LOGIN_RESULT_INVALID")
    oracle = _object(receipt.get("oracle"), "WINDOWS_LOGIN_RESULT_INVALID")
    toolchain = _object(receipt.get("toolchain_summary"), "WINDOWS_LOGIN_RESULT_INVALID")
    artifact_receipt = _object(receipt.get("artifact"), "WINDOWS_LOGIN_RESULT_INVALID")
    phase = _object(receipt.get("phase_contract"), "WINDOWS_LOGIN_RESULT_INVALID")
    artifact_sha = _sha256(artifact)
    machine = _pe_machine(artifact)
    fixture = _object(request.get("input"), "WINDOWS_LOGIN_REQUEST_INVALID")
    scope = _object(request.get("scope"), "WINDOWS_LOGIN_REQUEST_INVALID")
    actor_checks = (
        _validate_actor_verdict(receipt, request)
        if scope.get("task_id") in {TASK_ID, *GROUP_TASK_IDS}
        else {}
    )
    checks = {
        "receipt_scope": receipt.get("scope") == request.get("scope"),
        "receipt_state": receipt.get("state") == "succeeded",
        "login_ready": receipt.get("login_status") == "PASS",
        "model_completed": (
            model.get("provider") == PROVIDER
            and model.get("declared_model") == request["worker"]["model"]
            and model.get("exit_code") == 0
            and model.get("timed_out") is False
            and model.get("turn_completed") is True
            and type(model.get("tool_events")) is int
            and model["tool_events"] >= 1
            and type(model.get("edit_events")) is int
            and model["edit_events"] >= 1
        ),
        "isolated_source_delta": (
            source.get("path") == SOURCE_RELATIVE
            and source.get("initial_sha256") == fixture.get("initial_sha256")
            and source.get("expected_sha256") == fixture.get("expected_sha256")
            and source.get("final_sha256") == fixture.get("expected_sha256")
        ),
        "independent_pe": (
            machine == ORACLE_PE_MACHINE
            and artifact_receipt.get("pe_machine") == ORACLE_PE_MACHINE
            and artifact_receipt.get("sha256") == artifact_sha
            and artifact_receipt.get("bytes") == len(artifact)
        ),
        "oracle": (
            oracle.get("status") == "PASS"
            and oracle.get("marker") == ORACLE_MARKER
            and oracle.get("native_exit_code") == 0
            and oracle.get("compiler_exit_code") == 0
            and oracle.get("stderr_bytes") == 0
            and oracle.get("pe_machine") == ORACLE_PE_MACHINE
            and oracle.get("artifact_sha256") == artifact_sha
        ),
        "toolchain": (
            toolchain.get("compiler_file_version") == COMPILER_FILE_VERSION
            and toolchain.get("compiler_banner_version") == COMPILER_BANNER_VERSION
            and toolchain.get("sdk_normalized") is True
            and toolchain.get("compile_batch") == "reports/compile.cmd"
            and toolchain.get("toolchain_marker") == "PDX_TOOLCHAIN_OK"
            and toolchain.get("compile_marker") == "PDX_COMPILE_OK"
        ),
        "phase_contract": (
            phase.get("source") == SOURCE_RELATIVE
            and phase.get("receipt") == RECEIPT_RELATIVE
            and phase.get("artifact") == ARTIFACT_RELATIVE
        ),
        "standard_lab_actor_verdict": (
            bool(actor_checks) and all(actor_checks.values())
            if scope.get("task_id") in {TASK_ID, *GROUP_TASK_IDS}
            else True
        ),
    }
    return {
        "status": "PASS" if all(checks.values()) else "FAILED",
        "checks": checks,
        "artifact_sha256": artifact_sha,
        "pe_machine": machine,
        "model_summary": dict(model),
        "source": dict(source),
        "oracle": dict(oracle),
        "actor_verdict": dict(actor_checks),
    }


class WindowsLoginBinding:
    def __init__(
        self,
        *,
        qga_call: QgaCall,
        file_pull: FilePull,
        admission_guard: AdmissionGuard,
    ) -> None:
        if not callable(qga_call) or not callable(file_pull) or not callable(admission_guard):
            raise WindowsLoginError("WINDOWS_LOGIN_DEPENDENCY_INVALID")
        self._qga_call = qga_call
        self._file_pull = file_pull
        self._admission_guard = admission_guard
        self._lock = threading.Lock()
        self._bound: BoundJob | None = None
        self._stages: dict[str, tuple[int, str]] = {}
        self._dispatch_issued = False
        self._start_uncertain = False
        self._create_attempted = False
        self._create_uncertain = False

    def _reservation(
        self, value: Mapping[str, Any], expires_at: str
    ) -> ReservationBinding:
        raw = _object(value, "WINDOWS_LOGIN_RESERVATION_INVALID")
        claims = _object(raw.get("resource_claims"), "WINDOWS_LOGIN_RESERVATION_INVALID")
        config = _task_config(raw.get("task_id"))
        binding = ReservationBinding(
            reservation_id=raw.get("reservation_id"),
            vm_uuid=raw.get("vm_uuid"),
            environment=raw.get("environment"),
            state=raw.get("state"),
            expires_at=expires_at,
            key_id=raw.get("key_id"),
            provider=raw.get("provider"),
            task_id=raw.get("task_id"),
            project_id=raw.get("project_id"),
            attempt=raw.get("attempt"),
            packet_sha256=raw.get("packet_sha256"),
            lab_handoff_id=raw.get("lab_handoff_id"),
            resource_claims=dict(claims),
        )
        if (
            not isinstance(binding.reservation_id, str)
            or not COMPONENT_RE.fullmatch(binding.reservation_id)
            or binding.vm_uuid != WINDOWS_UUID
            or binding.environment != WINDOWS_ENV
            or binding.state != "launched"
            or binding.key_id != LOGIN_KEY_ID
            or binding.provider != PROVIDER
            or binding.project_id != PROJECT_ID
            or binding.attempt != config.attempt
            or not isinstance(binding.packet_sha256, str)
            or not SHA256_RE.fullmatch(binding.packet_sha256)
            or not isinstance(binding.lab_handoff_id, str)
            or not COMPONENT_RE.fullmatch(binding.lab_handoff_id)
            or claims.get("lab:environment:" + WINDOWS_ENV) != "EXCLUSIVE"
        ):
            raise WindowsLoginError("WINDOWS_LOGIN_RESERVATION_INVALID")
        try:
            expiry = datetime.fromisoformat(binding.expires_at.replace("Z", "+00:00"))
        except (AttributeError, ValueError) as error:
            raise WindowsLoginError("WINDOWS_LOGIN_RESERVATION_INVALID") from error
        if expiry.tzinfo is None or expiry <= datetime.now(timezone.utc):
            raise WindowsLoginError("WINDOWS_LOGIN_RESERVATION_EXPIRED")
        return binding

    def _guard(self, expected: Mapping[str, Any]) -> None:
        try:
            observed = self._admission_guard(dict(expected))
        except Exception as error:
            raise WindowsLoginError("WINDOWS_LOGIN_HANDOFF_LOST") from error
        if observed is False or observed is None:
            raise WindowsLoginError("WINDOWS_LOGIN_HANDOFF_LOST")
        if observed is True:
            return
        current = _object(observed, "WINDOWS_LOGIN_HANDOFF_LOST")
        candidate = current.get("reservation", current)
        if not isinstance(candidate, Mapping) or any(
            candidate.get(key) != value for key, value in expected.items()
        ):
            raise WindowsLoginError("WINDOWS_LOGIN_HANDOFF_LOST")

    def _qga(
        self, lease: ReservationBinding, script: str, *, data: bytes | None = None, timeout: int = 35
    ) -> Mapping[str, Any]:
        expected = lease.evidence()
        self._guard(expected)
        try:
            raw = self._qga_call(script, data=data, timeout=timeout)
        except Exception as error:
            self._guard(expected)
            code = getattr(error, "code", None)
            raise WindowsLoginError(
                "QGA_RECONNECT_UNAVAILABLE" if code == -10004 else "WINDOWS_QGA_FAILED",
                retryable=code == -10004,
            ) from error
        self._guard(expected)
        return normalize_qga_result(raw)

    def bind(
        self,
        *,
        request: Mapping[str, Any],
        reservation: Mapping[str, Any],
        expires_at: str,
    ) -> BoundJob:
        lease = self._reservation(reservation, expires_at)
        session_id = validate_request(
            request, lease.reservation_id, lease.packet_sha256
        )
        bound = BoundJob(
            reservation=lease,
            request=deepcopy(dict(request)),
            job_id=request["job_id"],
            root=JOB_ROOT + "\\" + request["job_id"],
            session_id=session_id,
            bind_sha256=_sha256(
                _canonical({"request": request, "reservation": lease.evidence()})
            ),
        )
        with self._lock:
            if self._bound is None:
                self._bound = bound
            elif self._bound.bind_sha256 != bound.bind_sha256:
                raise WindowsLoginError("WINDOWS_LOGIN_JOB_REUSE")
        return bound

    def _require_bound(self, bound: BoundJob) -> None:
        if self._bound is None or self._bound.bind_sha256 != bound.bind_sha256:
            raise WindowsLoginError("WINDOWS_LOGIN_JOB_SCOPE")

    def _desktop_check(
        self, lease: ReservationBinding, *, timeout: int = 60
    ) -> Mapping[str, Any]:
        raw = self._qga(lease, DESKTOP_PROBE_SCRIPT, timeout=timeout)
        _status, _cause, payload = _typed_preflight_result(
            raw, expected_check="desktop"
        )
        return payload

    def _toolchain_check(
        self, lease: ReservationBinding, *, timeout: int = 45
    ) -> Mapping[str, Any]:
        script = (
            TOOLCHAIN_PROBE_SCRIPT.replace("__VCVARSALL__", VCVARSALL)
            .replace("__COMPILER__", COMPILER)
            .replace("__COMPILER_FILE_VERSION__", COMPILER_FILE_VERSION)
        )
        raw = self._qga(lease, script, timeout=timeout)
        _status, _cause, payload = _typed_preflight_result(
            raw, expected_check="toolchain"
        )
        return payload

    def preflight_once(self, lease: ReservationBinding) -> Mapping[str, Any]:
        desktop = self._desktop_check(lease)
        toolchain = self._toolchain_check(lease)
        aggregate = deepcopy(dict(desktop))
        aggregate.update(deepcopy(dict(toolchain)))
        validate_probe(aggregate)
        return aggregate

    def probe(self, bound: BoundJob, tools: Mapping[str, str]) -> Mapping[str, Any]:
        self._require_bound(bound)
        raw = self.preflight_once(bound.reservation)
        identity = _object(raw.get("identity"), "WINDOWS_LOGIN_DESKTOP_INVALID")
        toolchain = _object(raw.get("toolchain"), "WINDOWS_LOGIN_TOOLCHAIN_INVALID")
        if (
            identity.get("session_id") != bound.session_id
            or toolchain.get("vcvarsall_sha256") != tools["vcvarsall_sha256"]
            or toolchain.get("compiler_sha256") != tools["compiler_sha256"]
        ):
            raise WindowsLoginError("WINDOWS_LOGIN_ACTOR_OR_TOOLCHAIN_INVALID")
        return dict(raw)

    def create(self, bound: BoundJob, tools: Mapping[str, str]) -> Mapping[str, Any]:
        self._require_bound(bound)
        with self._lock:
            if self._create_attempted:
                raise WindowsLoginError(
                    "WINDOWS_LOGIN_CREATE_UNCERTAIN"
                    if self._create_uncertain
                    else "WINDOWS_LOGIN_CREATE_ALREADY_ISSUED"
                )
            self._create_attempted = True
        self.probe(bound, tools)
        script = (
            CREATE_SCRIPT.replace("__JOB__", bound.job_id)
            .replace("__ROOT__", bound.root)
            .replace("__SESSION__", str(bound.session_id))
        )
        try:
            raw = self._qga(bound.reservation, script, timeout=50)
        except WindowsLoginError:
            with self._lock:
                self._create_uncertain = True
            raise
        if (
            raw.get("job_id") != bound.job_id
            or raw.get("root") != bound.root
            or raw.get("created") is not True
            or raw.get("session_id") != bound.session_id
        ):
            with self._lock:
                self._create_uncertain = True
            raise WindowsLoginError("WINDOWS_LOGIN_CREATE_RECEIPT_INVALID")
        return dict(raw)

    def stage(self, bound: BoundJob, relative: str, payload: bytes) -> Mapping[str, Any]:
        self._require_bound(bound)
        config = _task_config(bound.reservation.task_id)
        pins = {
            SOURCE_RELATIVE: config.initial_sha256,
            REQUEST_RELATIVE: _sha256(_canonical(bound.request)),
            PROMPT_RELATIVE: PROMPT_SHA256,
            RUNNER_RELATIVE: config.runner_sha256,
            WRAPPER_RELATIVE: config.wrapper_sha256,
        }
        digest = _sha256(payload)
        if (
            relative not in STAGE_ALLOWLIST
            or not payload
            or len(payload) > MAX_CONTROL_BYTES
            or pins[relative] != digest
        ):
            raise WindowsLoginError("WINDOWS_LOGIN_STAGE_SCOPE_OR_DIGEST")
        control = _canonical(
            {
                "relative_path": relative,
                "data": base64.b64encode(payload).decode("ascii"),
                "sha256": digest,
            }
        )
        raw = self._qga(
            bound.reservation,
            UPLOAD_SCRIPT.replace("__JOB__", bound.job_id).replace(
                "__ROOT__", bound.root
            ),
            data=control,
            timeout=45,
        )
        if (
            raw.get("job_id") != bound.job_id
            or raw.get("bytes") != len(payload)
            or raw.get("sha256") != digest
        ):
            raise WindowsLoginError("WINDOWS_LOGIN_UPLOAD_RECEIPT_INVALID")
        with self._lock:
            self._stages[relative] = (len(payload), digest)
        return dict(raw)

    def dispatch(self, bound: BoundJob) -> Mapping[str, Any]:
        self._require_bound(bound)
        config = _task_config(bound.reservation.task_id)
        expected = {
            SOURCE_RELATIVE: config.initial_sha256,
            REQUEST_RELATIVE: _sha256(_canonical(bound.request)),
            PROMPT_RELATIVE: PROMPT_SHA256,
            RUNNER_RELATIVE: config.runner_sha256,
            WRAPPER_RELATIVE: config.wrapper_sha256,
        }
        if set(self._stages) != set(STAGE_ALLOWLIST) or any(
            self._stages[name][1] != digest for name, digest in expected.items()
        ):
            raise WindowsLoginError("WINDOWS_LOGIN_STAGE_MISMATCH")
        with self._lock:
            if self._dispatch_issued:
                return {
                    "dispatched": True,
                    "created": False,
                    "session_id": bound.session_id,
                    "start_uncertain": self._start_uncertain,
                }
            self._dispatch_issued = True
        script = (
            DISPATCH_SCRIPT.replace("__JOB__", bound.job_id)
            .replace("__ROOT__", bound.root)
            .replace("__SESSION__", str(bound.session_id))
            .replace("__REQUEST_SHA__", expected[REQUEST_RELATIVE])
            .replace("__RUNNER_SHA__", config.runner_sha256)
            .replace("__WRAPPER_SHA__", config.wrapper_sha256)
        )
        try:
            raw = self._qga(bound.reservation, script, timeout=60)
        except WindowsLoginError:
            with self._lock:
                self._start_uncertain = True
            raise WindowsLoginError("WINDOWS_LOGIN_START_UNCERTAIN", retryable=True) from None
        if (
            raw.get("dispatched") is not True
            or raw.get("created") is not True
            or raw.get("session_id") != bound.session_id
        ):
            with self._lock:
                self._start_uncertain = True
            raise WindowsLoginError("WINDOWS_LOGIN_START_UNCERTAIN", retryable=True)
        return dict(raw)

    def staged_files(self) -> list[str]:
        with self._lock:
            return sorted(self._stages)

    def inspect(self, bound: BoundJob, *, decode_receipt: bool = True) -> Mapping[str, Any]:
        self._require_bound(bound)
        raw = self._qga(
            bound.reservation,
            STATUS_SCRIPT.replace("__JOB__", bound.job_id).replace(
                "__ROOT__", bound.root
            ),
            timeout=35,
        )
        if raw.get("state") not in {"Running", "Queued", "Ready", "Disabled", "Unknown"}:
            raise WindowsLoginError("WINDOWS_LOGIN_STATUS_INVALID")
        result = {"state": raw["state"], "has_receipt": raw.get("has_receipt") is True}
        if type(raw.get("last_task_result")) is int:
            result["last_task_result"] = raw["last_task_result"]
        if type(raw.get("has_run")) is bool:
            result["has_run"] = raw["has_run"]
        if not decode_receipt or not result["has_receipt"]:
            return result
        digest = raw.get("receipt_sha256")
        if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
            raise WindowsLoginError("WINDOWS_LOGIN_RECEIPT_INVALID")
        try:
            payload = self._file_pull(bound.root + r"\reports\receipt.json", timeout=45)
        except Exception as error:
            raise WindowsLoginError("WINDOWS_LOGIN_RECEIPT_PULL_FAILED") from error
        if not 0 < len(payload) <= MAX_RECEIPT_BYTES or _sha256(payload) != digest:
            raise WindowsLoginError("WINDOWS_LOGIN_RECEIPT_INVALID")
        try:
            receipt = _object(json.loads(payload.decode("utf-8")), "WINDOWS_LOGIN_RECEIPT_INVALID")
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise WindowsLoginError("WINDOWS_LOGIN_RECEIPT_INVALID") from error
        if receipt.get("scope") != bound.request.get("scope"):
            raise WindowsLoginError("WINDOWS_LOGIN_RECEIPT_MISMATCH")
        result["receipt"] = dict(receipt)
        return result

    def cleanup(self, bound: BoundJob) -> Mapping[str, Any]:
        self._require_bound(bound)
        raw = self._qga(
            bound.reservation,
            CLEANUP_SCRIPT.replace("__JOB__", bound.job_id).replace(
                "__ROOT__", bound.root
            ),
            timeout=60,
        )
        if (
            raw.get("job_id") != bound.job_id
            or raw.get("root_absent") is not True
            or raw.get("process_absent") is not True
            or raw.get("workspace_absent") is not True
            or type(raw.get("removed")) is not bool
        ):
            raise WindowsLoginError("WINDOWS_LOGIN_CLEANUP_PENDING")
        return dict(raw)

    def read_artifact(self, bound: BoundJob) -> bytes:
        self._require_bound(bound)
        try:
            payload = self._file_pull(bound.root + r"\work\candidate.exe", timeout=45)
        except Exception as error:
            raise WindowsLoginError("WINDOWS_LOGIN_ARTIFACT_PULL_FAILED") from error
        if (
            not 0 < len(payload) <= MAX_ARTIFACT_BYTES
            or _pe_machine(payload) != ORACLE_PE_MACHINE
        ):
            raise WindowsLoginError("WINDOWS_LOGIN_ARTIFACT_INVALID")
        return payload


def validate_lease(
    packet: Mapping[str, Any],
    reservation: Mapping[str, Any],
    handoff: Mapping[str, Any],
    boss_binding: Mapping[str, Any],
) -> None:
    checkpoint_path = packet.get("project_checkpoint")
    config = _task_config(packet.get("task_id"))
    if (
        boss_binding.get("project_id") != PROJECT_ID
        or boss_binding.get("status") != "ACTIVE"
        or boss_binding.get("checkpoint") != checkpoint_path
        or boss_binding.get("configured") is False
        or not isinstance(boss_binding.get("boss_id"), str)
        or not isinstance(boss_binding.get("thread_id"), str)
        or type(boss_binding.get("generation")) is not int
    ):
        raise WindowsLoginError("WINDOWS_LOGIN_BOSS_BINDING_MISMATCH")
    if (
        handoff.get("state") != "borrowed"
        or handoff.get("environment_kind") != "vm"
        or handoff.get("handoff_id") != reservation.get("lab_handoff_id")
        or handoff.get("borrower_task") != packet.get("task_id")
        or handoff.get("borrower_project") != PROJECT_ID
        or handoff.get("borrower_attempt") != config.attempt
        or handoff.get("borrower_packet_sha256") != reservation.get("packet_sha256")
        or handoff.get("lender_project") != LENDER_PROJECT_ID
        or handoff.get("lender_task") != LENDER_TASK_ID
        or handoff.get("lender_generation") != LENDER_GENERATION
        or handoff.get("environment_id") != WINDOWS_ENV
        or handoff.get("pinned_uuid") != WINDOWS_UUID
        or handoff.get("consumed_reservation_id") != reservation.get("reservation_id")
    ):
        raise WindowsLoginError("WINDOWS_LOGIN_HANDOFF_CHECKPOINT_MISMATCH")


def validate_request_binding(
    request: Mapping[str, Any], reservation: ReservationBinding
) -> None:
    scope = _object(request.get("scope"), "WINDOWS_LOGIN_REQUEST_INVALID")
    if (
        scope.get("task_id") != reservation.task_id
        or scope.get("reservation_id") != reservation.reservation_id
        or scope.get("packet_sha256") != reservation.packet_sha256
    ):
        raise WindowsLoginError("WINDOWS_LOGIN_REQUEST_BINDING")


def _wait_for_desktop(
    binding: WindowsLoginBinding,
    lease: ReservationBinding,
    clock: Any,
    sleep: Any,
    timeout: int,
) -> Mapping[str, Any]:
    deadline = clock() + timeout
    pending_cause = "ACTIVE_DESKTOP_PENDING"
    while True:
        try:
            return binding._desktop_check(lease)
        except WindowsLoginError as error:
            pending_cause = error.cause or error.code
            retry_early_boot = error.code in {
                "WINDOWS_QGA_FAILED",
                "QGA_RECONNECT_UNAVAILABLE",
            }
            if not error.retryable and not retry_early_boot:
                raise
            if clock() >= deadline:
                raise WindowsLoginError(
                    "WINDOWS_LOGIN_DESKTOP_TIMEOUT",
                    retryable=True,
                    cause=pending_cause,
                ) from None
            sleep(min(2.0, max(0.0, deadline - clock())))


def execute(context: Mapping[str, Any]) -> dict[str, Any]:
    value = _object(context, "WINDOWS_LOGIN_CONTEXT_INVALID")
    if not CONTEXT_KEYS.issubset(value):
        raise WindowsLoginError("WINDOWS_LOGIN_CONTEXT_SLOT_MISSING")
    packet = _object(value["packet"], "WINDOWS_LOGIN_CONTEXT_INVALID")
    if is_group_packet(packet):
        from devroom_vm_windows_group import execute as execute_group

        return execute_group(value)
    reservation = _object(value["reservation"], "WINDOWS_LOGIN_CONTEXT_INVALID")
    handoff = _object(value["handoff"], "WINDOWS_LOGIN_CONTEXT_INVALID")
    boss_binding = _object(value["boss_binding"], "WINDOWS_LOGIN_CONTEXT_INVALID")
    fixed_inputs = _object(value["fixed_inputs"], "WINDOWS_LOGIN_CONTEXT_INVALID")
    validate_packet(packet)
    task_id = packet["task_id"]
    config = _task_config(task_id)
    if config.execution != "QUALIFICATION_RETRY_ONLY":
        raise WindowsLoginError("WINDOWS_LOGIN_TASK_SEALED")
    validate_lease(packet, reservation, handoff, boss_binding)
    expires_at = value["expires_at"]
    if (
        not isinstance(expires_at, str)
        or expires_at != packet["vm_job"].get("expires_at")
    ):
        raise WindowsLoginError("WINDOWS_LOGIN_PACKET_EXPIRY_INVALID")
    if not callable(value["tool_recheck"]) or set(fixed_inputs) != FIXED_INPUTS:
        raise WindowsLoginError("WINDOWS_LOGIN_FIXED_INPUT_SCOPE")
    if any(not isinstance(fixed_inputs[name], bytes) for name in FIXED_INPUTS):
        raise WindowsLoginError("WINDOWS_LOGIN_FIXED_INPUT_SCOPE")
    fixed_pins = {
        SOURCE_RELATIVE: config.initial_sha256,
        PROMPT_RELATIVE: PROMPT_SHA256,
        RUNNER_RELATIVE: config.runner_sha256,
        WRAPPER_RELATIVE: config.wrapper_sha256,
    }
    if any(_sha256(fixed_inputs[name]) != digest for name, digest in fixed_pins.items()):
        raise WindowsLoginError("WINDOWS_LOGIN_FIXED_INPUT_CHANGED")
    binding = WindowsLoginBinding(
        qga_call=value["qga_call"],
        file_pull=value["file_pull"],
        admission_guard=value["admission_guard"],
    )
    clock = value.get("clock", time.monotonic)
    sleep = value.get("sleep", time.sleep)
    try:
        desktop_timeout = int(value.get("desktop_timeout_seconds", 240))
    except (TypeError, ValueError) as error:
        raise WindowsLoginError("WINDOWS_LOGIN_DESKTOP_TIMEOUT_INVALID") from error
    if not 1 <= desktop_timeout <= 600:
        raise WindowsLoginError("WINDOWS_LOGIN_DESKTOP_TIMEOUT_INVALID")
    timeout = int(value.get("timeout_seconds", 1200))
    if not 1 <= timeout <= 1500:
        raise WindowsLoginError("WINDOWS_LOGIN_TIMEOUT_INVALID")
    attempt_dir = value["attempt_dir"]
    scope = {
        "project_id": PROJECT_ID,
        "task_id": task_id,
        "attempt": config.attempt,
        "reservation_id": reservation.get("reservation_id"),
        "vm_uuid": WINDOWS_UUID,
        "packet_sha256": reservation.get("packet_sha256"),
    }
    request: dict[str, Any] | None = None
    tools: dict[str, str] | None = None
    bound: BoundJob | None = None
    lease: ReservationBinding | None = None
    receipt: Mapping[str, Any] | None = None
    validation: Mapping[str, Any] | None = None
    artifact: bytes | None = None
    error_code: str | None = None
    error_cause: str | None = None
    create_intent = False
    cleanup = "PASS"
    cleanup_receipt: Mapping[str, Any] | None = None
    preflight = {"desktop": "NOT_RUN", "toolchain": "NOT_RUN"}

    def run_preflight(name: str, operation: Any) -> Mapping[str, Any]:
        try:
            result = operation()
            preflight[name] = "PASS"
            return result
        except WindowsLoginError as error:
            preflight[name] = error.cause or error.code
            raise

    try:
        lease = binding._reservation(reservation, expires_at)
        desktop = run_preflight(
            "desktop",
            lambda: _wait_for_desktop(
                binding, lease, clock, sleep, desktop_timeout
            ),
        )
        toolchain = run_preflight(
            "toolchain", lambda: binding._toolchain_check(lease)
        )
        probe = deepcopy(dict(desktop))
        probe.update(deepcopy(dict(toolchain)))
        validate_probe(probe)
        request, tools = build_request(packet, lease, probe)
        validate_verified_tools(request, tools)
        session_id = validate_request(
            request, lease.reservation_id, lease.packet_sha256
        )
        if session_id != request["profile"]["session_id"]:
            raise WindowsLoginError("WINDOWS_LOGIN_ACTIVE_SESSION_MISMATCH")
        bound = binding.bind(
            request=request,
            reservation=reservation,
            expires_at=expires_at,
        )
        validate_request_binding(request, bound.reservation)
        if value["tool_recheck"](deepcopy(tools)) != tools:
            raise WindowsLoginError("WINDOWS_LOGIN_TOOL_INPUTS_CHANGED")
        binding.probe(bound, tools)
        create_intent = True
        _atomic_write(
            attempt_dir,
            JOURNAL_ARTIFACT,
            _canonical(
                {
                    "schema_version": 1,
                    "phase": "CREATE_INTENT",
                    "job_id": bound.job_id,
                    "root": bound.root,
                    "reservation_id": bound.reservation.reservation_id,
                    "create_intent": True,
                    "staged_files": binding.staged_files(),
                }
            ),
        )
        binding.create(bound, tools)
        for relative in (
            SOURCE_RELATIVE,
            PROMPT_RELATIVE,
            RUNNER_RELATIVE,
            WRAPPER_RELATIVE,
        ):
            binding.stage(bound, relative, fixed_inputs[relative])
        binding.stage(bound, REQUEST_RELATIVE, _canonical(request))
        binding.dispatch(bound)
        deadline = clock() + timeout
        while True:
            try:
                status = binding.inspect(bound, decode_receipt=False)
            except WindowsLoginError as error:
                if not error.retryable:
                    raise
                if clock() >= deadline:
                    raise WindowsLoginError("WINDOWS_LOGIN_RECEIPT_TIMEOUT")
                sleep(min(2.0, max(0.0, deadline - clock())))
                continue
            if status["has_receipt"]:
                receipt = binding.inspect(bound)["receipt"]
                break
            if status["state"] not in {"Running", "Queued", "Ready"}:
                sleep(1.0)
                try:
                    receipt = binding.inspect(bound)["receipt"]
                except WindowsLoginError:
                    receipt = None
                if receipt is not None:
                    break
                raise WindowsLoginError("WINDOWS_LOGIN_RECEIPT_MISSING")
            if clock() >= deadline:
                raise WindowsLoginError("WINDOWS_LOGIN_RECEIPT_TIMEOUT")
            sleep(min(1.0, max(0.0, deadline - clock())))
        if receipt.get("state") == "succeeded":
            if value["tool_recheck"](deepcopy(tools)) != tools:
                raise WindowsLoginError("WINDOWS_LOGIN_TOOL_INPUTS_CHANGED")
            artifact = binding.read_artifact(bound)
            validation = validate_terminal_result(receipt, artifact, request)
            if validation["status"] != "PASS":
                error_code = "WINDOWS_LOGIN_RESULT_INVALID"
        else:
            error_code = str(receipt.get("error_code") or "WINDOWS_LOGIN_PROCESS_FAILED")
    except WindowsLoginError as error:
        error_code = error.code
        error_cause = error.cause
    finally:
        if create_intent and bound is not None:
            try:
                cleanup_receipt = binding.cleanup(bound)
            except WindowsLoginError:
                cleanup = "PENDING"
        else:
            cleanup_receipt = {
                "required": False,
                "reason": "NO_SIGNED_CREATE_INTENT",
                "staged_files": binding.staged_files(),
            }
        phase = (
            ("STOPPED" if cleanup == "PASS" else "STOP_PENDING")
            if create_intent
            else "PREFLIGHT_FAILED"
        )
        _atomic_write(
            attempt_dir,
            JOURNAL_ARTIFACT,
            _canonical(
                {
                    "schema_version": 1,
                    "phase": phase,
                    "job_id": bound.job_id if bound is not None else None,
                    "root": bound.root if bound is not None else None,
                    "reservation_id": (
                        bound.reservation.reservation_id if bound is not None else None
                    ),
                    "create_intent": create_intent,
                    "staged_files": binding.staged_files(),
                    "cleanup": cleanup,
                    "cleanup_receipt": cleanup_receipt,
                    "error_code": error_code,
                    "error_cause": error_cause,
                }
            ),
        )
    passed = (
        cleanup == "PASS"
        and receipt is not None
        and receipt.get("state") == "succeeded"
        and validation is not None
        and validation.get("status") == "PASS"
    )
    if request is not None:
        scope = {**dict(request["scope"]), "vm_uuid": WINDOWS_UUID}
    result = {
        "schema_version": 1,
        "kind": "windows_guest_scheduled_result_v1",
        "task_id": task_id,
        "attempt": config.attempt,
        "provider": PROVIDER,
        "scope": scope,
        "runtime_state": "READY_FOR_REVIEW" if passed else "DORMANT",
        "dispatch_enabled": False,
        "live_claim": passed,
        "passed": passed,
        "cleanup": cleanup,
        "stop_state": "STOPPED" if cleanup == "PASS" else "STOP_PENDING",
        "power_owner": "devroom_vm_job.control_vm",
        "error_code": None if passed else (error_code or "WINDOWS_LOGIN_FAILED"),
        "error_cause": None if passed else error_cause,
        "preflight": preflight,
        "create_intent": create_intent,
        "no_create_intent": not create_intent,
        "staged_files": binding.staged_files(),
        "receipt": deepcopy(dict(receipt)) if receipt is not None else None,
        "validation": deepcopy(dict(validation)) if validation is not None else None,
        "cleanup_receipt": deepcopy(dict(cleanup_receipt)) if cleanup_receipt else None,
        "preserved": ["MSVC", "Windows SDK", "Codex CLI", "ChatGPT login profile"],
    }
    artifacts = {
        RESULT_ARTIFACT: _atomic_write(attempt_dir, RESULT_ARTIFACT, _canonical(result))
    }
    if passed and artifact is not None:
        artifacts["candidate.exe"] = _atomic_write(attempt_dir, "candidate.exe", artifact)
    return {
        "passed": passed,
        "cleanup": cleanup,
        "stop_state": result["stop_state"],
        "artifacts": artifacts,
        "acceptance_evidence": [
            {
                "check_id": "WINDOWS-LOGIN-NATIVE-CLI",
                "status": "PASS" if passed else "FAILED",
                "receipt": {
                    "native": validation,
                    "cleanup": cleanup_receipt,
                },
            }
        ],
        "power": {
            "owner": "control_vm",
            "guest_cleanup": cleanup,
            "preservation": result["preserved"],
        },
        "error_code": result["error_code"],
        "error_cause": result["error_cause"],
    }


def candidate_status() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "candidate_id": "windows-login-lab-actor-verifier-v1",
        "candidate_ready": True,
        "runtime_state": "DORMANT",
        "dispatch_enabled": False,
        "production_eligible": False,
        "live_claim": False,
        "task": TASK_ID,
        "attempt": ATTEMPT,
        "task_scope": {
            LEGACY_TASK_ID: {
                "execution": TASK_CONFIGS[LEGACY_TASK_ID].execution,
                "runner_sha256": TASK_CONFIGS[LEGACY_TASK_ID].runner_sha256,
                "initial_sha256": TASK_CONFIGS[LEGACY_TASK_ID].initial_sha256,
                "expected_sha256": TASK_CONFIGS[LEGACY_TASK_ID].expected_sha256,
            },
            R2_TASK_ID: {
                "execution": TASK_CONFIGS[R2_TASK_ID].execution,
                "runner_sha256": TASK_CONFIGS[R2_TASK_ID].runner_sha256,
                "initial_sha256": TASK_CONFIGS[R2_TASK_ID].initial_sha256,
                "expected_sha256": TASK_CONFIGS[R2_TASK_ID].expected_sha256,
            },
            TASK_ID: {
                "execution": TASK_CONFIGS[TASK_ID].execution,
                "runner_sha256": TASK_CONFIGS[TASK_ID].runner_sha256,
                "initial_sha256": TASK_CONFIGS[TASK_ID].initial_sha256,
                "expected_sha256": TASK_CONFIGS[TASK_ID].expected_sha256,
            },
            GROUP_TASK_ID: {
                "execution": TASK_CONFIGS[GROUP_TASK_ID].execution,
                "runner_sha256": TASK_CONFIGS[GROUP_TASK_ID].runner_sha256,
                "initial_sha256": TASK_CONFIGS[GROUP_TASK_ID].initial_sha256,
                "expected_sha256": TASK_CONFIGS[GROUP_TASK_ID].expected_sha256,
            },
            LIVE_GROUP_TASK_ID: {
                "execution": TASK_CONFIGS[LIVE_GROUP_TASK_ID].execution,
                "runner_sha256": TASK_CONFIGS[LIVE_GROUP_TASK_ID].runner_sha256,
                "initial_sha256": TASK_CONFIGS[LIVE_GROUP_TASK_ID].initial_sha256,
                "expected_sha256": TASK_CONFIGS[LIVE_GROUP_TASK_ID].expected_sha256,
            },
        },
        "qga_preflight": ["desktop", "toolchain"],
        "lab_runner_assets": ["codex_sha256", "codex_pe", "codex_version"],
        "provider": PROVIDER,
        "recipe": RECIPE,
        "denied": {
            DENIED_TASK_ID: "requires separately accepted capability",
            "other_windows_tasks": "denied",
        },
        "next_gate": "BOSS reviews and applies this exact LAB-actor candidate before one qualification attempt; BOSS owns VM power.",
    }
