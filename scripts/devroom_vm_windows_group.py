"""Opt-in Windows LAB session-group parent for the existing VM-job recipe.

This module does not acquire admission, boot a VM, stop a VM, obtain
credentials, or release a lease. It runs only after the controller has created
the existing ``windows-guest-workload-v1`` adapter context.
"""
from __future__ import annotations

import base64
from copy import deepcopy
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time
from typing import Any, Mapping

import devroom_vm_windows_login as login


GROUP_TASK_ID = login.GROUP_TASK_ID
GROUP_KIND = login.GROUP_WORKLOAD_KIND
GROUP_ID = "windows-winlab-session1-w01-w07"
LIVE_GROUP_TASK_ID = login.LIVE_GROUP_TASK_ID
LIVE_GROUP_ID = "windows-winlab-lean-live-group-attempt1"
GROUP_REVISION = 1
RAW_PACKET_SHA256 = "1ffb03ac65604d6a2c3f405b346b13de3185406db4a09399de8c7cd30a2d6d87"
ADMISSION_CANONICAL_SHA256 = "cc4d356a6a0c3abd148ea9cb7145d6aae5e22d5cb2a7acc0ec70466d5f7684a9"
W04_REASON = (
    "No reviewed task-scoped SID-bound DeepSeek broker/credential route is "
    "integrated; no credential is read, copied, logged, or injected."
)

LOGIN_CASE_ID = "W03"
GUI_CASE_ID = "W05"
DEEPSEEK_CASE_ID = "W04"
CASE_ORDER = (LOGIN_CASE_ID, GUI_CASE_ID, DEEPSEEK_CASE_ID)
LIVE_CASE_ORDER = (GUI_CASE_ID, LOGIN_CASE_ID, DEEPSEEK_CASE_ID)

GROUP_TASK_JOURNAL = "windows-group-journal.json"
W03_CASE_RECEIPT = "W03-case-receipt.json"
W05_CASE_RECEIPT = "W05-case-receipt.json"
W04_CASE_RECEIPT = "W04-case-receipt.json"
GROUP_RESULT = login.RESULT_ARTIFACT

GROUP_CASE_SCOPE_RELATIVE = "controller/group-case.json"
GROUP_RUNNER_RELATIVE = "controller/run-gui-case.ps1"
GUI_RECEIPT_RELATIVE = "reports/cases/W05/receipt.json"
GUI_CAPTURE_RELATIVE = "reports/cases/W05/capture.png"

ELECTRON = (
    r"C:\Users\RoomSampleUser\AppData\Local\PhongDevWorker\toolchains"
    r"\completion\electron\45.7.0\electron.exe"
)
ELECTRON_SHA256 = "bbd82a46939f7164ffe6bfbe95160383b5d8de267b54b0faf4a7b157d19cdf79"
ELECTRON_PE = "0xAA64"
FIXTURE_NAME = "pdx-windows-group-electron-v1"
FIXTURE_TITLE = "PDX Windows Group Electron Fixture"
FIXTURE_AUTOMATION_ID = "fixture-action"

FIXTURE_DIR = Path(__file__).with_name("devroom_vm_windows_group_fixtures")
FIXTURE_FILES = {
    "fixture/package.json": ("package.json", "8b4edf82b7cc1526e149523ef9a2388fd9838df8ffc029acc4d1e4d7e34d766e"),
    "fixture/preload.js": ("preload.js", "ed011fefdb4164f44db82353a53a5d741758b5b7c574c0dcc65833e725566e63"),
    "fixture/index.html": ("index.html", "f288d6a0b83c2d1c7677d922d3e88bf4c69d4d4e1a04ff552e47f4861d427667"),
    "fixture/main.js": ("main.js", "43799698afbd4b74451436c48f6d01efa15ebf123cbe5535367bf68ee9eca1b1"),
    GROUP_RUNNER_RELATIVE: ("run-gui-case.ps1", "17d63940fab0b13b2e09825c493dcd5a5dc13f7a724a6ad540b09b0c74fc6dd4"),
}
MAX_GROUP_FILE_BYTES = 1024 * 1024
MAX_GUI_RECEIPT_BYTES = 256 * 1024
MAX_GUI_CAPTURE_BYTES = 8 * 1024 * 1024

COMPONENT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
CASE_ERROR_RE = re.compile(r"[A-Z0-9_]{1,128}\Z")
SECRET_FIELD_RE = re.compile(
    r"(?i)(?:^|_)(?:api[_-]?key|authorization|credential|password|private[_-]?key|secret|token)(?:$|_)"
)

GROUP_UPLOAD_SCRIPT = r"""# WINDOWS_GROUP_UPLOAD
$ErrorActionPreference='Stop'
$job='__JOB__'
$root='__ROOT__'
if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'QGA_SYSTEM_REQUIRED'}
if($job -notmatch '^pdx-win-work-[a-f0-9]{32}$' -or
   $root -cne ('C:\Users\Public\Documents\PDX-WINDOWS-WORKLOAD\'+$job)){throw 'WINDOWS_GROUP_UPLOAD_SCOPE'}
if(([IO.File]::ReadAllText((Join-Path $root '.pdx-owner'))).Trim() -cne $job){throw 'WINDOWS_GROUP_OWNER_MARKER'}
$entry=([Console]::ReadLine()|ConvertFrom-Json)
$relative=[string]$entry.relative_path
$allowed=@('fixture/package.json','fixture/preload.js','fixture/index.html','fixture/main.js',
    'controller/run-gui-case.ps1','controller/group-case.json')
if($relative -cnotin $allowed){throw 'WINDOWS_GROUP_UPLOAD_PATH_REJECTED'}
$path=Join-Path $root ($relative.Replace('/','\'))
$parent=Split-Path -Parent $path
if(!(Test-Path -LiteralPath $parent -PathType Container)){
    $null=New-Item -ItemType Directory -Path $parent
}
if((Get-Item -LiteralPath $parent).Attributes -band [IO.FileAttributes]::ReparsePoint){
    throw 'WINDOWS_GROUP_UPLOAD_PARENT_REPARSE'
}
$payload=[Convert]::FromBase64String([string]$entry.data)
if($payload.Length -lt 1 -or $payload.Length -gt 1048576){throw 'WINDOWS_GROUP_UPLOAD_SIZE'}
$digest=([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($payload))).Replace('-','').ToLowerInvariant()
if($digest -cne [string]$entry.sha256){throw 'WINDOWS_GROUP_UPLOAD_DIGEST'}
if(Test-Path -LiteralPath $path){
    $item=Get-Item -LiteralPath $path
    if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'WINDOWS_GROUP_UPLOAD_REPARSE'}
    if($item.Length -ne $payload.Length -or
       (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $digest){
        throw 'WINDOWS_GROUP_UPLOAD_CONFLICT'
    }
    $created=$false
} else {
    $file=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {$file.Write($payload,0,$payload.Length);$file.Flush($true)} finally {$file.Dispose()}
    $created=$true
}
[ordered]@{job_id=$job;bytes=$payload.Length;sha256=$digest;created=$created}|ConvertTo-Json -Compress
"""


GUI_DISPATCH_SCRIPT = r"""# WINDOWS_GROUP_GUI_DISPATCH
$ErrorActionPreference='Stop'
$job='__JOB__'
$root='__ROOT__'
$expectedSession=__SESSION__
if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'QGA_SYSTEM_REQUIRED'}
if($job -notmatch '^pdx-win-work-[a-f0-9]{32}$' -or
   $root -cne ('C:\Users\Public\Documents\PDX-WINDOWS-WORKLOAD\'+$job)){throw 'WINDOWS_GROUP_GUI_SCOPE'}
if(([IO.File]::ReadAllText((Join-Path $root '.pdx-owner'))).Trim() -cne $job){throw 'WINDOWS_GROUP_OWNER_MARKER'}
$u=Get-CimInstance Win32_UserAccount -Filter "Name='RoomSampleUser' AND LocalAccount=True"
$desktop=(Get-CimInstance Win32_ComputerSystem).UserName
$sessions=@(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" | Where-Object {
    $_.SessionId -eq $expectedSession -and
    (Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid).Sid -eq $u.SID
})
if($sessions.Count -ne 1 -or $desktop -ine ($u.Domain+'\'+$u.Name)){throw 'EXACT_LAB_SESSION_REQUIRED'}
$runner=Join-Path $root 'controller\run-gui-case.ps1'
$main=Join-Path $root 'fixture\main.js'
$scope=Join-Path $root 'controller\group-case.json'
foreach($path in @($runner,$main,$scope)){
    if(!(Test-Path -LiteralPath $path -PathType Leaf)){throw 'WINDOWS_GROUP_GUI_STAGE_MISSING'}
}
$taskName='PDX-'+$job+'-W05'
$journal=Join-Path $root 'controller\gui-dispatch.json'
if(Test-Path -LiteralPath $journal){
    if(Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue){
        [ordered]@{dispatched=$true;created=$false;session_id=$expectedSession;task_name=$taskName}|ConvertTo-Json -Compress
        exit 0
    }
    throw 'WINDOWS_GROUP_GUI_DISPATCH_AMBIGUOUS'
}
if(Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue){throw 'WINDOWS_GROUP_GUI_TASK_EXISTS'}
$output=Join-Path $root 'reports\cases\W05'
$null=New-Item -ItemType Directory -Path $output
$value=[ordered]@{schema_version=1;job_id=$job;case_id='W05';task_name=$taskName;
    session_id=$expectedSession;runner_sha256='__RUNNER_SHA__'}
[IO.File]::WriteAllText($journal,($value|ConvertTo-Json -Compress),[Text.UTF8Encoding]::new($false))
$arguments='-NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "'+$runner+'" -Root "'+$root+'" -OutputDir "'+$output+'"'
$action=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
    -Argument $arguments -WorkingDirectory $root
$principal=New-ScheduledTaskPrincipal -UserId $desktop -LogonType Interactive -RunLevel Limited
$settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds 120) `
    -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$null=Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings
Start-ScheduledTask -TaskName $taskName
[ordered]@{dispatched=$true;created=$true;session_id=$expectedSession;task_name=$taskName}|ConvertTo-Json -Compress
"""


GUI_STATUS_SCRIPT = r"""# WINDOWS_GROUP_GUI_STATUS
$ErrorActionPreference='Stop'
$job='__JOB__'
$root='__ROOT__'
if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'QGA_SYSTEM_REQUIRED'}
if($job -notmatch '^pdx-win-work-[a-f0-9]{32}$' -or
   $root -cne ('C:\Users\Public\Documents\PDX-WINDOWS-WORKLOAD\'+$job)){throw 'WINDOWS_GROUP_GUI_SCOPE'}
$taskName='PDX-'+$job+'-W05'
$task=Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
$path=Join-Path $root 'reports\cases\W05\receipt.json'
$item=Get-Item -LiteralPath $path -ErrorAction SilentlyContinue
$ready=$false
$hash=$null
if($item){
    if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
       $item.Length -le 0 -or $item.Length -gt 262144){throw 'WINDOWS_GROUP_GUI_RECEIPT_INVALID'}
    $hash=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    $ready=$true
}
$state=if($task){[string]$task.State}else{'Missing'}
$taskInfo=if($task){Get-ScheduledTaskInfo -TaskName $taskName -ErrorAction Stop}else{$null}
$lastResult=if($taskInfo){[long]$taskInfo.LastTaskResult}else{$null}
$hasRun=[bool]($taskInfo -and $taskInfo.LastRunTime.Year -gt 2000)
[ordered]@{state=$state;has_receipt=$ready;receipt_sha256=$hash;last_task_result=$lastResult;has_run=$hasRun}|ConvertTo-Json -Compress
"""


LIVE_QUIESCENCE_SCRIPT = r"""# LEAN_WINDOWS_LIVE_GROUP_QUIESCENCE
$ErrorActionPreference='Stop'
$job='__JOB__'
$root='__ROOT__'
if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'QGA_SYSTEM_REQUIRED'}
if($job -notmatch '^pdx-win-work-[a-f0-9]{32}$' -or
   $root -cne ('C:\Users\Public\Documents\PDX-WINDOWS-WORKLOAD\'+$job)){throw 'LEAN_GROUP_QUIESCENCE_SCOPE'}
$owner=Join-Path $root '.pdx-owner'
$rootInfo=Get-Item -LiteralPath $root -Force
$ownerInfo=Get-Item -LiteralPath $owner -Force
if(-not $rootInfo.PSIsContainer -or $ownerInfo.PSIsContainer -or
   ($rootInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
   ($ownerInfo.Attributes -band [IO.FileAttributes]::ReparsePoint)){
    throw 'LEAN_GROUP_QUIESCENCE_REPARSE'
}
$ownerMatches=(([IO.File]::ReadAllText($owner)).Trim() -ceq $job)
$taskNames=@(('PDX-'+$job),('PDX-'+$job+'-W05'))
$tasks=@($taskNames|ForEach-Object {Get-ScheduledTask -TaskName $_ -ErrorAction SilentlyContinue}|Where-Object {$_})
$w03Task=$tasks|Where-Object {$_.TaskName -eq ('PDX-'+$job)}|Select-Object -First 1
$w05Task=$tasks|Where-Object {$_.TaskName -eq ('PDX-'+$job+'-W05')}|Select-Object -First 1
$w03State=if($w03Task){[string]$w03Task.State}else{'Missing'}
$w05State=if($w05Task){[string]$w05Task.State}else{'Missing'}
$states=@($tasks|Where-Object {$_.State -in @('Running','Queued')})
$processes=@(Get-CimInstance Win32_Process | Where-Object {
    $_.CommandLine -and $_.CommandLine.IndexOf($root,[StringComparison]::OrdinalIgnoreCase) -ge 0
})
$directories=[Collections.Generic.Stack[string]]::new()
$directories.Push($root)
$files=[Collections.Generic.List[System.IO.FileInfo]]::new()
$entryCount=0
while($directories.Count){
    $directory=$directories.Pop()
    Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop | ForEach-Object {
        if(++$entryCount -gt 4096){throw 'LEAN_GROUP_QUIESCENCE_MANIFEST_LIMIT'}
        if($_.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'LEAN_GROUP_QUIESCENCE_REPARSE'}
        if($_.PSIsContainer){$directories.Push($_.FullName)}
        else {$files.Add($_)}
    }
}
$manifest=[Text.StringBuilder]::new()
foreach($file in ($files | Sort-Object FullName)){
    $relative=$file.FullName.Substring($root.Length).TrimStart('\')
    [void]$manifest.Append($relative).Append('|').Append($file.Length).Append('|').AppendLine([string]$file.LastWriteTimeUtc.Ticks)
}
$bytes=[Text.UTF8Encoding]::new($false,$true).GetBytes($manifest.ToString())
$sha=[Security.Cryptography.SHA256]::Create()
try {$manifestSha=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLowerInvariant()}
finally {$sha.Dispose()}
[ordered]@{
    schema_version=1
    job_id=$job
    w03_state=$w03State
    w05_state=$w05State
    active_task_count=$states.Count
    rooted_process_count=$processes.Count
    owner_marker_matches=[bool]$ownerMatches
    manifest_entries=$files.Count
    manifest_sha256=$manifestSha
}|ConvertTo-Json -Compress
"""


GROUP_CLEANUP_SCRIPT = r"""# WINDOWS_GROUP_CLEANUP
$ErrorActionPreference='Stop'
$job='__JOB__'
$root='__ROOT__'
if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'QGA_SYSTEM_REQUIRED'}
if($job -notmatch '^pdx-win-work-[a-f0-9]{32}$' -or
   $root -cne ('C:\Users\Public\Documents\PDX-WINDOWS-WORKLOAD\'+$job)){throw 'WINDOWS_GROUP_CLEANUP_SCOPE'}
$taskNames=@(('PDX-'+$job),('PDX-'+$job+'-W05'))
if(!(Test-Path -LiteralPath $root)){
    [ordered]@{job_id=$job;root_absent=$true;removed=$false;processes_absent=$true;
        owned_tasks_absent=($taskNames|ForEach-Object {!([bool](Get-ScheduledTask -TaskName $_ -ErrorAction SilentlyContinue))}|Where-Object {!$_}).Count -eq 0}|
        ConvertTo-Json -Compress
    exit 0
}
if(([IO.File]::ReadAllText((Join-Path $root '.pdx-owner'))).Trim() -cne $job){
    throw 'WINDOWS_GROUP_CLEANUP_OWNER'
}
$tasks=@($taskNames|ForEach-Object {Get-ScheduledTask -TaskName $_ -ErrorAction SilentlyContinue}|Where-Object {$_})
if(@($tasks|Where-Object {$_.State -in @('Running','Queued')}).Count -ne 0){
    [ordered]@{job_id=$job;root_absent=$false;removed=$false;processes_absent=$false;
        owned_tasks_absent=$false}|ConvertTo-Json -Compress
    exit 0
}
$processes=@(Get-CimInstance Win32_Process | Where-Object {
    $_.CommandLine -and $_.CommandLine.IndexOf($root,[StringComparison]::OrdinalIgnoreCase) -ge 0
})
if($processes.Count -ne 0){
    [ordered]@{job_id=$job;root_absent=$false;removed=$false;processes_absent=$false;
        owned_tasks_absent=$false}|ConvertTo-Json -Compress
    exit 0
}
foreach($task in $tasks){Unregister-ScheduledTask -TaskName $task.TaskName -Confirm:$false}
$pending=@($root)
while($pending.Count){
    $parent=$pending[0]
    $pending=@($pending|Select-Object -Skip 1)
    foreach($item in (Get-ChildItem -LiteralPath $parent -Force)){
        if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'WINDOWS_GROUP_CLEANUP_REPARSE'}
        if($item.PSIsContainer){$pending+=$item.FullName}
    }
}
Remove-Item -LiteralPath $root -Recurse -Force
$remainingTasks=@($taskNames|ForEach-Object {Get-ScheduledTask -TaskName $_ -ErrorAction SilentlyContinue}|Where-Object {$_})
[ordered]@{job_id=$job;root_absent=!(Test-Path -LiteralPath $root);removed=$true;
    processes_absent=$true;owned_tasks_absent=($remainingTasks.Count -eq 0)}|ConvertTo-Json -Compress
"""


class WindowsGroupError(login.WindowsLoginError):
    """Typed fail-closed group error."""


def _canonical(value: Any) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        + "\n"
    ).encode("utf-8")


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _object(value: Any, code: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise WindowsGroupError(code)
    return value


def _case_by_id(cases: Any, case_id: str) -> Mapping[str, Any]:
    if not isinstance(cases, list):
        raise WindowsGroupError("WINDOWS_GROUP_CASES_INVALID")
    matches = [case for case in cases if isinstance(case, Mapping) and case.get("case_id") == case_id]
    if len(matches) != 1:
        raise WindowsGroupError("WINDOWS_GROUP_CASES_INVALID")
    return matches[0]


def _assert_no_secrets(value: Any) -> None:
    if value is None or isinstance(value, (str, int, float, bool)):
        return
    if isinstance(value, bytes):
        raise WindowsGroupError("WINDOWS_GROUP_CREDENTIAL_MATERIAL_FORBIDDEN")
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str) or SECRET_FIELD_RE.search(key):
                raise WindowsGroupError("WINDOWS_GROUP_CREDENTIAL_MATERIAL_FORBIDDEN")
            _assert_no_secrets(item)
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _assert_no_secrets(item)
        return
    raise WindowsGroupError("WINDOWS_GROUP_CREDENTIAL_MATERIAL_FORBIDDEN")


def validate_group_workload(workload: Mapping[str, Any]) -> dict[str, Any]:
    value = _object(workload, "WINDOWS_GROUP_WORKLOAD_INVALID")
    _assert_no_secrets(value)
    if (
        set(value) != {"kind", "revision", "group_id", "lineage", "cases", "end_of_group"}
        or value.get("kind") != GROUP_KIND
        or value.get("revision") != GROUP_REVISION
        or value.get("group_id") not in {GROUP_ID, LIVE_GROUP_ID}
    ):
        raise WindowsGroupError("WINDOWS_GROUP_WORKLOAD_INVALID")
    lineage = _object(value.get("lineage"), "WINDOWS_GROUP_LINEAGE_INVALID")
    if set(lineage) != {
        "original_task_id",
        "raw_packet_sha256",
        "admission_canonical_sha256",
        "raw_and_canonical_are_distinct",
        "preserve_original_packet",
    } or lineage != {
        "original_task_id": login.TASK_ID,
        "raw_packet_sha256": RAW_PACKET_SHA256,
        "admission_canonical_sha256": ADMISSION_CANONICAL_SHA256,
        "raw_and_canonical_are_distinct": True,
        "preserve_original_packet": True,
    }:
        raise WindowsGroupError("WINDOWS_GROUP_LINEAGE_INVALID")
    cases = value.get("cases")
    if not isinstance(cases, list) or len(cases) != 3:
        raise WindowsGroupError("WINDOWS_GROUP_CASES_INVALID")
    if [case.get("case_id") if isinstance(case, Mapping) else None for case in cases] != list(CASE_ORDER):
        raise WindowsGroupError("WINDOWS_GROUP_CASE_ORDER")
    w03 = _case_by_id(cases, LOGIN_CASE_ID)
    if w03 != {
        "case_id": LOGIN_CASE_ID,
        "kind": "LOGIN_NATIVE_C",
        "required": True,
        "provider": "openai-login",
        "oracle_id": login.ORACLE_ID,
    }:
        raise WindowsGroupError("WINDOWS_GROUP_W03_INVALID")
    w05 = _case_by_id(cases, GUI_CASE_ID)
    expected_w05 = {
        "case_id": GUI_CASE_ID,
        "kind": "ELECTRON_UIA_GUI",
        "required": True,
        "fixture": {
            "name": FIXTURE_NAME,
            "title": FIXTURE_TITLE,
            "automation_id": FIXTURE_AUTOMATION_ID,
            "electron_sha256": ELECTRON_SHA256,
            "electron_pe_machine": ELECTRON_PE,
        },
        "initial_state": "READY",
        "final_state": "PASS",
    }
    if w05 != expected_w05:
        raise WindowsGroupError("WINDOWS_GROUP_W05_INVALID")
    w04 = _case_by_id(cases, DEEPSEEK_CASE_ID)
    if w04 != {
        "case_id": DEEPSEEK_CASE_ID,
        "kind": "DEEPSEEK_NATIVE_C",
        "required": False,
        "status": "OFFLINE_BLOCKED",
        "attempted": False,
        "reason": W04_REASON,
    }:
        raise WindowsGroupError("WINDOWS_GROUP_W04_OFFLINE_ONLY")
    if value.get("end_of_group") != {
        "run_last": True,
        "cleanup_owned": True,
        "release_recommendation_only": True,
    }:
        raise WindowsGroupError("WINDOWS_GROUP_END_POLICY_INVALID")
    return deepcopy(dict(value))


def validate_packet(packet: Mapping[str, Any]) -> dict[str, Any]:
    login.validate_packet(packet)
    if not login.is_group_packet(packet):
        raise WindowsGroupError("WINDOWS_GROUP_OPT_IN_REQUIRED")
    vm_job = _object(packet.get("vm_job"), "WINDOWS_GROUP_PACKET_INVALID")
    workload = _object(vm_job.get("workload"), "WINDOWS_GROUP_WORKLOAD_INVALID")
    return validate_group_workload(workload)


def load_fixture_files() -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    for relative, (name, expected) in FIXTURE_FILES.items():
        path = FIXTURE_DIR / name
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            raise WindowsGroupError("WINDOWS_GROUP_FIXTURE_FILE")
        payload = path.read_bytes()
        if not 0 < len(payload) <= MAX_GROUP_FILE_BYTES or _sha256(payload) != expected:
            raise WindowsGroupError("WINDOWS_GROUP_FIXTURE_DIGEST")
        result[relative] = payload
    return result


def _atomic_write(directory: str | os.PathLike[str], name: str, payload: bytes) -> dict[str, Any]:
    if not COMPONENT_RE.fullmatch(name):
        raise WindowsGroupError("WINDOWS_GROUP_OUTPUT_NAME")
    root = Path(directory)
    root.mkdir(parents=True, exist_ok=True)
    metadata = root.lstat()
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise WindowsGroupError("WINDOWS_GROUP_OUTPUT_DIRECTORY")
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


def _case_scope(
    request_scope: Mapping[str, Any], case_id: str, group_id: str = GROUP_ID
) -> dict[str, Any]:
    return {
        "project_id": request_scope["project_id"],
        "task_id": request_scope["task_id"],
        "attempt": request_scope["attempt"],
        "reservation_id": request_scope["reservation_id"],
        "vm_uuid": request_scope["vm_uuid"],
        "packet_sha256": request_scope["packet_sha256"],
        "group_id": group_id,
        "case_id": case_id,
    }


def case_launch_allowed(outcomes: list[Mapping[str, Any]], next_case_id: str) -> bool:
    """Continue only after an exact Windows Login job has a terminal receipt."""
    if next_case_id != GUI_CASE_ID:
        return False
    case = next((item for item in outcomes if item.get("case_id") == LOGIN_CASE_ID), {})
    receipt = case.get("receipt")
    if isinstance(receipt, Mapping) and receipt.get("source") == "scheduled-task-wrapper":
        return receipt.get("exit_code") == 90
    return (
        case.get("status") in {"PASS", "FAILED"}
        and isinstance(receipt, Mapping)
        and receipt.get("state") in {"succeeded", "failed", "oracles_failed"}
    )


def _wait_for_receipt(
    binding: login.WindowsLoginBinding,
    bound: login.BoundJob,
    *,
    clock: Any,
    sleep: Any,
    timeout: int,
) -> tuple[str, Mapping[str, Any] | None, str | None]:
    deadline = clock() + timeout
    while True:
        try:
            status = binding.inspect(bound, decode_receipt=False)
        except login.WindowsLoginError as error:
            if not error.retryable:
                return "FAILED", None, error.code
            if clock() >= deadline:
                return "TIMEOUT", None, "WINDOWS_GROUP_RECEIPT_TIMEOUT"
            sleep(min(1.0, max(0.0, deadline - clock())))
            continue
        code = status.get("last_task_result")
        is_successor = getattr(getattr(bound, "reservation", None), "task_id", None) == LIVE_GROUP_TASK_ID
        ended = status["state"] in {"Ready", "Disabled"} and not status["has_receipt"]
        if ended and type(code) is int and (
            (is_successor and status.get("has_run") is True)
            or (not is_successor and code in {90, 91, 92})
        ):
            terminal = {"state": "failed", "source": "scheduled-task-wrapper", "exit_code": code}
            reason = f"WINDOWS_WRAPPER_EXIT_{code}" if code in {90, 91, 92} else f"WINDOWS_SCHEDULED_EXIT_{code}"
            return "FAILED", terminal, reason
        if status["has_receipt"]:
            try:
                receipt = binding.inspect(bound)["receipt"]
            except login.WindowsLoginError as error:
                if error.retryable and clock() < deadline:
                    sleep(min(1.0, max(0.0, deadline - clock())))
                    continue
                return "FAILED", None, error.code
            if status["state"] not in {"Ready", "Disabled"}:
                if clock() >= deadline:
                    return "TIMEOUT", receipt, "WINDOWS_GROUP_TASK_STILL_ACTIVE"
                sleep(min(1.0, max(0.0, deadline - clock())))
                continue
            if receipt.get("state") == "succeeded":
                return "PASS", receipt, None
            return "FAILED", receipt, str(receipt.get("error_code") or "WINDOWS_GROUP_PROCESS_FAILED")
        if clock() >= deadline:
            return "TIMEOUT", None, "WINDOWS_GROUP_RECEIPT_TIMEOUT"
        sleep(min(1.0, max(0.0, deadline - clock())))


def _read_scheduled_launch(
    binding: login.WindowsLoginBinding,
    bound: login.BoundJob,
    *,
    expected_scope: Mapping[str, Any],
) -> Mapping[str, Any] | None:
    """Pull the bounded parent receipt before cleanup removes the job root."""
    try:
        payload = binding._file_pull(
            bound.root + r"\reports\scheduled-launch.json", timeout=45
        )
    except Exception:
        return None
    if not 0 < len(payload) <= 65536:
        raise WindowsGroupError("WINDOWS_SCHEDULED_LAUNCH_RECEIPT_INVALID")
    try:
        receipt = _object(
            json.loads(payload.decode("utf-8")),
            "WINDOWS_SCHEDULED_LAUNCH_RECEIPT_INVALID",
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise WindowsGroupError("WINDOWS_SCHEDULED_LAUNCH_RECEIPT_INVALID") from error
    _assert_no_secrets(receipt)
    if (
        receipt.get("schema_version") != 1
        or receipt.get("kind") != "windows_scheduled_launch_receipt_v1"
        or receipt.get("scope") != dict(expected_scope)
        or receipt.get("job_id") != bound.job_id
        or receipt.get("session_id") != bound.session_id
        or not login.SID_RE.fullmatch(str(receipt.get("sid", "")))
        or receipt.get("state") not in {"STARTED", "SUCCEEDED", "FAILED"}
        or type(receipt.get("child_exit_code")) is not int
        or not isinstance(receipt.get("stdout_sha256"), str)
        or not SHA256_RE.fullmatch(receipt["stdout_sha256"])
        or not isinstance(receipt.get("stderr_sha256"), str)
        or not SHA256_RE.fullmatch(receipt["stderr_sha256"])
    ):
        raise WindowsGroupError("WINDOWS_SCHEDULED_LAUNCH_RECEIPT_INVALID")
    return {
        "sha256": _sha256(payload),
        "receipt": dict(receipt),
    }


def validate_gui_receipt(
    receipt: Mapping[str, Any],
    capture: bytes,
    *,
    expected_scope: Mapping[str, Any],
    session_id: int,
    actor_sid: str,
) -> dict[str, Any]:
    value = _object(receipt, "WINDOWS_GROUP_GUI_RECEIPT_INVALID")
    _assert_no_secrets(value)
    actor = _object(value.get("actor"), "WINDOWS_GROUP_GUI_ACTOR_INVALID")
    fixture = _object(value.get("fixture"), "WINDOWS_GROUP_GUI_FIXTURE_INVALID")
    cleanup = _object(value.get("cleanup"), "WINDOWS_GROUP_GUI_CLEANUP_INVALID")
    privacy = _object(value.get("privacy"), "WINDOWS_GROUP_GUI_PRIVACY_INVALID")
    if actor.get("session_id") != session_id:
        raise WindowsGroupError("WINDOWS_GROUP_FOREIGN_SESSION_DENIED")
    if actor.get("account") != login.ACCOUNT or actor.get("sid") != actor_sid:
        raise WindowsGroupError("WINDOWS_GROUP_GUI_ACTOR_INVALID")
    if (
        actor.get("interactive") is not True
        or actor.get("elevated") is not False
        or actor.get("desktop") != login.DESKTOP
    ):
        raise WindowsGroupError("WINDOWS_GROUP_GUI_ACTOR_INVALID")
    if (
        fixture != {
            "name": FIXTURE_NAME,
            "title": FIXTURE_TITLE,
            "electron_sha256": ELECTRON_SHA256,
            "electron_pe_machine": ELECTRON_PE,
        }
        or value.get("scope") != expected_scope
    ):
        raise WindowsGroupError("WINDOWS_GROUP_GUI_SCOPE_OR_FIXTURE")
    status = value.get("status")
    error_code = value.get("error_code")
    if status == "BLOCKED":
        if (
            not isinstance(error_code, str)
            or not CASE_ERROR_RE.fullmatch(error_code)
            or value.get("initial_state") not in {"NOT_REACHED", "READY"}
            or value.get("final_state") != "NOT_REACHED"
            or cleanup.get("owned_processes_absent") is not True
        ):
            raise WindowsGroupError("WINDOWS_GROUP_GUI_BLOCKED_RECEIPT")
        return {
            "status": "BLOCKED",
            "error_code": error_code,
            "checks": {"typed_blocker": True, "cleanup": True},
        }
    process = _object(value.get("process"), "WINDOWS_GROUP_GUI_PROCESS_INVALID")
    input_route = _object(value.get("input"), "WINDOWS_GROUP_GUI_INPUT_INVALID")
    capture_receipt = _object(value.get("capture"), "WINDOWS_GROUP_GUI_CAPTURE_INVALID")
    capture_sha = _sha256(capture)
    checks = {
        "receipt": value.get("schema_version") == 1
        and value.get("case_id") == GUI_CASE_ID
        and value.get("kind") == "ELECTRON_UIA_GUI"
        and status == "PASS"
        and error_code is None,
        "initial_state": value.get("initial_state") == "READY",
        "final_state": value.get("final_state") == "PASS",
        "process": type(process.get("pid")) is int
        and process["pid"] > 0
        and type(process.get("hwnd")) is int
        and process["hwnd"] > 0
        and process.get("title") == FIXTURE_TITLE
        and process.get("exited") is True
        and process.get("exit_code") == 0,
        "input": input_route.get("route") == "Windows.UI.Automation"
        and input_route.get("automation_id") == FIXTURE_AUTOMATION_ID
        and input_route.get("invoked") is True,
        "capture": capture_receipt.get("path") == "capture.png"
        and capture_receipt.get("bytes") == len(capture)
        and capture_receipt.get("sha256") == capture_sha
        and capture.startswith(b"\x89PNG\r\n\x1a\n")
        and 8 < len(capture) <= MAX_GUI_CAPTURE_BYTES,
        "cleanup": cleanup.get("owned_processes_absent") is True,
        "privacy": set(privacy) == {
            "credentials_used",
            "external_services_used",
            "host_foreground_used",
        }
        and all(item is False for item in privacy.values()),
    }
    if not all(checks.values()):
        raise WindowsGroupError("WINDOWS_GROUP_GUI_PASS_UNPROVEN")
    return {
        "status": "PASS",
        "checks": checks,
        "pid": process["pid"],
        "hwnd": process["hwnd"],
        "capture_sha256": capture_sha,
    }


def build_group_result(
    *,
    scope: Mapping[str, Any],
    case_receipts: list[Mapping[str, Any]],
    cleanup: str,
    execution_observed: bool,
    error_code: str | None = None,
    group_id: str = GROUP_ID,
) -> dict[str, Any]:
    statuses = {
        item.get("case_id"): item.get("status")
        for item in case_receipts
        if isinstance(item, Mapping)
    }
    required_pass = all(statuses.get(case_id) == "PASS" for case_id in (LOGIN_CASE_ID, GUI_CASE_ID))
    w04_offline = statuses.get(DEEPSEEK_CASE_ID) == "OFFLINE_BLOCKED"
    passed = bool(execution_observed and required_pass and w04_offline and cleanup == "PASS")
    failing_error = next(
        (
            item.get("error_code")
            for item in case_receipts
            if isinstance(item, Mapping)
            and item.get("case_id") in {LOGIN_CASE_ID, GUI_CASE_ID}
            and item.get("status") != "PASS"
            and isinstance(item.get("error_code"), str)
        ),
        None,
    )
    return {
        "schema_version": 1,
        "kind": "windows_guest_group_result_v1",
        "task_id": scope.get("task_id"),
        "attempt": scope.get("attempt"),
        "provider": "openai-login",
        "group_id": group_id,
        "scope": deepcopy(dict(scope)),
        "runtime_state": "READY_FOR_REVIEW" if passed else "DORMANT",
        "dispatch_enabled": False,
        "live_claim": passed,
        "passed": passed,
        "cleanup": cleanup,
        "stop_state": "CONTROLLER_OWNS_STOP",
        "release_performed": False,
        "release_recommendation": (
            "RETURN_LEASE_TO_SCHEDULER" if passed else "HOLD_FOR_REVIEW"
        ),
        "case_receipts": [deepcopy(dict(item)) for item in case_receipts],
        "error_code": None
        if passed
        else (error_code or failing_error or "WINDOWS_GROUP_REQUIRED_CASE_FAILED"),
        "preserved": [
            "MSVC",
            "Windows SDK",
            "Codex CLI",
            "ChatGPT login profile",
            "installed Qt/Electron/toolchains",
        ],
    }


def _stage_group_file(
    binding: login.WindowsLoginBinding,
    bound: login.BoundJob,
    relative: str,
    payload: bytes,
) -> Mapping[str, Any]:
    digest = _sha256(payload)
    if relative not in GROUP_UPLOAD_ALLOWLIST or not 0 < len(payload) <= MAX_GROUP_FILE_BYTES:
        raise WindowsGroupError("WINDOWS_GROUP_STAGE_SCOPE")
    control = _canonical(
        {
            "relative_path": relative,
            "data": base64.b64encode(payload).decode("ascii"),
            "sha256": digest,
        }
    )
    raw = binding._qga(
        bound.reservation,
        GROUP_UPLOAD_SCRIPT.replace("__JOB__", bound.job_id).replace("__ROOT__", bound.root),
        data=control,
        timeout=45,
    )
    if raw.get("job_id") != bound.job_id or raw.get("bytes") != len(payload) or raw.get("sha256") != digest:
        raise WindowsGroupError("WINDOWS_GROUP_UPLOAD_RECEIPT_INVALID")
    return dict(raw)


GROUP_UPLOAD_ALLOWLIST = frozenset(FIXTURE_FILES) | {GROUP_CASE_SCOPE_RELATIVE}


def _dispatch_gui(binding: login.WindowsLoginBinding, bound: login.BoundJob) -> Mapping[str, Any]:
    raw = binding._qga(
        bound.reservation,
        GUI_DISPATCH_SCRIPT.replace("__JOB__", bound.job_id)
        .replace("__ROOT__", bound.root)
        .replace("__SESSION__", str(bound.session_id))
        .replace("__RUNNER_SHA__", FIXTURE_FILES[GROUP_RUNNER_RELATIVE][1]),
        timeout=60,
    )
    if (
        raw.get("dispatched") is not True
        or raw.get("session_id") != bound.session_id
        or type(raw.get("created")) is not bool
    ):
        raise WindowsGroupError("WINDOWS_GROUP_GUI_START_UNCERTAIN", retryable=True)
    return dict(raw)


def _wait_for_gui(
    binding: login.WindowsLoginBinding,
    bound: login.BoundJob,
    *,
    clock: Any,
    sleep: Any,
    timeout: int,
) -> tuple[str, Mapping[str, Any] | None, bytes | None, str | None]:
    deadline = clock() + timeout
    while True:
        try:
            raw = binding._qga(
                bound.reservation,
                GUI_STATUS_SCRIPT.replace("__JOB__", bound.job_id).replace(
                    "__ROOT__", bound.root
                ),
                timeout=35,
            )
        except login.WindowsLoginError as error:
            if not error.retryable:
                return "FAILED", None, None, error.code
            if clock() >= deadline:
                return "TIMEOUT", None, None, "WINDOWS_GROUP_GUI_RECEIPT_TIMEOUT"
            sleep(min(1.0, max(0.0, deadline - clock())))
            continue
        if raw.get("has_receipt") is True:
            if raw.get("state") in {"Running", "Queued"}:
                if clock() >= deadline:
                    return "TIMEOUT", None, None, "WINDOWS_GROUP_GUI_TASK_STILL_ACTIVE"
                sleep(min(1.0, max(0.0, deadline - clock())))
                continue
            digest = raw.get("receipt_sha256")
            if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
                return "FAILED", None, None, "WINDOWS_GROUP_GUI_RECEIPT_INVALID"
            receipt_path = bound.root + r"\reports\cases\W05\receipt.json"
            try:
                payload = binding._file_pull(receipt_path, timeout=45)
            except Exception:
                return "FAILED", None, None, "WINDOWS_GROUP_GUI_RECEIPT_PULL_FAILED"
            if not 0 < len(payload) <= MAX_GUI_RECEIPT_BYTES or _sha256(payload) != digest:
                return "FAILED", None, None, "WINDOWS_GROUP_GUI_RECEIPT_INVALID"
            try:
                receipt = _object(
                    json.loads(payload.decode("utf-8")),
                    "WINDOWS_GROUP_GUI_RECEIPT_INVALID",
                )
            except (UnicodeDecodeError, json.JSONDecodeError):
                return "FAILED", None, None, "WINDOWS_GROUP_GUI_RECEIPT_INVALID"
            if receipt.get("status") != "PASS":
                return "BLOCKED", receipt, None, str(
                    receipt.get("error_code") or "WINDOWS_GROUP_GUI_BLOCKED"
                )
            try:
                capture = binding._file_pull(
                    bound.root + r"\reports\cases\W05\capture.png", timeout=45
                )
            except Exception:
                return "FAILED", receipt, None, "WINDOWS_GROUP_GUI_CAPTURE_PULL_FAILED"
            if not 0 < len(capture) <= MAX_GUI_CAPTURE_BYTES:
                return "FAILED", receipt, None, "WINDOWS_GROUP_GUI_CAPTURE_INVALID"
            return "PASS", receipt, capture, None
        if (
            getattr(bound.reservation, "task_id", None) == LIVE_GROUP_TASK_ID
            and raw.get("state") in {"Ready", "Disabled"}
            and raw.get("has_run") is True
        ):
            code = raw.get("last_task_result")
            reason = f"WINDOWS_GROUP_GUI_EXIT_{code}" if type(code) is int else "WINDOWS_GROUP_GUI_RESULT_MISSING"
            return "FAILED", None, None, reason
        if clock() >= deadline:
            return "TIMEOUT", None, None, "WINDOWS_GROUP_GUI_RECEIPT_TIMEOUT"
        sleep(min(1.0, max(0.0, deadline - clock())))


def _quiescence_probe(
    binding: login.WindowsLoginBinding,
    bound: login.BoundJob,
) -> Mapping[str, Any]:
    raw = binding._qga(
        bound.reservation,
        LIVE_QUIESCENCE_SCRIPT.replace("__JOB__", bound.job_id).replace(
            "__ROOT__", bound.root
        ),
        timeout=45,
    )
    digest = raw.get("manifest_sha256")
    if (
        raw.get("schema_version") != 1
        or raw.get("job_id") != bound.job_id
        or type(raw.get("active_task_count")) is not int
        or raw["active_task_count"] < 0
        or type(raw.get("rooted_process_count")) is not int
        or raw["rooted_process_count"] < 0
        or type(raw.get("owner_marker_matches")) is not bool
        or type(raw.get("manifest_entries")) is not int
        or not 0 <= raw["manifest_entries"] <= 4096
        or not isinstance(digest, str)
        or not SHA256_RE.fullmatch(digest)
    ):
        raise WindowsGroupError("WINDOWS_GROUP_QUIESCENCE_RECEIPT_INVALID")
    return dict(raw)


def _wait_for_quiescence(
    binding: login.WindowsLoginBinding,
    bound: login.BoundJob,
    *,
    clock: Any,
    sleep: Any,
    timeout: int = 30,
    settle_seconds: float = 2.0,
) -> tuple[str, Mapping[str, Any] | None, str | None]:
    """Read-only, bounded proof that no owned case writer is still active."""
    deadline = clock() + timeout
    while True:
        first = _quiescence_probe(binding, bound)
        if (
            first["w03_state"] == "Missing"
            and first["w05_state"] in {"Ready", "Disabled"}
            and first["active_task_count"] == 0
            and first["rooted_process_count"] == 0
            and first["owner_marker_matches"] is True
        ):
            sleep(settle_seconds)
            second = _quiescence_probe(binding, bound)
            if (
                second["w03_state"] == "Missing"
                and second["w05_state"] in {"Ready", "Disabled"}
                and second["active_task_count"] == 0
                and second["rooted_process_count"] == 0
                and second["owner_marker_matches"] is True
                and first["manifest_sha256"] == second["manifest_sha256"]
            ):
                return (
                    "PASS",
                    {"first": first, "second": second, "settle_seconds": settle_seconds},
                    None,
                )
        if clock() >= deadline:
            return "FAILED", {"last": first}, "WINDOWS_GROUP_WRITER_NOT_QUIESCENT"
        sleep(min(1.0, max(0.0, deadline - clock())))


def _cleanup_group(binding: login.WindowsLoginBinding, bound: login.BoundJob) -> Mapping[str, Any]:
    raw = binding._qga(
        bound.reservation,
        GROUP_CLEANUP_SCRIPT.replace("__JOB__", bound.job_id).replace(
            "__ROOT__", bound.root
        ),
        timeout=75,
    )
    if (
        raw.get("job_id") != bound.job_id
        or raw.get("root_absent") is not True
        or raw.get("processes_absent") is not True
        or raw.get("owned_tasks_absent") is not True
        or type(raw.get("removed")) is not bool
    ):
        raise WindowsGroupError("WINDOWS_GROUP_CLEANUP_PENDING")
    return dict(raw)


def execute(context: Mapping[str, Any]) -> dict[str, Any]:
    value = _object(context, "WINDOWS_GROUP_CONTEXT_INVALID")
    if not login.CONTEXT_KEYS.issubset(value):
        raise WindowsGroupError("WINDOWS_GROUP_CONTEXT_SLOT_MISSING")
    packet = _object(value["packet"], "WINDOWS_GROUP_CONTEXT_INVALID")
    if packet.get("task_id") == LIVE_GROUP_TASK_ID:
        return _execute_live_group(value, packet)
    workload = validate_packet(packet)
    reservation = _object(value["reservation"], "WINDOWS_GROUP_CONTEXT_INVALID")
    handoff = _object(value["handoff"], "WINDOWS_GROUP_CONTEXT_INVALID")
    boss_binding = _object(value["boss_binding"], "WINDOWS_GROUP_CONTEXT_INVALID")
    fixed_inputs = _object(value["fixed_inputs"], "WINDOWS_GROUP_CONTEXT_INVALID")
    login.validate_lease(packet, reservation, handoff, boss_binding)
    expires_at = value["expires_at"]
    if not isinstance(expires_at, str) or expires_at != packet["vm_job"].get("expires_at"):
        raise WindowsGroupError("WINDOWS_GROUP_PACKET_EXPIRY_INVALID")
    if set(fixed_inputs) != login.FIXED_INPUTS or any(
        not isinstance(fixed_inputs[name], bytes) for name in login.FIXED_INPUTS
    ):
        raise WindowsGroupError("WINDOWS_GROUP_FIXED_INPUT_SCOPE")
    task_id = packet["task_id"]
    config = login._task_config(task_id)
    fixed_pins = {
        login.SOURCE_RELATIVE: config.initial_sha256,
        login.PROMPT_RELATIVE: login.PROMPT_SHA256,
        login.RUNNER_RELATIVE: config.runner_sha256,
        login.WRAPPER_RELATIVE: config.wrapper_sha256,
    }
    if any(_sha256(fixed_inputs[name]) != digest for name, digest in fixed_pins.items()):
        raise WindowsGroupError("WINDOWS_GROUP_FIXED_INPUT_CHANGED")
    fixture_files = load_fixture_files()
    binding = login.WindowsLoginBinding(
        qga_call=value["qga_call"],
        file_pull=value["file_pull"],
        admission_guard=value["admission_guard"],
    )
    clock = value.get("clock", time.monotonic)
    sleep = value.get("sleep", time.sleep)
    try:
        desktop_timeout = int(value.get("desktop_timeout_seconds", 240))
        group_timeout = int(value.get("group_timeout_seconds", 1500))
        case_timeout = int(value.get("case_timeout_seconds", 1200))
        gui_timeout = int(value.get("gui_timeout_seconds", 120))
    except (TypeError, ValueError) as error:
        raise WindowsGroupError("WINDOWS_GROUP_TIMEOUT_INVALID") from error
    if (
        not 1 <= desktop_timeout <= 600
        or not 1 <= group_timeout <= 1500
        or not 1 <= case_timeout <= 1200
        or not 1 <= gui_timeout <= 180
        or case_timeout + gui_timeout > group_timeout
    ):
        raise WindowsGroupError("WINDOWS_GROUP_TIMEOUT_INVALID")
    attempt_dir = value["attempt_dir"]
    scope = {
        "project_id": login.PROJECT_ID,
        "task_id": task_id,
        "attempt": config.attempt,
        "reservation_id": reservation.get("reservation_id"),
        "vm_uuid": login.WINDOWS_UUID,
        "packet_sha256": reservation.get("packet_sha256"),
    }
    bound: login.BoundJob | None = None
    lease: login.ReservationBinding | None = None
    request: Mapping[str, Any] | None = None
    tools: Mapping[str, str] | None = None
    create_intent = False
    cleanup = "PASS"
    cleanup_receipt: Mapping[str, Any] | None = None
    case_receipts: list[dict[str, Any]] = []
    artifacts: dict[str, dict[str, Any]] = {}
    w03_artifact: bytes | None = None
    w05_capture: bytes | None = None
    error_code: str | None = None
    execution_observed = False

    try:
        lease = binding._reservation(reservation, expires_at)
        desktop = login._wait_for_desktop(
            binding, lease, clock, sleep, desktop_timeout
        )
        toolchain = binding._toolchain_check(lease)
        probe = deepcopy(dict(desktop))
        probe.update(deepcopy(dict(toolchain)))
        login.validate_probe(probe)
        request, tools = login.build_request(packet, lease, probe)
        login.validate_verified_tools(request, tools)
        session_id = login.validate_request(
            request, lease.reservation_id, lease.packet_sha256
        )
        bound = binding.bind(
            request=request,
            reservation=reservation,
            expires_at=expires_at,
        )
        if value["tool_recheck"](deepcopy(tools)) != tools:
            raise WindowsGroupError("WINDOWS_GROUP_TOOL_INPUTS_CHANGED")
        binding.probe(bound, tools)
        create_intent = True
        _atomic_write(
            attempt_dir,
            GROUP_TASK_JOURNAL,
            _canonical(
                {
                    "schema_version": 1,
                    "phase": "CREATE_INTENT",
                    "group_id": GROUP_ID,
                    "job_id": bound.job_id,
                    "root": bound.root,
                    "reservation_id": bound.reservation.reservation_id,
                    "case_order": list(CASE_ORDER),
                    "create_intent": True,
                }
            ),
        )
        binding.create(bound, tools)
        for relative in (
            login.SOURCE_RELATIVE,
            login.PROMPT_RELATIVE,
            login.RUNNER_RELATIVE,
            login.WRAPPER_RELATIVE,
        ):
            binding.stage(bound, relative, fixed_inputs[relative])
        binding.stage(bound, login.REQUEST_RELATIVE, _canonical(request))
        gui_scope = _case_scope({**scope, "vm_uuid": login.WINDOWS_UUID}, GUI_CASE_ID)
        group_files = dict(fixture_files)
        group_files[GROUP_CASE_SCOPE_RELATIVE] = _canonical(gui_scope)
        for relative in sorted(group_files):
            _stage_group_file(binding, bound, relative, group_files[relative])
        binding.dispatch(bound)
        w03_status, w03_receipt, w03_error = _wait_for_receipt(
            binding,
            bound,
            clock=clock,
            sleep=sleep,
            timeout=case_timeout,
        )
        w03_validation: Mapping[str, Any] | None = None
        if w03_status == "PASS" and w03_receipt is not None:
            w03_artifact = binding.read_artifact(bound)
            w03_validation = login.validate_terminal_result(
                w03_receipt, w03_artifact, request
            )
            if w03_validation.get("status") != "PASS":
                w03_status = "FAILED"
                w03_error = "WINDOWS_GROUP_W03_RESULT_INVALID"
        w03_case = {
            "schema_version": 1,
            "case_id": LOGIN_CASE_ID,
            "kind": "LOGIN_NATIVE_C",
            "status": w03_status,
            "error_code": w03_error,
            "scope": deepcopy(dict(request["scope"])),
            "receipt": deepcopy(dict(w03_receipt)) if w03_receipt is not None else None,
            "validation": deepcopy(dict(w03_validation)) if w03_validation is not None else None,
        }
        case_receipts.append(w03_case)
        artifacts[W03_CASE_RECEIPT] = _atomic_write(
            attempt_dir, W03_CASE_RECEIPT, _canonical(w03_case)
        )
        if case_launch_allowed(case_receipts, GUI_CASE_ID):
            complete_login_case = value.get("complete_login_case")
            if not callable(complete_login_case):
                raise WindowsGroupError("WINDOWS_GROUP_LOGIN_RELEASE_UNAVAILABLE")
            complete_login_case(artifacts[W03_CASE_RECEIPT]["sha256"])
            if value["tool_recheck"](deepcopy(tools)) != tools:
                raise WindowsGroupError("WINDOWS_GROUP_TOOL_INPUTS_CHANGED")
            try:
                _dispatch_gui(binding, bound)
            except login.WindowsLoginError as error:
                w05_status = "FAILED"
                w05_receipt = None
                w05_capture = None
                w05_error = error.code
            else:
                w05_status, w05_receipt, w05_capture, w05_error = _wait_for_gui(
                    binding,
                    bound,
                    clock=clock,
                    sleep=sleep,
                    timeout=gui_timeout,
                )
            w05_validation: Mapping[str, Any] | None = None
            if w05_receipt is not None:
                try:
                    w05_validation = validate_gui_receipt(
                        w05_receipt,
                        w05_capture or b"",
                        expected_scope=gui_scope,
                        session_id=session_id,
                        actor_sid=desktop["identity"]["sid"],
                    )
                    if w05_status == "PASS" and w05_validation.get("status") != "PASS":
                        w05_status = "FAILED"
                        w05_error = "WINDOWS_GROUP_GUI_RESULT_INVALID"
                except WindowsGroupError as error:
                    w05_status = "FAILED"
                    w05_error = error.code
            w05_case = {
                "schema_version": 1,
                "case_id": GUI_CASE_ID,
                "kind": "ELECTRON_UIA_GUI",
                "status": w05_status,
                "error_code": w05_error,
                "scope": gui_scope,
                "receipt": deepcopy(dict(w05_receipt)) if w05_receipt is not None else None,
                "validation": deepcopy(dict(w05_validation)) if w05_validation is not None else None,
            }
            case_receipts.append(w05_case)
            artifacts[W05_CASE_RECEIPT] = _atomic_write(
                attempt_dir, W05_CASE_RECEIPT, _canonical(w05_case)
            )
            if w05_capture is not None:
                artifacts["W05-capture.png"] = _atomic_write(
                    attempt_dir, "W05-capture.png", w05_capture
                )
        w04_case = {
            "schema_version": 1,
            "case_id": DEEPSEEK_CASE_ID,
            "kind": "DEEPSEEK_NATIVE_C",
            "status": "OFFLINE_BLOCKED",
            "attempted": False,
            "credential_access": False,
            "reason": W04_REASON,
        }
        case_receipts.append(w04_case)
        artifacts[W04_CASE_RECEIPT] = _atomic_write(
            attempt_dir, W04_CASE_RECEIPT, _canonical(w04_case)
        )
        execution_observed = True
    except login.WindowsLoginError as error:
        error_code = error.code
    finally:
        if create_intent and bound is not None:
            try:
                cleanup_receipt = _cleanup_group(binding, bound)
            except login.WindowsLoginError:
                cleanup = "PENDING"
        else:
            cleanup_receipt = {
                "required": False,
                "reason": "NO_SIGNED_CREATE_INTENT",
            }
        if DEEPSEEK_CASE_ID not in {item.get("case_id") for item in case_receipts}:
            w04_case = {
                "schema_version": 1,
                "case_id": DEEPSEEK_CASE_ID,
                "kind": "DEEPSEEK_NATIVE_C",
                "status": "OFFLINE_BLOCKED",
                "attempted": False,
                "credential_access": False,
                "reason": W04_REASON,
            }
            case_receipts.append(w04_case)
            artifacts[W04_CASE_RECEIPT] = _atomic_write(
                attempt_dir, W04_CASE_RECEIPT, _canonical(w04_case)
            )
        _atomic_write(
            attempt_dir,
            GROUP_TASK_JOURNAL,
            _canonical(
                {
                    "schema_version": 1,
                    "phase": "STOPPED" if cleanup == "PASS" else "STOP_PENDING",
                    "group_id": GROUP_ID,
                    "job_id": bound.job_id if bound is not None else None,
                    "root": bound.root if bound is not None else None,
                    "reservation_id": bound.reservation.reservation_id if bound is not None else None,
                    "create_intent": create_intent,
                    "case_receipts": case_receipts,
                    "cleanup": cleanup,
                    "cleanup_receipt": cleanup_receipt,
                    "error_code": error_code,
                }
            ),
        )
    result = build_group_result(
        scope=scope,
        case_receipts=case_receipts,
        cleanup=cleanup,
        execution_observed=execution_observed,
        error_code=error_code,
    )
    artifacts[GROUP_RESULT] = _atomic_write(
        attempt_dir, GROUP_RESULT, _canonical(result)
    )
    pass_artifacts = dict(artifacts)
    if w03_artifact is not None:
        pass_artifacts["candidate.exe"] = _atomic_write(
            attempt_dir, "candidate.exe", w03_artifact
        )
    return {
        "passed": result["passed"],
        "cleanup": cleanup,
        "stop_state": "CONTROLLER_OWNS_STOP",
        "artifacts": pass_artifacts,
        "acceptance_evidence": [
            {
                "check_id": case["case_id"],
                "status": case["status"],
                "error_code": case.get("error_code"),
            }
            for case in case_receipts
        ],
        "case_receipts": case_receipts,
        "cleanup_receipt": cleanup_receipt,
        "power": {
            "owner": "devroom_vm_job.control_vm",
            "guest_cleanup": cleanup,
            "release_performed": False,
            "release_recommendation": result["release_recommendation"],
            "preservation": result["preserved"],
        },
        "error_code": result["error_code"],
    }


def _execute_live_group(
    value: Mapping[str, Any], packet: Mapping[str, Any]
) -> dict[str, Any]:
    """Run W05 first, prove quiescence, then run W03 in the same reservation.

    W05 is independent of W03/W04. W03 is never started until two read-only
    quiescence probes are identical and no owned GUI process or task remains
    active. W04 is always OFFLINE_BLOCKED.
    """
    workload = validate_packet(packet)
    if workload.get("group_id") != LIVE_GROUP_ID:
        raise WindowsGroupError("WINDOWS_LIVE_GROUP_ID")
    reservation = _object(value["reservation"], "WINDOWS_GROUP_CONTEXT_INVALID")
    handoff = _object(value["handoff"], "WINDOWS_GROUP_CONTEXT_INVALID")
    boss_binding = _object(value["boss_binding"], "WINDOWS_GROUP_CONTEXT_INVALID")
    fixed_inputs = _object(value["fixed_inputs"], "WINDOWS_GROUP_CONTEXT_INVALID")
    login.validate_lease(packet, reservation, handoff, boss_binding)
    expires_at = value["expires_at"]
    if not isinstance(expires_at, str) or expires_at != packet["vm_job"].get("expires_at"):
        raise WindowsGroupError("WINDOWS_GROUP_PACKET_EXPIRY_INVALID")
    if set(fixed_inputs) != login.FIXED_INPUTS or any(
        not isinstance(fixed_inputs[name], bytes) for name in login.FIXED_INPUTS
    ):
        raise WindowsGroupError("WINDOWS_GROUP_FIXED_INPUT_SCOPE")
    task_id = packet["task_id"]
    config = login._task_config(task_id)
    fixed_pins = {
        login.SOURCE_RELATIVE: config.initial_sha256,
        login.PROMPT_RELATIVE: login.PROMPT_SHA256,
        login.RUNNER_RELATIVE: config.runner_sha256,
        login.WRAPPER_RELATIVE: config.wrapper_sha256,
    }
    if any(_sha256(fixed_inputs[name]) != digest for name, digest in fixed_pins.items()):
        raise WindowsGroupError("WINDOWS_GROUP_FIXED_INPUT_CHANGED")
    fixture_files = load_fixture_files()
    binding = login.WindowsLoginBinding(
        qga_call=value["qga_call"],
        file_pull=value["file_pull"],
        admission_guard=value["admission_guard"],
    )
    clock = value.get("clock", time.monotonic)
    sleep = value.get("sleep", time.sleep)
    try:
        desktop_timeout = int(value.get("desktop_timeout_seconds", 240))
        group_timeout = int(value.get("group_timeout_seconds", 1500))
        case_timeout = int(value.get("case_timeout_seconds", 1280))
        gui_timeout = int(value.get("gui_timeout_seconds", 120))
        quiescence_timeout = int(value.get("quiescence_timeout_seconds", 30))
        settle_seconds = float(value.get("quiescence_settle_seconds", 2.0))
    except (TypeError, ValueError) as error:
        raise WindowsGroupError("WINDOWS_GROUP_TIMEOUT_INVALID") from error
    if (
        not 1 <= desktop_timeout <= 600
        or not 1 <= group_timeout <= 1500
        or not 1 <= case_timeout <= 1300
        or not 1 <= gui_timeout <= 180
        or not 1 <= quiescence_timeout <= 60
        or not 0.25 <= settle_seconds <= 10.0
        or gui_timeout + quiescence_timeout + case_timeout > group_timeout
    ):
        raise WindowsGroupError("WINDOWS_GROUP_TIMEOUT_INVALID")
    attempt_dir = value["attempt_dir"]
    scope = {
        "project_id": login.PROJECT_ID,
        "task_id": task_id,
        "attempt": config.attempt,
        "reservation_id": reservation.get("reservation_id"),
        "vm_uuid": login.WINDOWS_UUID,
        "packet_sha256": reservation.get("packet_sha256"),
    }
    bound: login.BoundJob | None = None
    lease: login.ReservationBinding | None = None
    request: Mapping[str, Any] | None = None
    tools: Mapping[str, str] | None = None
    create_intent = False
    cleanup = "PASS"
    cleanup_receipt: Mapping[str, Any] | None = None
    case_receipts: list[dict[str, Any]] = []
    artifacts: dict[str, dict[str, Any]] = {}
    w03_artifact: bytes | None = None
    w05_capture: bytes | None = None
    quiescence: Mapping[str, Any] | None = None
    scheduled_launch: Mapping[str, Any] | None = None
    execution_observed = False
    error_code: str | None = None

    try:
        lease = binding._reservation(reservation, expires_at)
        desktop = login._wait_for_desktop(
            binding, lease, clock, sleep, desktop_timeout
        )
        if desktop["identity"]["session_id"] != 1:
            raise WindowsGroupError("WINDOWS_LIVE_GROUP_SESSION_1_REQUIRED")
        toolchain = binding._toolchain_check(lease)
        probe = deepcopy(dict(desktop))
        probe.update(deepcopy(dict(toolchain)))
        login.validate_probe(probe)
        request, tools = login.build_request(packet, lease, probe)
        login.validate_verified_tools(request, tools)
        session_id = login.validate_request(
            request, lease.reservation_id, lease.packet_sha256
        )
        if session_id != 1:
            raise WindowsGroupError("WINDOWS_LIVE_GROUP_SESSION_1_REQUIRED")
        bound = binding.bind(
            request=request,
            reservation=reservation,
            expires_at=expires_at,
        )
        if value["tool_recheck"](deepcopy(tools)) != tools:
            raise WindowsGroupError("WINDOWS_GROUP_TOOL_INPUTS_CHANGED")
        binding.probe(bound, tools)
        create_intent = True
        _atomic_write(
            attempt_dir,
            GROUP_TASK_JOURNAL,
            _canonical(
                {
                    "schema_version": 1,
                    "phase": "CREATE_INTENT",
                    "group_id": LIVE_GROUP_ID,
                    "job_id": bound.job_id,
                    "root": bound.root,
                    "reservation_id": bound.reservation.reservation_id,
                    "case_order": list(LIVE_CASE_ORDER),
                    "create_intent": True,
                }
            ),
        )
        binding.create(bound, tools)
        for relative in (
            login.SOURCE_RELATIVE,
            login.PROMPT_RELATIVE,
            login.RUNNER_RELATIVE,
            login.WRAPPER_RELATIVE,
        ):
            binding.stage(bound, relative, fixed_inputs[relative])
        binding.stage(bound, login.REQUEST_RELATIVE, _canonical(request))
        gui_scope = _case_scope(
            {**scope, "vm_uuid": login.WINDOWS_UUID},
            GUI_CASE_ID,
            group_id=LIVE_GROUP_ID,
        )
        group_files = dict(fixture_files)
        group_files[GROUP_CASE_SCOPE_RELATIVE] = _canonical(gui_scope)
        for relative in sorted(group_files):
            _stage_group_file(binding, bound, relative, group_files[relative])

        # W05 is independent and runs first, before any W03 task is created.
        _dispatch_gui(binding, bound)
        execution_observed = True
        w05_status, w05_receipt, w05_capture, w05_error = _wait_for_gui(
            binding,
            bound,
            clock=clock,
            sleep=sleep,
            timeout=gui_timeout,
        )
        w05_validation: Mapping[str, Any] | None = None
        if w05_receipt is not None:
            try:
                w05_validation = validate_gui_receipt(
                    w05_receipt,
                    w05_capture or b"",
                    expected_scope=gui_scope,
                    session_id=session_id,
                    actor_sid=desktop["identity"]["sid"],
                )
                if w05_status == "PASS" and w05_validation.get("status") != "PASS":
                    w05_status = "FAILED"
                    w05_error = "WINDOWS_GROUP_GUI_RESULT_INVALID"
            except WindowsGroupError as error:
                w05_status = "FAILED"
                w05_error = error.code
        w05_case = {
            "schema_version": 1,
            "case_id": GUI_CASE_ID,
            "kind": "ELECTRON_UIA_GUI",
            "status": w05_status,
            "error_code": w05_error,
            "scope": gui_scope,
            "receipt": deepcopy(dict(w05_receipt)) if w05_receipt is not None else None,
            "validation": deepcopy(dict(w05_validation)) if w05_validation is not None else None,
        }
        case_receipts.append(w05_case)
        artifacts[W05_CASE_RECEIPT] = _atomic_write(
            attempt_dir, W05_CASE_RECEIPT, _canonical(w05_case)
        )
        if w05_capture is not None:
            artifacts["W05-capture.png"] = _atomic_write(
                attempt_dir, "W05-capture.png", w05_capture
            )

        quiescence_status, quiescence, quiescence_error = _wait_for_quiescence(
            binding,
            bound,
            clock=clock,
            sleep=sleep,
            timeout=quiescence_timeout,
            settle_seconds=settle_seconds,
        )
        if quiescence_status != "PASS":
            w03_status = "BLOCKED"
            w03_receipt = None
            w03_error = quiescence_error
            w03_validation = None
        else:
            binding.dispatch(bound)
            w03_status, w03_receipt, w03_error = _wait_for_receipt(
                binding,
                bound,
                clock=clock,
                sleep=sleep,
                timeout=case_timeout,
            )
            w03_validation = None
            if w03_status == "PASS" and w03_receipt is not None:
                w03_artifact = binding.read_artifact(bound)
                w03_validation = login.validate_terminal_result(
                    w03_receipt, w03_artifact, request
                )
                if w03_validation.get("status") != "PASS":
                    w03_status = "FAILED"
                    w03_error = "WINDOWS_GROUP_W03_RESULT_INVALID"
            if w03_status != "TIMEOUT":
                scheduled_launch = _read_scheduled_launch(
                    binding,
                    bound,
                    expected_scope=request["scope"],
                )
        w03_case = {
            "schema_version": 1,
            "case_id": LOGIN_CASE_ID,
            "kind": "LOGIN_NATIVE_C",
            "status": w03_status,
            "error_code": w03_error,
            "scope": deepcopy(dict(request["scope"])),
            "receipt": deepcopy(dict(w03_receipt)) if w03_receipt is not None else None,
            "validation": deepcopy(dict(w03_validation)) if w03_validation is not None else None,
            "quiescence_before_start": deepcopy(dict(quiescence)) if quiescence is not None else None,
            "scheduled_launch": deepcopy(dict(scheduled_launch)) if scheduled_launch is not None else None,
        }
        case_receipts.append(w03_case)
        artifacts[W03_CASE_RECEIPT] = _atomic_write(
            attempt_dir, W03_CASE_RECEIPT, _canonical(w03_case)
        )
        if w03_artifact is not None:
            artifacts["candidate.exe"] = _atomic_write(
                attempt_dir, "candidate.exe", w03_artifact
            )
    except login.WindowsLoginError as error:
        error_code = error.code
    finally:
        case_ids = {item.get("case_id") for item in case_receipts}
        if GUI_CASE_ID not in case_ids:
            missing_w05 = {
                "schema_version": 1,
                "case_id": GUI_CASE_ID,
                "kind": "ELECTRON_UIA_GUI",
                "status": "FAILED",
                "error_code": error_code or "WINDOWS_LIVE_GROUP_NOT_RUN",
                "scope": None,
                "receipt": None,
                "validation": None,
            }
            case_receipts.append(missing_w05)
            artifacts[W05_CASE_RECEIPT] = _atomic_write(
                attempt_dir, W05_CASE_RECEIPT, _canonical(missing_w05)
            )
        if LOGIN_CASE_ID not in case_ids:
            missing_w03 = {
                "schema_version": 1,
                "case_id": LOGIN_CASE_ID,
                "kind": "LOGIN_NATIVE_C",
                "status": "NOT_RUN",
                "error_code": error_code or "WINDOWS_LIVE_GROUP_W05_NOT_QUIESCENT",
                "scope": deepcopy(dict(request["scope"])) if request is not None else None,
                "receipt": None,
                "validation": None,
            }
            case_receipts.append(missing_w03)
            artifacts[W03_CASE_RECEIPT] = _atomic_write(
                attempt_dir, W03_CASE_RECEIPT, _canonical(missing_w03)
            )
        w04_case = {
            "schema_version": 1,
            "case_id": DEEPSEEK_CASE_ID,
            "kind": "DEEPSEEK_NATIVE_C",
            "status": "OFFLINE_BLOCKED",
            "attempted": False,
            "credential_access": False,
            "reason": W04_REASON,
        }
        case_receipts.append(w04_case)
        artifacts[W04_CASE_RECEIPT] = _atomic_write(
            attempt_dir, W04_CASE_RECEIPT, _canonical(w04_case)
        )
        if create_intent and bound is not None:
            try:
                cleanup_receipt = _cleanup_group(binding, bound)
            except login.WindowsLoginError:
                cleanup = "PENDING"
        else:
            cleanup_receipt = {
                "required": False,
                "reason": "NO_SIGNED_CREATE_INTENT",
            }
        _atomic_write(
            attempt_dir,
            GROUP_TASK_JOURNAL,
            _canonical(
                {
                    "schema_version": 1,
                    "phase": "STOPPED" if cleanup == "PASS" else "STOP_PENDING",
                    "group_id": LIVE_GROUP_ID,
                    "job_id": bound.job_id if bound is not None else None,
                    "root": bound.root if bound is not None else None,
                    "reservation_id": (
                        bound.reservation.reservation_id if bound is not None else None
                    ),
                    "create_intent": create_intent,
                    "case_order": list(LIVE_CASE_ORDER),
                    "case_receipts": case_receipts,
                    "quiescence": deepcopy(dict(quiescence)) if quiescence is not None else None,
                    "cleanup": cleanup,
                    "cleanup_receipt": cleanup_receipt,
                    "error_code": error_code,
                }
            ),
        )
    result = build_group_result(
        scope=scope,
        case_receipts=case_receipts,
        cleanup=cleanup,
        execution_observed=execution_observed,
        error_code=error_code,
        group_id=LIVE_GROUP_ID,
    )
    artifacts[GROUP_RESULT] = _atomic_write(
        attempt_dir, GROUP_RESULT, _canonical(result)
    )
    return {
        "passed": result["passed"],
        "cleanup": cleanup,
        "stop_state": "CONTROLLER_OWNS_STOP",
        "artifacts": artifacts,
        "acceptance_evidence": [
            {
                "check_id": case["case_id"],
                "status": case["status"],
                "error_code": case.get("error_code"),
            }
            for case in case_receipts
        ],
        "case_receipts": case_receipts,
        "cleanup_receipt": cleanup_receipt,
        "quiescence": deepcopy(dict(quiescence)) if quiescence is not None else None,
        "power": {
            "owner": "devroom_vm_job.control_vm",
            "guest_cleanup": cleanup,
            "release_performed": False,
            "release_recommendation": result["release_recommendation"],
            "preservation": result["preserved"],
        },
        "error_code": result["error_code"],
    }
