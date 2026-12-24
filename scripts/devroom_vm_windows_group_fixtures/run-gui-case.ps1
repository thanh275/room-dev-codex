param(
    [Parameter(Mandatory = $true)][string]$Root,
    [Parameter(Mandatory = $true)][string]$OutputDir
)

$ErrorActionPreference = 'Stop'
$expectedAccount = 'RoomSampleUser'
$expectedTitle = 'PDX Windows Group Electron Fixture'
$expectedAutomationId = 'fixture-action'
$electron = 'C:\Users\RoomSampleUser\AppData\Local\PhongDevWorker\toolchains\completion\electron\45.7.0\electron.exe'
$electronSha256 = 'bbd82a46939f7164ffe6bfbe95160383b5d8de267b54b0faf4a7b157d19cdf79'
$scopePath = Join-Path $Root 'controller\group-case.json'
$fixture = Join-Path $Root 'fixture'
$main = Join-Path $fixture 'main.js'
$receiptPath = Join-Path $OutputDir 'receipt.json'
$guiStatePath = Join-Path $OutputDir 'gui-state.json'
$capturePath = Join-Path $OutputDir 'capture.png'
$process = $null

if (-not ('PdxDesktopIdentity' -as [type])) {
    Add-Type @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

public static class PdxDesktopIdentity {
    [DllImport("user32.dll")]
    private static extern IntPtr GetProcessWindowStation();

    [DllImport("user32.dll")]
    private static extern IntPtr GetThreadDesktop(uint threadId);

    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool GetUserObjectInformation(
        IntPtr handle, int index, StringBuilder value, int length, out int needed);

    private static string Name(IntPtr handle) {
        int needed;
        var value = new StringBuilder(256);
        if (!GetUserObjectInformation(handle, 2, value, value.Capacity * 2, out needed)) {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        return value.ToString();
    }

    public static string Station() { return Name(GetProcessWindowStation()); }
    public static string Desktop() { return Name(GetThreadDesktop(GetCurrentThreadId())); }
}
'@
}

function Write-Receipt([hashtable]$Value) {
    $temporary = Join-Path $OutputDir ('.receipt.' + [guid]::NewGuid().ToString('N') + '.tmp')
    [IO.File]::WriteAllText($temporary, (($Value | ConvertTo-Json -Depth 8 -Compress) + "`n"), [Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $temporary -Destination $receiptPath -Force
}

function Get-Sha256([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-PeMachine([string]$Path) {
    $stream = [IO.File]::OpenRead($Path)
    try {
        $reader = [IO.BinaryReader]::new($stream)
        if ($reader.ReadUInt16() -ne 0x5A4D) { return 'INVALID' }
        $stream.Position = 0x3C
        $offset = $reader.ReadInt32()
        if ($offset -lt 64 -or $offset + 26 -gt $stream.Length) { return 'INVALID' }
        $stream.Position = $offset
        if ($reader.ReadUInt32() -ne 0x00004550) { return 'INVALID' }
        $machine = $reader.ReadUInt16()
        return ('0x{0:X4}' -f $machine)
    } finally {
        $stream.Dispose()
    }
}

function Stop-OwnedProcesses {
    $rows = @(Get-CimInstance Win32_Process | Where-Object {
        $_.ProcessId -ne $PID -and $_.CommandLine -and
        $_.CommandLine.IndexOf($Root, [StringComparison]::OrdinalIgnoreCase) -ge 0
    })
    foreach ($row in ($rows | Sort-Object ProcessId -Descending)) {
        Stop-Process -Id ([int]$row.ProcessId) -Force -ErrorAction SilentlyContinue
    }
    $remaining = @(Get-CimInstance Win32_Process | Where-Object {
        $_.ProcessId -ne $PID -and $_.CommandLine -and
        $_.CommandLine.IndexOf($Root, [StringComparison]::OrdinalIgnoreCase) -ge 0
    })
    return $remaining.Count -eq 0
}

function Base-Receipt([string]$Status, [string]$ErrorCode) {
    $scope = [IO.File]::ReadAllText($scopePath, [Text.Encoding]::UTF8) | ConvertFrom-Json
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    return @{
        schema_version = 1
        case_id = 'W05'
        kind = 'ELECTRON_UIA_GUI'
        status = $Status
        error_code = $ErrorCode
        scope = $scope
        actor = @{
            account = $identity.Name.Split('\')[-1]
            sid = $identity.User.Value
            session_id = [Diagnostics.Process]::GetCurrentProcess().SessionId
            interactive = $true
            elevated = ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole(
                [Security.Principal.WindowsBuiltInRole]::Administrator)
            desktop = 'WinSta0\Default'
        }
        fixture = @{
            name = 'pdx-windows-group-electron-v1'
            title = $expectedTitle
            electron_sha256 = $electronSha256
            electron_pe_machine = '0xAA64'
        }
        process = $null
        initial_state = 'NOT_REACHED'
        final_state = 'NOT_REACHED'
        input = @{ route = 'Windows.UI.Automation'; automation_id = $expectedAutomationId; invoked = $false }
        capture = $null
        cleanup = @{ owned_processes_absent = $false }
        privacy = @{
            credentials_used = $false
            external_services_used = $false
            host_foreground_used = $false
        }
    }
}

function Blocked([string]$ErrorCode) {
    $value = Base-Receipt 'BLOCKED' $ErrorCode
    $value.cleanup.owned_processes_absent = Stop-OwnedProcesses
    Write-Receipt $value
    exit 20
}

try {
    [IO.Directory]::CreateDirectory($OutputDir) | Out-Null
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $account = Get-CimInstance Win32_UserAccount -Filter "Name='$expectedAccount' AND LocalAccount=True"
    if (!$account -or $identity.User.Value -cne $account.SID) { throw 'GUI_LAB_ACTOR_REQUIRED' }
    if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'GUI_ELEVATED_FORBIDDEN' }
    if ([PdxDesktopIdentity]::Station() -cne 'WinSta0' -or
        [PdxDesktopIdentity]::Desktop() -cne 'Default') { throw 'GUI_DESKTOP_DENIED' }
    $sessionId = [Diagnostics.Process]::GetCurrentProcess().SessionId
    if ($sessionId -notin @(1, 2)) { throw 'GUI_FOREIGN_SESSION_DENIED' }
    if (!(Test-Path -LiteralPath $Root -PathType Container)) { throw 'GUI_ROOT_MISSING' }
    if ((Get-Item -LiteralPath $Root).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'GUI_ROOT_REPARSE' }
    if (([IO.File]::ReadAllText((Join-Path $Root '.pdx-owner'))).Trim() -cne (Split-Path $Root -Leaf)) {
        throw 'GUI_OWNER_MARKER'
    }
    if (!(Test-Path -LiteralPath $electron -PathType Leaf)) { throw 'GUI_ELECTRON_MISSING' }
    if ((Get-Sha256 $electron) -cne $electronSha256 -or (Get-PeMachine $electron) -cne '0xAA64') {
        throw 'GUI_ELECTRON_PIN'
    }
    foreach ($path in @($main, $scopePath, (Join-Path $fixture 'index.html'), (Join-Path $fixture 'preload.js'))) {
        if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw 'GUI_FIXTURE_MISSING' }
    }
    if (Test-Path -LiteralPath $receiptPath) { throw 'GUI_RECEIPT_EXISTS' }
    $env:PDX_GROUP_OUTPUT = $OutputDir
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $electron
    $start.Arguments = '--disable-gpu-compositing "' + $main + '"'
    $start.WorkingDirectory = $fixture
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $false
    $start.EnvironmentVariables['PDX_GROUP_OUTPUT'] = $OutputDir
    $process = [Diagnostics.Process]::Start($start)
    $deadline = [DateTime]::UtcNow.AddSeconds(35)
    while ([DateTime]::UtcNow -lt $deadline -and !(Test-Path -LiteralPath $guiStatePath -PathType Leaf)) {
        if ($process.HasExited) { Blocked 'GUI_EARLY_EXIT' }
        Start-Sleep -Milliseconds 200
        $process.Refresh()
    }
    if (!(Test-Path -LiteralPath $guiStatePath -PathType Leaf)) { Blocked 'GUI_READY_TIMEOUT' }
    $ready = [IO.File]::ReadAllText($guiStatePath, [Text.Encoding]::UTF8) | ConvertFrom-Json
    if ($ready.phase -cne 'READY' -or [int]$ready.pid -ne $process.Id -or [long]$ready.hwnd -le 0 -or
        $ready.title -cne $expectedTitle) { Blocked 'GUI_READY_RECEIPT' }
    Add-Type -AssemblyName UIAutomationClient
    Add-Type -AssemblyName UIAutomationTypes
    $window = [Windows.Automation.AutomationElement]::FromHandle([IntPtr][long]$ready.hwnd)
    if (!$window) { Blocked 'GUI_UIA_WINDOW_UNAVAILABLE' }
    $condition = [Windows.Automation.PropertyCondition]::new(
        [Windows.Automation.AutomationElement]::AutomationIdProperty, $expectedAutomationId)
    $button = $window.FindFirst([Windows.Automation.TreeScope]::Descendants, $condition)
    if (!$button) { Blocked 'GUI_UIA_AUTOMATION_ID_UNAVAILABLE' }
    $patternObject = $null
    if (!$button.TryGetCurrentPattern([Windows.Automation.InvokePattern]::Pattern, [ref]$patternObject)) {
        Blocked 'GUI_UIA_INVOKE_UNAVAILABLE'
    }
    ([Windows.Automation.InvokePattern]$patternObject).Invoke()
    $deadline = [DateTime]::UtcNow.AddSeconds(45)
    while ([DateTime]::UtcNow -lt $deadline -and !$process.HasExited) {
        Start-Sleep -Milliseconds 200
        $process.Refresh()
    }
    if (!$process.HasExited) { Blocked 'GUI_EXIT_TIMEOUT' }
    $exitCode = $process.ExitCode
    if ($exitCode -ne 0) { Blocked 'GUI_PROCESS_EXIT' }
    $final = [IO.File]::ReadAllText($guiStatePath, [Text.Encoding]::UTF8) | ConvertFrom-Json
    if ($final.phase -cne 'PASS' -or $final.state -cne 'PASS' -or
        !(Test-Path -LiteralPath $capturePath -PathType Leaf)) { Blocked 'GUI_FINAL_STATE' }
    $capture = Get-Item -LiteralPath $capturePath
    $captureSha = Get-Sha256 $capturePath
    if ($capture.Length -ne [int]$final.capture.bytes -or $captureSha -cne [string]$final.capture.sha256) {
        Blocked 'GUI_CAPTURE_DIGEST'
    }
    $cleanup = Stop-OwnedProcesses
    $value = Base-Receipt 'PASS' $null
    $value.initial_state = 'READY'
    $value.final_state = 'PASS'
    $value.input.invoked = $true
    $value.process = @{
        pid = $process.Id
        hwnd = [long]$ready.hwnd
        title = [string]$ready.title
        exited = $true
        exit_code = $exitCode
    }
    $value.capture = @{ path = 'capture.png'; bytes = $capture.Length; sha256 = $captureSha }
    $value.cleanup.owned_processes_absent = $cleanup
    if (!$cleanup) { $value.status = 'BLOCKED'; $value.error_code = 'GUI_PROCESS_CLEANUP_PENDING' }
    Write-Receipt $value
    if ($value.status -ne 'PASS') { exit 20 }
    exit 0
} catch {
    Blocked $_.Exception.Message
}
