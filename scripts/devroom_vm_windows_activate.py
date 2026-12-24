"""Windows lab transport. The original account-provisioning profile is private."""
import base64
import json

TASK = "UNCONFIGURED-WINDOWS-LAB"
ARTIFACT = "windows-activation.json"
FILE = "local-provision.ps1"
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


def validate(packet):
    return False


def _run(context, script, *, data=None, timeout=55):
    argv = ['exec', '--hide', context['uuid']]
    if data is not None:
        argv.append('--input')
    argv.extend((
        '--cmd', POWERSHELL, '-NoProfile', '-NonInteractive', '-EncodedCommand',
        base64.b64encode(script.encode('utf-16le')).decode('ascii'),
    ))
    proc = context['run_utm'](*argv, timeout=timeout, data=data)
    if proc.returncode or len(proc.stdout) > 32768:
        raise RuntimeError('WINDOWS_LAB_QGA_CONTROL_UNAVAILABLE')
    return json.loads(proc.stdout.decode('utf-8-sig').strip())


def execute(context):
    raise ValueError("LOCAL_WINDOWS_LAB_PROFILE_REQUIRED")
