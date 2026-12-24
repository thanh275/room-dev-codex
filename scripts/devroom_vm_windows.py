"""Fixed C# build and Windows LAB scroll adapters for the admitted runner."""
import hashlib
import json
from pathlib import Path
import re
import secrets
import subprocess
import time


class AdapterError(ValueError):
    pass


MAX_ARTIFACT = 8 * 1024 * 1024
UI_REFERENCES = ("Add-Type -AssemblyName System.Core,System.Drawing,System.Windows.Forms,System.Web.Extensions,"
                 "WindowsBase,UIAutomationTypes,UIAutomationClient; "
                 "$types=@([Uri],[Linq.Enumerable],[Drawing.Bitmap],[Windows.Forms.Form],"
                 "[Web.Script.Serialization.JavaScriptSerializer],[Windows.Rect],"
                 "[Windows.Automation.InvokePatternIdentifiers],[Windows.Automation.AutomationElement]); "
                 "$refs=$types | ForEach-Object { '/reference:'+$_.Assembly.Location } | Select-Object -Unique; ")


class WindowsJob:
    def __init__(self, context):
        self.packet = context['packet']
        self.uuid = context['uuid']
        self.run = context['run_utm']
        self.out = Path(context['attempt_dir'])
        self.inputs = context['inputs']
        self.nonce = secrets.token_hex(8)
        self.name = f"PDX-{self.packet['task_id']}-A{self.packet['attempt']}-{self.nonce}"
        self.path = 'C:\\Users\\Public\\Documents\\' + self.name
        self.start_ns = None
        self.actions = []
        self.deadline = time.monotonic() + 650

    def remaining(self, timeout):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise AdapterError('GUEST_EXECUTION_DEADLINE')
        return min(timeout, remaining)

    def ps(self, label, body, *, timeout=15):
        if label != 'guest-cleanup':
            timeout = self.remaining(timeout)
        cmd = self.run('exec', '--hide', self.uuid, '--cmd', 'powershell.exe', '-NoProfile',
                       '-NonInteractive', '-Command', "$ErrorActionPreference='Stop'; " + body,timeout=timeout)
        self.actions.append({'case':label,'exit':cmd.returncode})
        return cmd

    def exact(self, label, body, *, timeout=15):
        result = self.ps(label,body,timeout=timeout)
        if result.returncode:
            # Compiler messages are useful evidence and contain only the pinned isolated source.
            if label.startswith('build'):
                self.actions.append({'case':label+'-diagnostic','output':result.stdout.decode(errors='replace')[-480:]})
            raise AdapterError(label.upper().replace('-','_') + '_FAILED')
        return result.stdout

    def ready(self):
        for _ in range(6):
            p = self.ps('guest-agent-ready', "[Console]::WriteLine('PDX_READY')")
            if p.returncode == 0 and p.stdout.strip() == b'PDX_READY':
                return True
            time.sleep(5)
        return False

    def workspace(self, interactive):
        sid = ("$u=(Get-CimInstance Win32_ComputerSystem).UserName; if(!$u){exit 44}; "
               "$uSid=([Security.Principal.NTAccount]$u).Translate([Security.Principal.SecurityIdentifier]).Value; "
               "$access=@('*S-1-5-18:(OI)(CI)F','*S-1-5-32-544:(OI)(CI)F', ('*'+$uSid+':(OI)(CI)M')); ") if interactive else (
               "$access=@('*S-1-5-18:(OI)(CI)F','*S-1-5-32-544:(OI)(CI)F'); ")
        marker = self.path + '\\.pdx-owner'
        self.exact('workspace', sid +
                   f"New-Item -ItemType Directory -Path '{self.path}' | Out-Null; "
                   f"[IO.File]::WriteAllText('{marker}', '{self.nonce}'); "
                   f"& icacls.exe '{self.path}' /inheritance:r /grant:r $access | Out-Null; exit $LASTEXITCODE")

    def send_sources(self):
        result = {}
        for name, file in sorted(self.inputs.items()):
            if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,60}\.cs', name):
                raise AdapterError('SOURCE_NAME_MUST_END_CS')
            payload = Path(file).read_bytes()
            sent = self.run('file','push','--hide',self.uuid,self.path+'\\'+name,data=payload,timeout=self.remaining(45))
            self.actions.append({'case':'push-'+name,'exit':sent.returncode})
            expected = hashlib.sha256(payload).hexdigest()
            digest = self.exact('hash-'+name,f"(Get-FileHash -Algorithm SHA256 -LiteralPath '{self.path}\\{name}').Hash.ToLowerInvariant()")
            if sent.returncode or digest.strip().decode(errors='replace') != expected:
                raise AdapterError('SOURCE_TRANSFER_MISMATCH')
            result[name] = {'sha256':expected,'bytes':len(payload)}
        return result

    def build(self, names, out, *, gui):
        if not names:
            raise AdapterError('NO_PINNED_SOURCES')
        sources = ' '.join(f"'{self.path}\\{name}'" for name in names)
        refs = '$refs'
        setup = UI_REFERENCES if gui else ("Add-Type -AssemblyName System.Core; "
                                          "$types=@([Uri],[Linq.Enumerable]); "
                                          "$refs=$types | ForEach-Object { '/reference:'+$_.Assembly.Location } | Select-Object -Unique; ")
        self.exact('build-'+out,
                   "$r=[Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory(); " + setup +
                   f"& (Join-Path $r 'csc.exe') /noconfig /nologo /target:{'winexe' if gui else 'exe'} "
                   f"'/out:{self.path}\\{out}' {refs} {sources}; exit $LASTEXITCODE", timeout=45)

    def fetch(self, filename):
        remote = self.path+'\\'+filename
        raw = self.exact('inspect-'+filename,
                         f"$item=Get-Item -LiteralPath '{remote}'; [pscustomobject]@{{bytes=$item.Length; "
                         f"sha256=(Get-FileHash -Algorithm SHA256 -LiteralPath '{remote}').Hash.ToLowerInvariant()}} | ConvertTo-Json -Compress")
        claimed = json.loads(raw)
        if not 0 < claimed['bytes'] <= MAX_ARTIFACT:
            raise AdapterError('ARTIFACT_SIZE_LIMIT')
        data = self.run('file','pull','--hide',self.uuid,remote,timeout=self.remaining(30))
        digest = hashlib.sha256(data.stdout).hexdigest()
        if data.returncode or len(data.stdout) != claimed['bytes'] or digest != claimed['sha256']:
            raise AdapterError('ARTIFACT_HASH_MISMATCH')
        with (self.out / filename).open('xb') as destination:
            destination.write(data.stdout)
        return {'sha256':digest,'bytes':len(data.stdout),'path':str(self.out/filename)}

    def launch(self):
        self.start_ns = time.monotonic_ns()
        self.exact('guest-interactive-start',
                   "$u=(Get-CimInstance Win32_ComputerSystem).UserName; if(!$u){exit 44}; "
                   f"if(Get-ScheduledTask -TaskName '{self.name}' -ErrorAction SilentlyContinue){{exit 5}}; "
                   f"$a=New-ScheduledTaskAction -Execute '{self.path}\\qa.exe'; "
                   "$p=New-ScheduledTaskPrincipal -UserId $u -LogonType Interactive -RunLevel Limited; "
                   "$s=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 2); "
                   f"Register-ScheduledTask -TaskName '{self.name}' -Action $a -Principal $p -Settings $s | Out-Null; "
                   f"Start-ScheduledTask -TaskName '{self.name}'", timeout=25)

    def gui(self):
        self.launch()
        for _ in range(6):
            file = self.path+'\\gui-result.json'
            marker = self.ps('desktop-result',f"if(!(Test-Path -LiteralPath '{file}')){{exit 3}}; Get-Content -Raw -LiteralPath '{file}'")
            if marker.returncode == 0:
                end_ns = time.monotonic_ns()
                artifacts = {name:self.fetch(name) for name in ('gui-result.json','oracle.json')}
                verdict = json.loads((self.out/'gui-result.json').read_bytes())
                oracle = json.loads((self.out/'oracle.json').read_bytes())
                changed = type(oracle.get('viewport_top_index')) is int and oracle['viewport_top_index'] > 0
                return {'scroll':verdict.get('viewport'), 'method':verdict.get('viewport_method'),
                        'start_ns':self.start_ns,'end_ns':end_ns,'oracle_offset':oracle.get('viewport_top_index'),
                        'passed':verdict.get('viewport')=='PASS' and changed and verdict.get('session',0)>0,
                        'artifacts':artifacts}
            time.sleep(3)
        raise AdapterError('GUEST_DESKTOP_RECEIPT_MISSING')

    def cleanup(self):
        marker = self.path+'\\.pdx-owner'
        exe = self.path+'\\qa.exe'
        answer = self.ps('guest-cleanup',f"if(!(Test-Path -LiteralPath '{self.path}')){{[Console]::WriteLine('LAB_CLEAN'); exit 0}}; "
                         f"if(!(Test-Path -LiteralPath '{marker}') -or [IO.File]::ReadAllText('{marker}') -ne '{self.nonce}'){{exit 6}}; "
                         f"$t=Get-ScheduledTask -TaskName '{self.name}' -ErrorAction SilentlyContinue; "
                         f"if($t){{if(@($t.Actions).Count -ne 1 -or $t.Actions[0].Execute -ne '{exe}'){{exit 7}}; "
                         f"if($t.State -eq 'Running'){{Stop-ScheduledTask -TaskName '{self.name}'}}; "
                         f"Unregister-ScheduledTask -TaskName '{self.name}' -Confirm:$false}}; "
                         f"if(Get-ScheduledTask -TaskName '{self.name}' -ErrorAction SilentlyContinue){{exit 8}}; "
                         f"if(Get-CimInstance Win32_Process | Where-Object {{$_.ExecutablePath -eq '{exe}'}}){{exit 9}}; "
                         f"Remove-Item -LiteralPath '{self.path}' -Recurse -Force; "
                         f"if(Test-Path -LiteralPath '{self.path}'){{exit 10}}; [Console]::WriteLine('LAB_CLEAN')",timeout=30)
        return 'PASS' if answer.returncode == 0 and answer.stdout.strip() == b'LAB_CLEAN' else 'PENDING'


def execute(context):
    recipe = context.get('packet', {}).get('vm_job', {}).get('recipe')
    if recipe == 'windows-session1-synthetic-observer-v1':
        from devroom_vm_windows_product import (
            execute_windows_session1_synthetic_observer,
        )
        return execute_windows_session1_synthetic_observer(context)
    if recipe in {'windows-electron-arm64', 'windows-qt-arm64'}:
        from devroom_vm_product import execute_product
        return execute_product(context)
    job = WindowsJob(context)
    gui = recipe == 'windows-uia'
    checks = {'passed':False,'cleanup':'PASS','actions':job.actions}
    workspace_attempted = False
    try:
        if not job.ready():
            checks['error'] = 'GUEST_AGENT_UNAVAILABLE'
            return checks
        workspace_attempted = True
        job.workspace(gui)
        checks['inputs'] = job.send_sources()
        if gui:
            if 'windows_gui.cs' not in job.inputs:
                raise AdapterError('UI_DRIVER_REQUIRED')
            project = sorted(set(job.inputs) - {'windows_gui.cs'})
            if project:
                job.build(project,'app.exe',gui=False)
                checks['project_artifact'] = job.fetch('app.exe')
            job.build(['windows_gui.cs'],'qa.exe',gui=True)
            live = job.packet['vm_job'].get('owner_live',False)
            if live:
                ready = {'task':job.packet['task_id'],'attempt':job.packet['attempt']}
                (job.out/'live-ready.json').write_text(json.dumps(ready)+'\n')
                end = min(time.monotonic()+150,job.deadline)
                while time.monotonic()<end:
                    path = job.out/'owner-ready.json'
                    if path.is_file() and json.loads(path.read_bytes())==ready:
                        checks['owner_ready'] = True
                        break
                    time.sleep(.25)
            checks.update(job.gui())
        else:
            job.build(sorted(job.inputs),'app.exe',gui=False)
            checks['artifact'] = job.fetch('app.exe')
            checks['passed'] = True
    except (AdapterError, ValueError, KeyError, OSError, subprocess.TimeoutExpired) as error:
        checks['error'] = str(error) if isinstance(error, AdapterError) else type(error).__name__
    finally:
        if workspace_attempted:
            try:
                checks['cleanup'] = job.cleanup()
            except (OSError, subprocess.TimeoutExpired):
                checks['cleanup'] = 'PENDING'
    return checks
