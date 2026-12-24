"""Compile approved C inputs in Ubuntu LAB through its QEMU Guest Agent."""
import hashlib
from pathlib import Path
import re
import secrets
import subprocess
import time


def execute(context):
    packet = context['packet']
    uuid = context['uuid']
    native = context['run_utm']
    inputs = context['inputs']
    target = Path(context['attempt_dir'])/'app.bin'
    folder = f"/tmp/PHONG-DEV-{packet['task_id']}-A{packet['attempt']}-{secrets.token_hex(8)}"
    artifact = folder+'/app.bin'
    expected = tuple(sorted(inputs))
    if not expected or not all(re.fullmatch(r'[A-Za-z0-9_.-]+\.c', name) for name in expected):
        return {'passed':False,'cleanup':'PASS','error':'PINNED_C_SOURCES_REQUIRED'}
    paths = [folder+'/'+name for name in expected]
    result = {'passed':False,'cleanup':'PASS','actions':[]}
    owned = False
    create_pending = False
    deadline = time.monotonic()+600

    def call(case, *args, timeout=20, data=None, cleanup=False):
        if not cleanup:
            remaining = deadline-time.monotonic()
            if remaining<=0:
                raise TimeoutError('guest execution deadline')
            timeout=min(timeout,remaining)
        p = native(*args,timeout=timeout,data=data)
        result['actions'].append({'case':case,'exit':p.returncode})
        return p

    def guest(case, *args, **options):
        return call(case,'exec','--hide',uuid,'--cmd',*args,**options)

    try:
        for _ in range(7):
            status=guest('guest-agent-ready','/usr/bin/uname','-m')
            if status.returncode==0 and status.stdout.strip()==b'aarch64':
                break
            time.sleep(4)
        else:
            result['error']='GUEST_AGENT_OR_ARCH_UNAVAILABLE'
            return result
        create_pending=True
        created=guest('make-workspace','/usr/bin/mkdir','-m','700','--',folder)
        create_pending=False
        if created.returncode:
            result['error']='GUEST_DIRECTORY_CREATE_FAILED'
            return result
        owned=True
        mode=guest('check-workspace','/usr/bin/stat','-c','%u:%a','--',folder)
        if mode.returncode or mode.stdout.strip()!=b'0:700':
            result['error']='GUEST_DIRECTORY_MODE_MISMATCH'
            return result
        result['inputs']={}
        for name,path in zip(expected,paths):
            payload=Path(inputs[name]).read_bytes()
            sent=call('push-'+name,'file','push','--hide',uuid,path,data=payload,timeout=45)
            checked=guest('hash-'+name,'/usr/bin/sha256sum','--',path)
            want=hashlib.sha256(payload).hexdigest()
            if sent.returncode or checked.returncode or checked.stdout.split()[:1]!=[want.encode()]:
                result['error']='INPUT_HASH_OR_TRANSFER_MISMATCH'
                return result
            result['inputs'][name]={'sha256':want,'bytes':len(payload)}
        build=guest('build-project','/usr/bin/cc','-Wall','-Werror',*paths,'-o',artifact,timeout=50)
        if build.returncode:
            result['error']='BUILD_FAILED'
            return result
        size=guest('artifact-size','/usr/bin/stat','-c','%s','--',artifact)
        digest=guest('artifact-digest','/usr/bin/sha256sum','--',artifact)
        length=int(size.stdout.strip()) if size.returncode==0 and size.stdout.strip().isdigit() else 0
        if not 0<length<=8*1024*1024 or digest.returncode:
            result['error']='ARTIFACT_SIZE_OR_HASH_FAILED'
            return result
        pulled=call('pull-app.bin','file','pull','--hide',uuid,artifact,timeout=45)
        observed=hashlib.sha256(pulled.stdout).hexdigest()
        if pulled.returncode or len(pulled.stdout)!=length or digest.stdout.split()[:1]!=[observed.encode()]:
            result['error']='ARTIFACT_HASH_MISMATCH'
            return result
        with target.open('xb') as stream:
            stream.write(pulled.stdout)
        result.update(passed=True,artifact={'bytes':length,'sha256':observed,'path':str(target)})
        return result
    except (OSError,TimeoutError,ValueError,subprocess.TimeoutExpired) as error:
        result['error']=type(error).__name__
        return result
    finally:
        if create_pending:
            result['cleanup']='PENDING'
        if owned:
            result['cleanup']='PENDING'
            try:
                rm=guest('cleanup-files','/usr/bin/rm','-f','--',*paths,artifact,cleanup=True)
                rd=guest('cleanup-directory','/usr/bin/rmdir','--',folder,cleanup=True)
                gone=guest('cleanup-verify','/usr/bin/test','!','-e',folder,cleanup=True)
                if rm.returncode==rd.returncode==gone.returncode==0:
                    result['cleanup']='PASS'
            except (OSError,subprocess.TimeoutExpired):
                pass
