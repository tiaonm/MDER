"""Fixed stopped/removed acceptance launcher; default performs no task I/O.

The sole untrusted boundary is not widened: this trusted client gets operator
TLS and public original evidence, never a DB credential, daemon socket, target
credential, source project or execution workspace. A background ACK is not an
acceptance result. Its own container must exit and be verified before removal.
"""
from __future__ import annotations

import argparse
import ast
import json
import re

from d4_remote import run_python
from operate_d4_recovery import GUEST

ROOT = "/srv/quality-platform-d4-6a76cca0b89a"
SOURCE_BASELINE = "9bd30e2f7e981ae06c33d2b789362f221705212b99743dfce9f07a5e42b6c390"
FINAL_BASELINE = "693d28f0584d76791b518d0632a72aadf33074328d8ae955a560140703054b1e"
TOOL_PINS = {"run_d4_stopped_recovery.py": "48879d5144a792083222dd2df7613c45358d6ed425aa1ac18db524191159f075",
             "d4_stopped_management_record_m1.md": "3b30940def96e823b7b2c4b1e034b07bd1f5db9a02eb97c68996d49055251b4f",
             "run_d4_checks.py": "a334694dbbbf9be40c853ab6fd11262a665d92e98cfb2248eba9368cc8b5fc3b"}


def explicit_frozen_baseline(value):
    if type(value) is not str or value != FINAL_BASELINE:
        raise ValueError("explicit final frozen RC5 baseline SHA256 required before transport")
    return value


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise ValueError("registered operator lifecycle source changed")
    return source.replace(old, new, 1)


PREFIX = r'''import datetime,hashlib,json,os,pathlib,re,stat,subprocess,sys,time,uuid
root=pathlib.Path('/srv/quality-platform-d4-6a76cca0b89a');phase='stopped-acceptance-rc5'
profile=root/'management-recovery/stopped-removed-rc5-v1';tools=root/'operator/runtime-rc5'
release=root/'releases/platform-0.4.0rc5';baseline=root/'baselines/platform-0.4.0rc5.json'
image='sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea'
run='a4cb226f-6fd3-4360-aa84-12cfee1edca3';operation='71417056-0b45-4911-96a0-e35dd8e46a38'

def regular(p,directory=False):
 p=pathlib.Path(p)
 assert p.is_absolute() and p.is_relative_to(root) and p!=root and '..' not in p.parts
 for part in (*reversed(p.parents),p):assert not stat.S_ISLNK(part.lstat().st_mode)
 assert p.is_dir() if directory else p.is_file() and p.stat().st_nlink==1
 return p

def read(p,expected=None):
 p=regular(p);assert p.stat().st_size<=2*1024*1024
 raw=p.read_bytes();assert expected is None or hashlib.sha256(raw).hexdigest()==expected
 return raw

assert json.loads(read(root/'owner.json'))['session']=='6a76cca0b89a'
expected=FINAL_BASELINE
original=read(baseline,expected);entries=json.loads(original)['files'];assert type(entries) is dict and len(entries)==46
assert 'src/quality_platform/d4_stopped_removed_proof.py' in entries
actual={}
for p in regular(release,True).rglob('*'):
 assert not p.is_symlink()
 assert p.is_dir() or stat.S_ISREG(p.lstat().st_mode)
 if p.is_file():actual[p.relative_to(release).as_posix()]=hashlib.sha256(read(p)).hexdigest()
assert actual==entries
assert re.search(r'__version__\s*=\s*[\'\"]0\.4\.0rc5[\'\"]',read(release/'src/quality_platform/__init__.py').decode('utf-8'))
pins=TOOL_DIGESTS
for filename,digest in pins.items():read(tools/filename,digest)
case_path=profile/'case.json';client_path=profile/'operator-client.json'
case=json.loads(read(case_path));client=json.loads(read(client_path))
assert case['schema']=='d4-stopped-removed-case/v1' and case['proof_kind']=='stopped_removed'
assert case['bindings']['run_id']==run and case['bindings']['operation_id']==operation
assert case['original']['unknown']['digest']=='cf5164b0b0903f0116bbbc3662e2b09e9caf87639becfde576cbb985026a29cb'
assert case['source_release']['version']=='0.4.0rc4' and case['source_release']['baseline_sha256']=='9bd30e2f7e981ae06c33d2b789362f221705212b99743dfce9f07a5e42b6c390'
source_paths={'manifest':root/'management-inputs/stopped-removed-v1/manifest.json',
 'unknown':root/'supervisor/rc4/inventree'/operation/'receipt.json','journal':root/'supervisor/rc4/inventree'/operation/'journal.json'}
source_hashes={'manifest':'92f6b09094a7dfacec7b21b81fa4a196a310a6f86f86fb514d1f9c358e6a7645',
 'unknown':'79c1c4320b75548518e4fdc967c474f84c524b61c109212fdb4161c7c627b885','journal':'c01b3ab2bd67f808692c2b7678aa0022a0ff0f97aa9cd077e81d00d585036ba1'}
for name,path in source_paths.items():
 assert case['original'][name]['path']==str(path) and case['original'][name]['sha256']==source_hashes[name]
 read(path,source_hashes[name])
manifest=json.loads(read(source_paths['manifest']))
assert all(case['bindings'][k]==manifest[k] for k in ('workspace_id','scope_id','run_id','operation_id'))
assert set(client)=={'url','cert','key','ca','project_ref','scope_id'} and client['url']=='https://127.0.0.1:18557'
assert client['project_ref']==manifest['project_ref'] and client['scope_id']==case['bindings']['scope_id']
tls=root/'client-secrets/rc4'/manifest['project_ref']
for key,filename in {'cert':'service.pem','key':'service.key.pem','ca':'ca.pem'}.items():
 assert pathlib.Path(client[key])==tls/filename;read(tls/filename)
approval=root/'approvals/stopped-removed-v1/confirmation.json'
assert case['approval']=={'path':str(approval),'sha256':'7679ab5369560b55779501a9c24b370bed10ad081272ee23c5022a05d30a785d'}
read(approval,case['approval']['sha256'])
public=root/'control-secrets/rc4/receipt-public.pem'
read(public,'0cc247a118e9ce6f0217b7921b802016eb86302c40fa0e01475afba12ab65264')
store=root/'store/rc4';proof=profile/'control-proof';regular(store,True);regular(proof,True)
# All freeze, profile and input checks above occur before allocating any job.
regular(root/'operator-jobs',True);regular(root/'acceptance',True)
out=root/'acceptance/stopped-removed-rc5'
if not out.exists():out.mkdir(mode=0o700)
regular(out,True)
job=root/'operator-jobs'/('stopped-acceptance-rc5-'+datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+uuid.uuid4().hex[:8]);job.mkdir(mode=0o700)
runtime=job/'runtime';runtime.mkdir(mode=0o700);mounts={};network='host'

def mount(p,rw=False):
 p=pathlib.Path(p);regular(p,p.is_dir())
 assert p!=root and p not in mounts and type(rw) is bool
 assert not any(word in p.parts for word in ('preparation-secrets','supervisor-secrets'))
 assert p.name not in ('db.json','db-admin.json','grant-private.pem','receipt-private.pem','credentials.json','docker.sock')
 mounts[p]=rw

for p in (release,baseline,case_path,client_path,approval,public,store,proof,*source_paths.values(),*[tools/name for name in pins],*[pathlib.Path(client[k]) for k in ('cert','key','ca')]):mount(p)
mount(out,True)
command=['/usr/local/bin/python3.12','-B',str(tools/'run_d4_stopped_recovery.py'),
 '--client-settings',str(client_path),'--platform-root',str(release),'--baseline-path',str(baseline),
 '--case-path',str(case_path),'--receipt-public-key',str(public),'--store-root',str(store),
 '--management-proof-root',str(proof),'--output-root',str(out),'--execute']
'''


def build(baseline_sha256):
    baseline_sha256 = explicit_frozen_baseline(baseline_sha256)
    prefix = PREFIX.replace("FINAL_BASELINE", repr(baseline_sha256)).replace("TOOL_DIGESTS", repr(TOOL_PINS))
    suffix = "nonce=uuid.uuid4().hex\n" + GUEST.split("nonce=uuid.uuid4().hex\n", 1)[1]
    # The external deadline may report unknown, but never kills the client or
    # its own container to manufacture a successful lifecycle observation.
    suffix = replace_once(suffix, "r=subprocess.run(json.loads(sys.argv[2]),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=150)",
                          "r=subprocess.run(json.loads(sys.argv[2]),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)")
    suffix = replace_once(suffix, "time.monotonic()+160", "time.monotonic()+240")
    suffix = replace_once(suffix, "def write(p,v):p.write_text(json.dumps(v,ensure_ascii=False,indent=2)+'\\n')",
                          "def write(p,v):\n with p.open('xb') as f:f.write((json.dumps(v,ensure_ascii=False,indent=2)+'\\n').encode());f.flush();os.fsync(f.fileno())")
    suffix = replace_once(suffix, "def save(p,v):p.write_text(json.dumps(v,ensure_ascii=False,indent=2)+'\\n')",
                          "def save(p,v):\n with p.open('xb') as f:f.write((json.dumps(v,ensure_ascii=False,indent=2)+'\\n').encode());f.flush();os.fsync(f.fileno())")
    suffix = replace_once(suffix,
        "seq+=1;argv=['/usr/bin/docker','--host','unix:///var/run/docker.sock',*args];r=subprocess.run(argv,env=env,capture_output=True,timeout=20)",
        "seq+=1;argv=['/usr/bin/docker','--host','unix:///var/run/docker.sock',*args]\n save(job/(str(seq)+'.intent.json'),{'argv':argv,'observed_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'dispatches':1})\n r=subprocess.run(argv,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=20)")
    suffix = replace_once(suffix, "v['Config']['Labels']['quality-platform.preparation.d4.operator-job']==job.name;return v",
        "v['Config']['Labels']['quality-platform.preparation.d4.operator-job']==job.name and v['Config']['Labels']['quality-platform.preparation.d4.session']=='6a76cca0b89a';return v")
    suffix = replace_once(suffix, " docker(['start',cid]);state=owned()['State'];assert state['Running'] and state['Pid']>0",
        " before=owned();assert before['State']['Running'] is False and before['State']['Pid']==0\n docker(['start',cid]);state=owned()['State'];assert state['Running'] and state['Pid']>0")
    suffix = replace_once(suffix, "   docker(['rm',handle['id']])",
        "   result['container_exit_code']=v['State']['ExitCode'];result['container_oom_killed']=v['State']['OOMKilled']\n   docker(['rm',handle['id']])")
    suffix = replace_once(suffix, "result['successful']=result.get('worker',{}).get('exit_code')==0 and 'error_type' not in result and result['cleanup']['confirmed']",
        "result['successful']=result.get('worker',{}).get('exit_code')==0 and result.get('container_exit_code')==0 and result.get('container_oom_killed') is False and 'error_type' not in result and result['cleanup']['confirmed']")
    suffix = replace_once(suffix, " if plan['phase']=='start':argv+=['--pid','host','--cgroupns','host']\n", "")
    suffix = replace_once(suffix, "['/usr/bin/python3','-B',str(job/'driver.py'),str(job)]",
                          "['/usr/bin/python3','-I','-S','-B',str(job/'driver.py'),str(job)]")
    suffix = replace_once(suffix, "stdout=out,stderr=err,start_new_session=True)",
                          "stdin=subprocess.DEVNULL,stdout=out,stderr=err,start_new_session=True,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8'})")
    source = prefix + suffix
    ast.parse(source)
    return source


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-sha256")
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({"prepared_only": True, "task_io": 0, "network_requests": 0, "business_actions": 0,
                          "acceptance_completed": False})); return 0
    script = build(args.baseline_sha256)
    result = run_python(script, label="stopped-acceptance-rc5", timeout_seconds=30)
    ok = result["exit_code"] == 0 and not result["timed_out"]
    print(json.dumps({"dispatch_only": True, "acceptance_completed": False, "exit_code": result["exit_code"],
        "timed_out": result["timed_out"], "diagnostics": result["diagnostics"],
        "launch": json.loads(result["stdout"]) if ok else None}, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":raise SystemExit(main())
