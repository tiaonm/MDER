# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Exclusive public RC5 case input and byte-identical pending registry; inert by default."""
import argparse, base64, hashlib, json
from pathlib import Path
from d4_remote import run_python

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args()
    if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
    local=Path(__file__).resolve().parents[2]/'runtime/d4/stopped-originals/20261023T065343Z-b90ab257/manifest.json'
    raw=local.read_bytes();assert hashlib.sha256(raw).hexdigest()=='92f6b09094a7dfacec7b21b81fa4a196a310a6f86f86fb514d1f9c358e6a7645'
    script='''import pathlib,hashlib,json,base64,os
root=pathlib.Path('/srv/quality-platform-d4-6a76cca0b89a');assert json.loads((root/'owner.json').read_bytes())['session']=='6a76cca0b89a'
registry=root/'registries/pending-rc4-v1.json';raw_registry=registry.read_bytes();assert hashlib.sha256(raw_registry).hexdigest()=='528ae07d10f3b09560c94b12389f4a2fce173c2eb1723b99f611ef0938128b9a'
raw=base64.b64decode(PAYLOAD);assert hashlib.sha256(raw).hexdigest()=='92f6b09094a7dfacec7b21b81fa4a196a310a6f86f86fb514d1f9c358e6a7645'
files={root/'management-inputs/stopped-removed-v1/manifest.json':raw,root/'registries/pending-rc5-v1.json':raw_registry}
for p in files:
 assert not p.exists() and not any(x.is_symlink() for x in (p,*p.parents))
for p,data in files.items():
 p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
 with p.open('xb') as f:f.write(data);f.flush();os.fsync(f.fileno())
 os.chmod(p,0o444)
print(json.dumps({'files':{str(p):hashlib.sha256(data).hexdigest() for p,data in files.items()},'database_writes':0,'container_actions':0}))
'''.replace('PAYLOAD',repr(base64.b64encode(raw).decode()))
    r=run_python(script,label='prepare-exclusive-rc5-inputs',timeout_seconds=30)
    print(json.dumps(r,ensure_ascii=False));return 0 if r['exit_code']==0 else 1

if __name__=='__main__':raise SystemExit(main())
