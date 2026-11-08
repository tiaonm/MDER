# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Publish separate approved export/audit revisions; frozen platform is read only."""
import argparse,base64,hashlib,json
from pathlib import Path
from d4_remote import run_python

PINS={'verification/audit_d4_rc7_final_v2.py':('operator/normal-audit-rc7-v2/audit_d4_rc7_final_v2.py','868fe8668648837edf59a0d37355f31894fc129329927be1dd4caadce841a838'),
 'verification/collect_d4_rc7_public_v2.py':('operator/normal-audit-rc7-v2/collect_d4_rc7_public_v2.py','51d200d98715d8c97270d60e3e8e55197aae2469aa5dc94d4d1984c3adf73e84'),
 'runtime/d4/approvals/schema-export-metadata-v1/confirmation.json':('approvals/schema-export-metadata-v1/confirmation.json','940cfe302b290aa45be62aefe982f6de71de3e24c42663f82d4b61af65cc18c6'),
 'runtime/d4/approvals/schema-export-metadata-v1/specification-proposed.md':('approvals/schema-export-metadata-v1/specification-proposed.md','27ced96ac6eb207ae2f0b129a780b846c8c5825564daca251586b80ac1156d7e')}

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 root=Path(__file__).resolve().parents[2];payload={}
 for source,(target,digest) in PINS.items():
  raw=(root/source).read_bytes();assert hashlib.sha256(raw).hexdigest()==digest;payload[target]={'raw':base64.b64encode(raw).decode(),'sha256':digest}
 script=r'''
from pathlib import Path
import base64,hashlib,json,os
root=Path('/srv/quality-platform-d4-6a76cca0b89a');payload=__PAYLOAD__
assert json.loads((root/'owner.json').read_bytes())['session']=='6a76cca0b89a'
baseline=root/'baselines/platform-0.4.0rc7.json';release=root/'releases/platform-0.4.0rc7'
assert hashlib.sha256(baseline.read_bytes()).hexdigest()=='8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
before={p.relative_to(release).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in release.rglob('*') if p.is_file()};assert before==json.loads(baseline.read_bytes())['files']
for name,digest in {'collect_d4_rc7_public.py':'e300bc53a60a81471346da3566d0e8549910b07b5305b32e8d4934a319e81d6b','audit_d4_rc7_final.py':'7fa0cb3d1d0bbfb77491724ba789b77dabdc808c6dd77d0be7c4c7cd89cf7460'}.items():assert hashlib.sha256((root/'operator/normal-audit-rc7-v1'/name).read_bytes()).hexdigest()==digest
for name in payload:
 path=root/name;assert path.is_relative_to(root) and not path.exists() and not any(p.is_symlink() for p in (path,*path.parents))
for name,value in payload.items():
 path=root/name;raw=base64.b64decode(value['raw']);assert hashlib.sha256(raw).hexdigest()==value['sha256'];path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 with path.open('xb') as stream:os.fchmod(stream.fileno(),0o444);stream.write(raw);stream.flush();os.fsync(stream.fileno())
assert before=={p.relative_to(release).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in release.rglob('*') if p.is_file()}
print(json.dumps({'deployed_files':len(payload),'frozen_rc7_unchanged':True,'original_v1_tools_unchanged':True,'project_executions':0,'database_writes':0}))
'''.replace('__PAYLOAD__',repr(payload))
 r=run_python(script,label='deploy-approved-rc7-external-v2',timeout_seconds=35);out={k:r[k] for k in ('exit_code','timed_out','diagnostics')}
 if r['exit_code']==0:out['result']=json.loads(r['stdout'])
 print(json.dumps(out,ensure_ascii=False));return 0 if r['exit_code']==0 else 1

if __name__=='__main__':raise SystemExit(main())
