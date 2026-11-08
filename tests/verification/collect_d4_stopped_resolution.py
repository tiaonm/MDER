# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Read only the fixed public stopped-resolution originals; never private settings."""
import argparse,base64,hashlib,json
from pathlib import Path
from datetime import datetime,timezone
from uuid import uuid4
from d4_remote import run_python

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 script='''import pathlib,json,hashlib,base64
r=pathlib.Path('/srv/quality-platform-d4-6a76cca0b89a')
roots=[r/'stopped-resolution-audits/20261023T072353Z-before-6f9a0715',r/'stopped-resolution-audits/20261023T073308Z-after-2ac37610',r/'acceptance/stopped-removed-rc5',r/'management-recovery/stopped-removed-rc5-v1/control-proof',r/'management-recovery/stopped-removed-rc5-v1/supervisor-proof',r/'operator-jobs/stopped-acceptance-rc5-20261023T073246Z-6874e3ac',r/'operator-events/20261023T073225Z-b1d57e53',r/'operator-events/20261023T073227Z-197104fb',r/'operator-events/20261023T073238Z-5f3ddb33']
files={};total=0
for root in roots:
 assert root.is_dir() and not any(v.is_symlink() for v in (root,*root.parents))
 for p in root.rglob('*'):
  assert not p.is_symlink()
  if not p.is_file():continue
  assert p.stat().st_nlink==1 and p.stat().st_size<8*1024*1024
  # Docker-config is a dedicated empty client runtime, never a credential source.
  assert not p.name.endswith('.pem') and not p.name.endswith('.key') and p.name!='config.json'
  raw=p.read_bytes();total+=len(raw);assert total<32*1024*1024
  files[p.relative_to(r).as_posix()]={'sha256':hashlib.sha256(raw).hexdigest(),'base64':base64.b64encode(raw).decode()}
print(json.dumps({'files':files,'read_only':True}))
'''
 r=run_python(script,label='collect-stopped-resolution-public',timeout_seconds=45)
 if r['exit_code']!=0:print(json.dumps(r));return 1
 value=json.loads(r['stdout']);out=Path(__file__).resolve().parents[2]/'runtime/d4/stopped-resolution-public'/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+uuid4().hex[:8]);out.mkdir(parents=True,exist_ok=False)
 acquired={}
 for name,item in value['files'].items():
  rel=Path(name);assert not rel.is_absolute() and '..' not in rel.parts
  raw=base64.b64decode(item['base64'],validate=True);assert hashlib.sha256(raw).hexdigest()==item['sha256']
  target=out/'originals'/rel;target.parent.mkdir(parents=True,exist_ok=True)
  with target.open('xb') as f:f.write(raw)
  acquired[name]=item['sha256']
 (out/'acquisition.json').write_text(json.dumps({'schema':'d4-stopped-resolution-public-acquisition/v1','files':acquired,'read_only':True,'transport':r['diagnostics']},ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
 print(json.dumps({'directory':str(out),'files':len(acquired),'after_audit_sha256':acquired['stopped-resolution-audits/20261023T073308Z-after-2ac37610/result.json']}));return 0
if __name__=='__main__':raise SystemExit(main())
