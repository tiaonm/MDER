# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Read only two fixed public audits and actual normal-shutdown result facts."""
import argparse,base64,hashlib,json
from datetime import datetime,timezone
from pathlib import Path
from uuid import uuid4
from d4_remote import run_python

SCRIPT=r'''
from pathlib import Path
import base64,hashlib,importlib.util,json,stat
root=Path('/srv/quality-platform-d4-6a76cca0b89a')
def raw(p):
 assert p.is_relative_to(root) and not any(v.is_symlink() for v in (p,*p.parents))
 s=p.stat();assert stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=2*1024*1024
 return p.read_bytes()
tool=root/'operator/normal-audit-rc7-v2/collect_d4_rc7_public_v2.py'
assert hashlib.sha256(raw(tool)).hexdigest()=='51d200d98715d8c97270d60e3e8e55197aae2469aa5dc94d4d1984c3adf73e84'
spec=importlib.util.spec_from_file_location('fixed_public_checker',tool);public=importlib.util.module_from_spec(spec);spec.loader.exec_module(public)
audits={
 'database-audits/rc7/first-project/20261024T092905Z-40f6676a/result.json':'3b531dc80fba6f08119a1c996969e28b7d97b86ffa93f8ad478e37a3a9246550',
 'database-audits/rc7/current-six-closed/20261024T095042Z-8301b69b209f/result.json':'4644138ae7ae4c109c616236faebb5172931869c78ea9c8545bdec25d456abf2'}
results={
 'operator-events/20261024T093842Z-df7444fb/result.json':1,
 'operator-events/20261024T095329Z-1ddae643/result.json':2}
files=[]
for name,digest in audits.items():
 data=raw(root/name);assert hashlib.sha256(data).hexdigest()==digest;value=public.strict_json(data)
 assert value['exit_satisfied'] is True and not value.get('fatal_error')
 if 'first-project/' in name:assert value['summary']=={'passed':74,'failed':0} and len(value['run_ids'])==4
 else:assert value['checks_passed']==85 and value['checks_failed']==0 and len(value['run_ids'])==6 and value['unresolved_scoped_runs']==[]
 assert public.public_issue(data,name) is None
 files.append({'path':name,'sha256':digest,'bytes_b64':base64.b64encode(data).decode()})
for name,count in results.items():
 data=raw(root/name);v=public.strict_json(data)
 assert v['cleanup_confirmed'] is True and v['shutdown_requests']==count and v['signals_sent']==0 and v['force'] is False
 assert public.public_issue(data,name) is None
 files.append({'path':name,'sha256':hashlib.sha256(data).hexdigest(),'bytes_b64':base64.b64encode(data).decode()})
print(json.dumps({'originals':files,'database_connections':0,'service_actions':0,'rewritten':False}))
'''

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 r=run_python(SCRIPT,label='collect-fixed-rc7-closeout-public-facts',timeout_seconds=30)
 if r['exit_code']!=0:print(json.dumps({k:r[k] for k in ('exit_code','timed_out','diagnostics')}));return 1
 v=json.loads(r['stdout']);assert set(v)=={'originals','database_connections','service_actions','rewritten'} and len(v['originals'])==4
 directory=Path(__file__).resolve().parents[2]/'runtime/d4/rc7-closeout-facts'/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+uuid4().hex[:8])
 assert not any(p.is_symlink() for p in (directory,*directory.parents) if p.exists());directory.mkdir(parents=True,exist_ok=False)
 for f in v['originals']:
  parts=f['path'].split('/');assert all(p and p not in {'.','..'} and ':' not in p and '\\' not in p for p in parts)
  data=base64.b64decode(f.pop('bytes_b64'),validate=True);assert hashlib.sha256(data).hexdigest()==f['sha256']
  target=directory.joinpath(*parts);target.parent.mkdir(parents=True,exist_ok=True)
  with target.open('xb') as s:s.write(data)
 with (directory/'acquisition.json').open('x',encoding='utf-8') as s:json.dump(v|{'transport':r['diagnostics']},s,indent=2)
 print(json.dumps({'directory':str(directory),'original_files':4,'rewritten':False}));return 0

if __name__=='__main__':raise SystemExit(main())
