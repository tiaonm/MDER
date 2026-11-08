"""Recover the original first-project audit summary; no audit or business retry."""
import argparse,json
from d4_remote import run_python

SCRIPT=r'''
from pathlib import Path
import hashlib,json,re
root=Path('/srv/quality-platform-d4-6a76cca0b89a');parent=root/'database-audits/rc7/first-project'
paths=list(parent.glob('*/result.json'));assert 1<=len(paths)<=8
rows=[]
for path in paths:
 assert re.fullmatch('[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}',path.parent.name) and not any(p.is_symlink() for p in (path,*path.parents)) and path.stat().st_size<=2*1024*1024
 raw=path.read_bytes();value=json.loads(raw)
 assert value['schema']=='d4-rc7-final-database-audit/v1' and value['phase']=='first-project' and value['selection_sha256']=='d53ef6693fd86c2e1b98965533e09a2e03566fbdc879fb3bf3701fc9879c39c2'
 assert value['auditor_sha256']=='868fe8668648837edf59a0d37355f31894fc129329927be1dd4caadce841a838' and value['baseline_sha256']=='8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
 summary=value['summary'];assert set(summary)=={'passed','failed'} and all(type(v)is int for v in summary.values())
 failed=[]
 for check in value['checks']:
  if check['status']!='passed':
   name=check['name'];error=check.get('error');assert re.fullmatch('[A-Za-z0-9_:.-]{1,180}',name)
   failed.append({'name':name,'error':error if type(error)is str and re.fullmatch('[A-Za-z0-9_:.-]{1,180}',error) else None})
 rows.append({'result_path':str(path),'result_sha256':hashlib.sha256(raw).hexdigest(),'exit_satisfied':value['exit_satisfied'],'summary':summary,'run_count':len(value['run_ids']),'scope_count':len(value['scope_ids']),'failed':failed,'fatal_error_present':value['fatal_error'] is not None})
print(json.dumps({'read_only_originals':True,'audit_reexecuted':False,'audits':rows}))
'''

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 r=run_python(SCRIPT,label='recover-original-rc7-first-audit-summary',timeout_seconds=30);out={k:r[k] for k in ('exit_code','timed_out','diagnostics')}
 if r['exit_code']==0:out['audit']=json.loads(r['stdout'])
 print(json.dumps(out,ensure_ascii=False));return 0 if r['exit_code']==0 else 1

if __name__=='__main__':raise SystemExit(main())
