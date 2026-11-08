# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Publish an exact actual selection and call the existing read-only RC7 audit."""
import argparse,base64,hashlib,json
from pathlib import Path
from d4_remote import run_python
import audit_d4_rc7_final_v2 as audit

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('phase',choices=('first-project','both-projects'));p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 path=Path(__file__).resolve().parents[2]/'runtime/d4/final-selections/rc7'/(a.phase+'.json');raw=path.read_bytes();value=json.loads(raw);audit.validate_selection(value);assert value['phase']==a.phase
 digest=hashlib.sha256(raw).hexdigest()
 script=r'''
from pathlib import Path
import base64,hashlib,json,os,subprocess
root=Path('/srv/quality-platform-d4-6a76cca0b89a');tool=root/'operator/normal-audit-rc7-v2/audit_d4_rc7_final_v2.py'
assert hashlib.sha256(tool.read_bytes()).hexdigest()=='868fe8668648837edf59a0d37355f31894fc129329927be1dd4caadce841a838'
raw=base64.b64decode(PAYLOAD);assert hashlib.sha256(raw).hexdigest()==DIGEST
selection=root/'normal-final-selection/rc7'/(PHASE+'.json');assert not any(p.is_symlink() for p in (selection,*selection.parents));selection.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
if selection.exists():assert selection.read_bytes()==raw
else:
 with selection.open('xb') as stream:os.fchmod(stream.fileno(),0o444);stream.write(raw);stream.flush();os.fsync(stream.fileno())
process=subprocess.run(['/usr/bin/python3','-I','-B',str(tool),'--phase',PHASE,'--selection-file',str(selection),'--selection-sha256',DIGEST,'--execute'],capture_output=True,timeout=150)
value=json.loads(process.stdout);assert set(value)<={'result_path','exit_satisfied','summary','error'}
if 'summary' in value:assert set(value['summary'])=={'passed','failed'} and all(type(v)is int for v in value['summary'].values())
value['process_exit_code']=process.returncode
if value.get('result_path'):
 path=Path(value['result_path']);assert path.parent.parent==root/'database-audits/rc7'/PHASE and path.name=='result.json';value['result_sha256']=hashlib.sha256(path.read_bytes()).hexdigest()
print(json.dumps(value))
'''.replace('PHASE',repr(a.phase)).replace('DIGEST',repr(digest)).replace('PAYLOAD',repr(base64.b64encode(raw).decode()))
 r=run_python(script,label='audit-actual-rc7-'+a.phase,timeout_seconds=160)
 result={k:r[k] for k in ('exit_code','timed_out','diagnostics')}
 if r['exit_code']==0:result['audit']=json.loads(r['stdout'])
 print(json.dumps(result,ensure_ascii=False));return 0 if r['exit_code']==0 and result.get('audit',{}).get('exit_satisfied') is True else 1

if __name__=='__main__':raise SystemExit(main())
