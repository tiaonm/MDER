"""Read the actual successful seven-Run audit's original-byte digest."""
import argparse,json
from d4_remote import run_python
SCRIPT=r'''
from pathlib import Path
import hashlib,json
path=Path('/srv/quality-platform-d4-6a76cca0b89a/database-audits/rc7-gpg-v1/both-projects/20261024T121559Z-54d9e17c/result.json')
assert not any(x.is_symlink() for x in (path,*path.parents)) and path.stat().st_size<=2*1024*1024
raw=path.read_bytes();record=json.loads(raw)
assert record['exit_satisfied'] is True and record['summary']=={'passed':131,'failed':0}
print(json.dumps({'path':str(path),'sha256':hashlib.sha256(raw).hexdigest(),'summary':record['summary'],'run_count':len(record['runs'])}))
'''
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 r=run_python(SCRIPT,label='read-fixed-gpg-final-audit-digest',timeout_seconds=30)
 out={k:r[k] for k in ('exit_code','timed_out','diagnostics')}
 if r['exit_code']==0:out['fact']=json.loads(r['stdout'])
 print(json.dumps(out,ensure_ascii=False));return 0 if r['exit_code']==0 else 1
if __name__=='__main__':raise SystemExit(main())
