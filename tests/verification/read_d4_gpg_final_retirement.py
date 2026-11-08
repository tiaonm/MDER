"""Read only the actual final-pair retirement result and marker state."""
import argparse,json
from d4_remote import run_python
SCRIPT=r'''
from pathlib import Path
import hashlib,json
root=Path('/srv/quality-platform-d4-6a76cca0b89a');folder=root/'operator-events/20261024T121955Z-36120292';path=folder/'result.json'
assert not any(x.is_symlink() for x in (path,*path.parents)) and path.stat().st_size<=2*1024*1024
raw=path.read_bytes();record=json.loads(raw)
assert record['schema']=='d4-ready-rc7-gpg-v1-services-retirement/v1' and record['phase']=='final-pair' and record['cleanup_confirmed'] is True
assert record['completed']==['control','supervisor-paperless'] and record['shutdown_requests']==2 and record['signals_sent']==0 and record['force'] is False
assert record['operator_sha256']=='02fd1d5e09cce3ed58dcdb154ffe3e0b17a5b0dd312316474e8c638aedc2d2ca' and record['audit_sha256']=='9e5eb41b0f3868b01dd0a4666fb84e837cdaf1931e377b3f0b7cebbabd757761'
pending=root/'service-handles/ready-rc7-gpg-v1-final-pair-mtls-shutdown.pending.json'
assert not pending.exists() and not pending.is_symlink()
assert (folder/'completed-shutdown-intent.json').is_file()
for role in ('control','supervisor-paperless','supervisor-inventree'):
 for suffix in ('.json','.retiring.json'):
  p=root/'service-handles'/(role+suffix);assert not p.exists() and not p.is_symlink()
print(json.dumps({'path':str(path),'sha256':hashlib.sha256(raw).hexdigest(),'cleanup_confirmed':True,'pending_marker_archived':True,'service_handles_absent':True,'shutdown_requests':2,'signals_sent':0,'force':False,'writes':0}))
'''
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 r=run_python(SCRIPT,label='read-fixed-gpg-final-retirement-original',timeout_seconds=30)
 out={k:r[k] for k in ('exit_code','timed_out','diagnostics')}
 if r['exit_code']==0:out['fact']=json.loads(r['stdout'])
 print(json.dumps(out,ensure_ascii=False));return 0 if r['exit_code']==0 else 1
if __name__=='__main__':raise SystemExit(main())
