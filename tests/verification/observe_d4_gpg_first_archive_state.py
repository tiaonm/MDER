"""Append current fixed-resource observations; no shutdown/remove/DB action."""
import argparse,json
from d4_remote import run_python

SCRIPT=r'''
from pathlib import Path,PurePosixPath
from datetime import datetime,timezone
import hashlib,json,os,subprocess,sys
root=Path('/srv/quality-platform-d4-6a76cca0b89a');events=root/'operator-events/20261024T115951Z-adfdddaa'
tool=root/'operator/gpg-operations-v1/retire_first_v2.py'
assert hashlib.sha256(tool.read_bytes()).hexdigest()=='8ae51809a07b890127ea920a00226e0c220fe35c198ba88a4ced4869b25c3c6e'
sys.path.insert(0,str(tool.parent));import retire_first_v2 as original
original.select_phase('first-supervisor')
for p,d in original.PINS.items():assert hashlib.sha256(p.read_bytes()).hexdigest()==d
sys.path[:0]=[str(p) for p in original.HELPER_DIRECTORIES]
import followup_d4_temporary_sigint as previous
from setup_d4_linux import process_identity,absent_owned_inspect
def raw(p):
 assert p.is_relative_to(root) and not any(v.is_symlink() for v in (p,*p.parents)) and p.stat().st_size<=2*1024*1024
 return p.read_bytes()
def reference(p):return {'path':str(p),'sha256':hashlib.sha256(raw(p)).hexdigest()}
refs={}
for name in ('unconfirmed.json','quiescence-preflight.json','quiescence-supervisor-inventree-retired.json','supervisor-inventree-physical-stop.json','supervisor-inventree-shutdown-dispatch.json','supervisor-inventree-shutdown-ack.json'):
 refs[name]=reference(events/name)
marker=root/'service-handles/ready-rc7-gpg-v1-first-supervisor-mtls-shutdown.pending.json';refs['global_marker']=reference(marker)
u=json.loads(raw(events/'unconfirmed.json'));assert u['shutdown_dispatch_intents']==u['completed_roles']==['supervisor-inventree'] and u['pending_marker_retains_responsibility'] is True
before=json.loads(raw(events/'quiescence-preflight.json'));retired=json.loads(raw(events/'quiescence-supervisor-inventree-retired.json'))
assert before['passed'] is retired['passed'] is True and before['facts']==retired['facts']
physical=json.loads(raw(events/'supervisor-inventree-physical-stop.json'));assert physical['confirmed'] is True and physical['attempts'][-1]['confirmed'] is True
def inspect(ref):
 return subprocess.run(['/usr/bin/docker','--host','unix:///var/run/docker.sock','inspect',ref],capture_output=True,timeout=10)
supervisor=original.FIRST_SUPERVISOR;control=original.CONTROL
for ref in (supervisor['handle']['id'],supervisor['handle']['name']):absent_owned_inspect(inspect(ref),ref)
current=process_identity(supervisor['process']['pid']);assert current is None or current['starttime']!=supervisor['process']['starttime'] or current['state'] in {'Z','X'}
assert not (root/'service-handles/supervisor-inventree.json').exists() and not (root/'service-handles/supervisor-inventree.retiring.json').exists()
old_control,_=previous.recorded_inspect(control['events'],control);old_supervisor,_=previous.recorded_inspect(supervisor['events'],supervisor)
r=inspect(control['handle']['id']);assert r.returncode==0;live=json.loads(r.stdout);assert len(live)==1
previous.previous.validate_manager(control,old_control,live[0],live=True)
pid=process_identity(control['process']['pid']);assert pid and pid['starttime']==control['process']['starttime'] and pid['state'] not in {'Z','X'}
ports={18553:0,18554:0}
for table in ('tcp','tcp6'):
 for line in Path('/proc/1/net',table).read_text().splitlines()[1:]:
  cells=line.split();p=int(cells[1].split(':')[1],16)
  if cells[3]=='0A' and p in ports:ports[p]+=1
assert ports[18553]>0 and ports[18554]==0
# This is a new auxiliary mapping from the still-live sibling, not a retroactive
# reconstruction of the stopped service's unrecorded original cgroup path.
cgroup_raw=Path('/proc',str(control['process']['pid']),'cgroup').read_text();lines=cgroup_raw.splitlines();assert len(lines)==1 and lines[0].startswith('0::/')
relative=PurePosixPath(lines[0][3:]);assert relative.name=='docker-'+control['handle']['id']+'.scope'
assert old_supervisor['HostConfig']['CgroupParent']==old_control['HostConfig']['CgroupParent']==live[0]['HostConfig']['CgroupParent']
auxiliary=Path('/sys/fs/cgroup').joinpath(*relative.parent.parts[1:])/('docker-'+supervisor['handle']['id']+'.scope')
assert not auxiliary.is_symlink() and not auxiliary.exists()
value={'schema':'d4-first-retirement-current-resource-observation/v1','observed_at':datetime.now(timezone.utc).isoformat(),
 'original_operator_sha256':'8ae51809a07b890127ea920a00226e0c220fe35c198ba88a4ced4869b25c3c6e',
 'original_inputs':refs,'original_stop_confirmed':True,'original_last_cgroup_fact':physical['attempts'][-1]['cgroup'],
 'current_container_id_name_absent':True,'current_original_pid_inactive':True,'current_registered_listener_absent':True,'current_control_original_live':True,
 'cgroup':{'original_path_persisted':False,'current_auxiliary_path':str(auxiliary),'current_auxiliary_path_absent':True,
  'mapping_source':'same recorded CgroupParent and current live control cgroup sibling; not the original captured path',
  'current_control_cgroup_raw':cgroup_raw,'independent_reobservation_of_original_cgroup_path':False},
 'additional_shutdown_requests':0,'additional_remove_requests':0,'signals_sent':0,'business_actions':0,'database_connections':0}
target=events/'current-resource-observation.json'
with target.open('x',encoding='utf-8') as s:json.dump(value,s,sort_keys=True,indent=2);s.write('\n');s.flush();os.fsync(s.fileno())
print(json.dumps({'observation':reference(target),'original_inputs':refs,'current_resources_absent':True,'original_cgroup_path_missing_preserved':True,'auxiliary_path':str(auxiliary),'resource_mutations':0,'database_connections':0}))
'''

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 r=run_python(SCRIPT,label='observe-fixed-gpg-first-archive-pending',timeout_seconds=35)
 out={k:r[k] for k in ('exit_code','timed_out','diagnostics')}
 if r['exit_code']==0:out['observation']=json.loads(r['stdout'])
 print(json.dumps(out,ensure_ascii=False));return 0 if r['exit_code']==0 else 1

if __name__=='__main__':raise SystemExit(main())
