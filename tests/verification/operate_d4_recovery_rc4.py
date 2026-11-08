"""Exact approved RC4 single-case operator phases; no I/O without --execute."""
import argparse
import json
from operate_d4_recovery import GUEST
from d4_remote import run_python

PREFIX = r'''import datetime,json,os,pathlib,stat,subprocess,sys,time,uuid
root=pathlib.Path('/srv/quality-platform-d4-6a76cca0b89a');phase=PHASE
assert json.loads((root/'owner.json').read_bytes())['session']=='6a76cca0b89a'
image='sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea'
tools=root/'operator/runtime-rc4';profile=root/'management-recovery/rc4-v1';old=root/'management-recovery/rc3-v1'
release=root/'releases/platform-0.4.0rc4';baseline=root/'baselines/platform-0.4.0rc4.json'
job=root/'operator-jobs'/('recovery-rc4-'+phase+'-'+datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+uuid.uuid4().hex[:8]);job.mkdir(mode=0o700)
runtime=job/'runtime';runtime.mkdir(mode=0o700);mounts={};network='none'
def mount(p,rw=False,source=None):
 p=pathlib.Path(p);source=pathlib.Path(source) if source else p
 assert p.is_absolute() and source.exists() and not source.is_symlink()
 if source==pathlib.Path('/var/run/docker.sock'):
  assert source.resolve()==pathlib.Path('/run/docker.sock') and stat.S_ISSOCK(source.stat().st_mode) and source.stat().st_uid==0
 else:assert not any(x.is_symlink() for x in source.parents)
 assert p not in mounts or mounts[p]==(str(source),rw);mounts[p]=(str(source),rw)
for p in (root/'owner.json',tools,release,baseline,root/'releases/platform-0.4.0rc3',root/'baselines/platform-0.4.0rc3.json',root/'releases/platform-0.4.0rc2',root/'baselines/platform-0.4.0rc2.json',root/'approvals/mount-order-unissued-v1'):mount(p)
if phase=='prepare':
 assert not profile.exists()
 staging=job/'management-parent';staging.mkdir(mode=0o700);mount(root/'management-recovery',True,staging)
 mount(old);mount(root/'management-recovery/rc4-prechecks/live-20261023T023406Z-d2d5e40d')
 for p in (root/'control-secrets/rc2/settings.ready-v1.json',root/'supervisor-secrets/rc2/inventree/settings.ready-v1.json',root/'client-secrets/rc2/inventree/verifier.json',root/'control-secrets/rc2/receipt-public.pem'):mount(p)
 original=json.loads((old/'case.json').read_bytes())
 for v in original['original'].values():mount(v['path'])
 command=['/usr/local/bin/python3.12','-B',str(tools/'prepare_d4_recovery_profile_rc4.py'),'--root',str(root),'--platform-root',str(release),'--baseline-path',str(baseline),'--execute']
elif phase=='retire-rc3':
 mount(old);mount(root/'control-secrets/rc2/receipt-public.pem')
 original=json.loads((old/'case.json').read_bytes())
 for v in original['original'].values():mount(v['path'])
 mount(root/'operator-events',True);mount(root/'operator-events/20261022T191216Z-recovery-2d6a69d9');mount(root/'service-handles',True)
 mount('/usr/bin/docker');mount('/var/run/docker.sock',True)
 command=['/usr/local/bin/python3.12','-B',str(tools/'retire_d4_temporary_managers.py'),'--root',str(root),'--execute']
elif phase in ('start','recover','audit-original'):
 mount(profile);mount(old);mount(root/'management-recovery/rc4-prechecks/live-20261023T023406Z-d2d5e40d')
 c=json.loads((profile/'control-settings.json').read_bytes());s=json.loads((profile/'supervisor-settings.json').read_bytes());case=json.loads((profile/'case.json').read_bytes())
 for v in case['original'].values():mount(v['path'])
 mount(c['registry_path']);mount(c['receipt_public_key']);network='host'
 if phase=='start':
  mount(root/'operator-events',True);mount(root/'service-handles',True)
  for p in (c['db_file'],c['grant_public_key'],c['cert'],c['key'],c['ca'],s['cert'],s['key'],s['ca'],s['receipt_private_key'],root/'preparation-secrets/rc2/db-admin.json'):mount(p)
  for p in case['original_supervisor'].values():mount(p)
  for p in (s['proof_root'],s['docker_config_dir'],c['evidence_root'],c['management_proof_root']):mount(p,True)
  mount(c['intake_root']);mount('/usr/bin/docker');mount('/var/run/docker.sock',True)
  command=['/usr/local/bin/python3.12','-B',str(tools/'setup_d4_recovery_rc4.py'),'start','--root',str(root),'--control-settings',str(profile/'control-settings.json'),'--supervisor-settings',str(profile/'supervisor-settings.json'),'--service-image',image,'--history-admin-file',str(root/'preparation-secrets/rc2/db-admin.json'),'--execute']
 elif phase=='recover':
  client=json.loads((profile/'operator-client.json').read_bytes())
  revised_client=root/'operator/recovery-client-rc4-v2/run_d4_recovery.py'
  import hashlib
  assert hashlib.sha256(revised_client.read_bytes()).hexdigest()=='66def402b7a6d23e68696722fab30e71f9c52643d0a9a321037c923658e0c6fb'
  mount(tools/'run_d4_recovery.py',source=revised_client)
  for p in (client['cert'],client['key'],client['ca'],c['evidence_root'],c['management_proof_root']):mount(p)
  output=root/'acceptance/recovery-rc4';output.mkdir(parents=True,mode=0o700,exist_ok=True);mount(output,True)
  command=['/usr/local/bin/python3.12','-B',str(tools/'run_d4_recovery.py'),'--client-settings',str(profile/'operator-client.json'),'--platform-root',str(release),'--baseline-path',str(baseline),'--case-path',str(profile/'case.json'),'--receipt-public-key',c['receipt_public_key'],'--store-root',c['evidence_root'],'--management-proof-root',c['management_proof_root'],'--output-root',str(output),'--execute']
 else:
  mount(c['db_file']);mount(c['evidence_root']);mount(c['management_proof_root'])
  mount(root/'unknown-observations/20261022T183342Z-6b9d1541/output/database-snapshot.json')
  output=root/'original-resolution-audits';output.mkdir(mode=0o700,exist_ok=True);mount(output,True)
  command=['/usr/local/bin/python3.12','-B',str(tools/'audit_d4_original_resolution.py'),'--root',str(root),'--control-settings',str(profile/'control-settings.json'),'--output-root',str(output),'--execute']
else:raise ValueError('exact phase required')
'''


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('phase',choices=('prepare','retire-rc3','start','recover','audit-original'))
    p.add_argument('--execute',action='store_true');a=p.parse_args()
    if not a.execute:
        print(json.dumps({'prepared_only':True,'phase':a.phase,'side_effects':'none'}));return 0
    suffix=GUEST.split('nonce=uuid.uuid4().hex\n',1)[1]
    suffix='nonce=uuid.uuid4().hex\n'+suffix
    suffix=suffix.replace("if plan['phase']=='start':", "if plan['phase'] in ('start','retire-rc3'):")
    suffix=suffix.replace("for p,rw in plan['mounts'].items():argv+=['--mount','type=bind,src='+p+',dst='+p+('' if rw else ',readonly')]", "for p,record in plan['mounts'].items():\n  source,rw=record;argv+=['--mount','type=bind,src='+source+',dst='+p+('' if rw else ',readonly')]")
    script=PREFIX.replace('PHASE',repr(a.phase))+suffix
    r=run_python(script,label='approved-rc4-'+a.phase,timeout_seconds=30)
    print(json.dumps(r,ensure_ascii=False));return 0 if r['exit_code']==0 else 1


if __name__=='__main__':raise SystemExit(main())
