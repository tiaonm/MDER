"""Start only the fresh Paperless Supervisor after the first four-Run closure.

Actual first-phase audit/retirer bindings are intentionally unset until those
originals exist. No signal, shutdown, business call, retry or generic selector.
"""
import argparse,json,re
try:from .transport import run_python
except ImportError:from transport import run_python

ROOT='/srv/quality-platform-d4-6a76cca0b89a'
FIRST_AUDIT_SHA='3ef55ceb8fa65cf7e2fef26ed7b8b9f28a5a3369aae1154b8bbcef0c328f6a04'
FIRST_RETIRER_SHA='8ae51809a07b890127ea920a00226e0c220fe35c198ba88a4ced4869b25c3c6e'
CONTROL={'created':'2026-10-24T11:42:34.116758875Z','id':'116743603f2c0f90e424b85d22a04bbc3c3f11f66e15f0743c12566188cec99b',
    'image':'sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea','name':'quality-d4-6a76cca0b89a-control','role':'control'}


def build(path,digest):
    if (type(FIRST_AUDIT_SHA) is not str or re.fullmatch('[0-9a-f]{64}',FIRST_AUDIT_SHA) is None
            or type(FIRST_RETIRER_SHA) is not str or re.fullmatch('[0-9a-f]{64}',FIRST_RETIRER_SHA) is None):
        raise ValueError('actual first four-Run audit/retirement source not bound before task IO')
    if (type(path) is not str or re.fullmatch(re.escape(ROOT)+r'/operator-events/[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}/result.json',path) is None
            or type(digest) is not str or re.fullmatch('[0-9a-f]{64}',digest) is None):
        raise ValueError('actual first Supervisor retirement reference required before task IO')
    source=r'''
from pathlib import Path
from types import SimpleNamespace
import hashlib,json,socket,sys
root=Path(ROOT_VALUE);tools=root/'operator/normal-runtime-rc7-gpg-v1'
for name,sha in {'setup_d4_linux.py':'9c626b20a4aeeb235eb4e01c9815653d33465d676d7f365bb8d721181b200d0b','prepare_d4_profile.py':'26bc3dd9190a34ef33756974d457a6e241cbc1beafb23a742309f3d17bba78a0','gpg_binding.py':'630fc325c6bc60d10840f0c402e670c62e7038445956e03786bf1aaefbf7907d'}.items():
 p=tools/name;assert not any(x.is_symlink() for x in (p,*p.parents)) and hashlib.sha256(p.read_bytes()).hexdigest()==sha
sys.path.insert(0,str(tools));import gpg_binding as bound
from setup_d4_linux import Operator,read,process_identity,absent_owned_inspect
bound.validate_environment_binding(root/'environment-preparations/rc7-gpg-v1/20261024T113451Z-6ed7b66c/environment-binding.json','2fb3b9b500d1f509f8ad317640474eb703a19181fd36ddd4f238805eeb8ebd4c')
path=Path(RESULT_VALUE);record=bound.decode(bound.read(path,expected=RESULT_SHA_VALUE))
assert record['schema']=='d4-ready-rc7-gpg-v1-services-retirement/v1' and record['phase']=='first-supervisor' and record['cleanup_confirmed'] is True
assert record['completed']==['supervisor-inventree'] and record['shutdown_requests']==1 and record['signals_sent']==0 and record['force'] is False
assert record['audit_sha256']==AUDIT_SHA_VALUE and record['operator_sha256']==RETIRER_SHA_VALUE
marker=root/'service-handles/ready-rc7-gpg-v1-first-supervisor-mtls-shutdown.pending.json';assert not marker.exists() and not marker.is_symlink()
intent=bound.decode(bound.read(path.parent/'completed-shutdown-intent.json'))
assert intent['schema']=='d4-normal-rc7-gpg-v1-shutdown-intent/v1' and intent['signals_allowed'] is False and intent['method']=='mtls_shutdown_only'
assert len(intent['handles'])==1 and intent['handles'][0]['id']=='f65da059fb0e6288e99544f859dfcff69a8a5cc21589a2aa2059e33b7c81d92e'
assert read(root/'service-handles/control.json')==CONTROL_VALUE
inspector=Operator(SimpleNamespace(root=str(root),role='control'));actual=inspector.owned(CONTROL_VALUE)
assert actual['State']['Running'] is True and actual['State']['Pid']==728701 and process_identity(728701)['starttime']==5060295
for ref in ('f65da059fb0e6288e99544f859dfcff69a8a5cc21589a2aa2059e33b7c81d92e','quality-d4-6a76cca0b89a-supervisor-inventree'):
 absent_owned_inspect(inspector.docker(['inspect',ref],allowed_failure=True),ref)
old=process_identity(728794);assert old is None or old['starttime']!=5060341 or old['state'] in {'Z','X'}
for role in ('supervisor-inventree','supervisor-paperless'):
 assert not (root/'service-handles'/(role+'.json')).exists() and not (root/'service-handles'/(role+'.retiring.json')).exists()
for table in ('tcp','tcp6'):
 assert not any(cells[3]=='0A' and int(cells[1].split(':')[1],16)==18554 for cells in (line.split() for line in Path('/proc/1/net',table).read_text().splitlines()[1:]))
with socket.socket() as probe:probe.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);probe.bind(('127.0.0.1',18554))
role='supervisor-paperless';settings=root/'supervisor-secrets/rc7-gpg-v1/paperless/settings.ready-v1.json'
operator=Operator(SimpleNamespace(root=str(root),role=role,settings=str(settings),platform_image='sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea'))
operator.start();handle=read(operator.handle_path(role));fact_raw=(operator.events/(role+'-started.json')).read_bytes();fact=json.loads(fact_raw)
assert fact['handle']==handle and fact['state']['Running'] is True
process=fact['initial_process'];assert process_identity(process['pid'])['starttime']==process['starttime']
row={'role':role,'port':18554,'process':{k:process[k] for k in ('pid','starttime')},'handle':handle,'settings':str(settings),
 'settings_sha256':hashlib.sha256(settings.read_bytes()).hexdigest(),'started_sha256':hashlib.sha256(fact_raw).hexdigest(),'events':str(operator.events)}
print(json.dumps({'started':True,'environment_revision':'rc7-gpg-v1','project':'paperless','service_bindings':[row],'project_executions':0,'first_retirement_sha256':RESULT_SHA_VALUE}))
'''
    for key,value in {'ROOT_VALUE':ROOT,'RESULT_VALUE':path,'RESULT_SHA_VALUE':digest,'AUDIT_SHA_VALUE':FIRST_AUDIT_SHA,
            'RETIRER_SHA_VALUE':FIRST_RETIRER_SHA,'CONTROL_VALUE':CONTROL}.items():source=source.replace(key,repr(value))
    return source


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--first-retirement-result');p.add_argument('--first-retirement-result-sha256');p.add_argument('--execute',action='store_true');a=p.parse_args(argv)
    if not a.execute:print(json.dumps({'prepared_only':True,'task_reads':0,'task_writes':0,'project_executions':0}));return 0
    source=build(a.first_retirement_result,a.first_retirement_result_sha256)
    result=run_python(source,label='start-gpg-v1-second-ready-supervisor',timeout_seconds=50)
    output={key:result[key] for key in ('exit_code','timed_out','diagnostics')}
    if result['exit_code']==0 and not result['timed_out']:output['result']=json.loads(result['stdout'].splitlines()[-1])
    print(json.dumps(output,ensure_ascii=False));return 0 if result['exit_code']==0 and not result['timed_out'] else 1


if __name__=='__main__':raise SystemExit(main())
