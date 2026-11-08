"""Start only the fresh ready Control/InvenTree pair after real pending closure.

Default is inert. Missing actual retirement reference denies before task I/O.
No shutdown, signal, application request or automatic service retry exists.
"""
import argparse,json,re
try:from .transport import run_python
except ImportError:from transport import run_python

ROOT='/srv/quality-platform-d4-6a76cca0b89a'
RETIRER_SHA='3af40c2daf178314eb6d765f3a3eba5c515baf48c97f3c4102bd5600befcb91f'
BINDING=ROOT+'/environment-preparations/rc7-gpg-v1/20261024T113451Z-6ed7b66c/environment-binding.json'
BINDING_SHA='2fb3b9b500d1f509f8ad317640474eb703a19181fd36ddd4f238805eeb8ebd4c'
PENDING=(
    {'id':'2c67bd51ff3c94cf7940f8d3cb8e92e1105c9f84e0d2dbed289c890ce1e8dd72','pid':716560,'starttime':4984292,'name':'quality-d4-6a76cca0b89a-control'},
    {'id':'ddab70baedf098eb717107a71a13e814feffe32ee8aebaa2d578cf43f0e787d8','pid':716664,'starttime':4984352,'name':'quality-d4-6a76cca0b89a-supervisor-inventree'})


def validate_reference(path,digest):
    if (type(path) is not str or re.fullmatch(re.escape(ROOT)+r'/operator-events/[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}/result.json',path) is None
            or type(digest) is not str or re.fullmatch('[0-9a-f]{64}',digest) is None):
        raise ValueError('actual fixed pending retirement reference required before task IO')


def build(path,digest):
    validate_reference(path,digest)
    source=r'''
from pathlib import Path
from types import SimpleNamespace
import hashlib,json,socket,sys
root=Path(ROOT_VALUE);tools=root/'operator/normal-runtime-rc7-gpg-v1'
for name,sha in {'setup_d4_linux.py':'9c626b20a4aeeb235eb4e01c9815653d33465d676d7f365bb8d721181b200d0b','prepare_d4_profile.py':'26bc3dd9190a34ef33756974d457a6e241cbc1beafb23a742309f3d17bba78a0','gpg_binding.py':'630fc325c6bc60d10840f0c402e670c62e7038445956e03786bf1aaefbf7907d'}.items():
 p=tools/name;assert not any(x.is_symlink() for x in (p,*p.parents)) and hashlib.sha256(p.read_bytes()).hexdigest()==sha
sys.path.insert(0,str(tools));import gpg_binding as bound
from setup_d4_linux import Operator,read,process_identity,absent_owned_inspect
bound.validate_environment_binding(BINDING_VALUE,BINDING_SHA_VALUE)
path=Path(RESULT_VALUE);raw=bound.read(path,expected=RESULT_SHA_VALUE);record=bound.decode(raw)
assert record['schema']=='d4-normal-rc7-gpg-v1-pending-services-retirement/v1' and record['cleanup_confirmed'] is True
assert record['completed']==['control','supervisor-inventree'] and record['shutdown_requests']==2 and record['signals_sent']==0 and record['force'] is False
assert record['audit_sha256']=='fec39491b40253369c2915731e8de837211ce94b22e9c7fc66572b643ad544f7' and record['operator_sha256']==RETIRER_SHA_VALUE
marker=root/'service-handles/normal-rc7-gpg-v1-pending-mtls-shutdown.pending.json'
assert not marker.exists() and not marker.is_symlink()
intent=bound.decode(bound.read(path.parent/'completed-shutdown-intent.json'))
assert intent['schema']=='d4-normal-rc7-gpg-v1-shutdown-intent/v1' and intent['method']=='mtls_shutdown_only' and intent['signals_allowed'] is False
assert [r['id'] for r in intent['handles']]==[r['id'] for r in PENDING_VALUE]
for role in ('control','supervisor-inventree'):
 assert not (root/'service-handles'/(role+'.json')).exists() and not (root/'service-handles'/(role+'.retiring.json')).exists()
inspector=Operator(SimpleNamespace(root=str(root),role='control'))
for original in PENDING_VALUE:
 for ref in (original['id'],original['name']):absent_owned_inspect(inspector.docker(['inspect',ref],allowed_failure=True),ref)
 current=process_identity(original['pid']);assert current is None or current['starttime']!=original['starttime'] or current['state'] in {'Z','X'}
for port in (18553,18554):
 for table in ('tcp','tcp6'):
  assert not any(cells[3]=='0A' and int(cells[1].split(':')[1],16)==port for cells in (line.split() for line in Path('/proc/1/net',table).read_text().splitlines()[1:]))
 with socket.socket() as probe:probe.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);probe.bind(('127.0.0.1',port))
rows=[]
for role,relative in [('control','control-secrets/rc7-gpg-v1/settings.ready-v1.json'),('supervisor-inventree','supervisor-secrets/rc7-gpg-v1/inventree/settings.ready-v1.json')]:
 settings=root/relative
 operator=Operator(SimpleNamespace(root=str(root),role=role,settings=str(settings),platform_image='sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea'))
 operator.start();handle=read(operator.handle_path(role));fact_raw=(operator.events/(role+'-started.json')).read_bytes();fact=json.loads(fact_raw)
 assert fact['handle']==handle and fact['state']['Running'] is True
 process=fact['initial_process'];assert process_identity(process['pid'])['starttime']==process['starttime']
 rows.append({'role':role,'port':18553 if role=='control' else 18554,'process':{k:process[k] for k in ('pid','starttime')},'handle':handle,
  'settings':str(settings),'settings_sha256':hashlib.sha256(settings.read_bytes()).hexdigest(),'started_sha256':hashlib.sha256(fact_raw).hexdigest(),'events':str(operator.events)})
print(json.dumps({'started':True,'environment_revision':'rc7-gpg-v1','project':'inventree','service_bindings':rows,'project_executions':0,'pending_retirement_sha256':RESULT_SHA_VALUE}))
'''
    for key,value in {'ROOT_VALUE':ROOT,'BINDING_VALUE':BINDING,'BINDING_SHA_VALUE':BINDING_SHA,
            'RESULT_VALUE':path,'RESULT_SHA_VALUE':digest,'RETIRER_SHA_VALUE':RETIRER_SHA,'PENDING_VALUE':PENDING}.items():source=source.replace(key,repr(value))
    return source


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--pending-result');p.add_argument('--pending-result-sha256');p.add_argument('--execute',action='store_true');a=p.parse_args(argv)
    if not a.execute:print(json.dumps({'prepared_only':True,'task_reads':0,'task_writes':0,'project_executions':0}));return 0
    source=build(a.pending_result,a.pending_result_sha256)
    result=run_python(source,label='start-gpg-v1-first-ready-pair',timeout_seconds=50)
    output={key:result[key] for key in ('exit_code','timed_out','diagnostics')}
    if result['exit_code']==0 and not result['timed_out']:output['result']=json.loads(result['stdout'].splitlines()[-1])
    print(json.dumps(output,ensure_ascii=False));return 0 if result['exit_code']==0 and not result['timed_out'] else 1


if __name__=='__main__':raise SystemExit(main())
