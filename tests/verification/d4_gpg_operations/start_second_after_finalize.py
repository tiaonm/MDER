"""Start Paperless only after the fixed metadata continuation, not old success.

Default performs no task I/O. It accepts only the original event's new record
with both original-retirer and metadata-finalizer source attribution.
"""
import argparse,json,re
try:from .transport import run_python
except ImportError:from transport import run_python

ROOT='/srv/quality-platform-d4-6a76cca0b89a'
RESULT=ROOT+'/operator-events/20261024T115951Z-adfdddaa/finalized-first-retirement.json'
ORIGINAL_SHA='8ae51809a07b890127ea920a00226e0c220fe35c198ba88a4ced4869b25c3c6e'
FINALIZER_SHA='4a6ea7d957a8aa1af370332fd952611c1ed59874765bb48c1e47a388b9dc98a9'
AUDIT_SHA='3ef55ceb8fa65cf7e2fef26ed7b8b9f28a5a3369aae1154b8bbcef0c328f6a04'

def build(path,digest):
    if type(FINALIZER_SHA) is not str or re.fullmatch('[0-9a-f]{64}',FINALIZER_SHA) is None:
        raise ValueError('actual finalizer source is not bound before task IO')
    if path!=RESULT or type(digest) is not str or re.fullmatch('[0-9a-f]{64}',digest) is None:
        raise ValueError('only the fixed finalized-first-retirement.json reference is allowed before task IO')
    source=r'''
from pathlib import Path
from types import SimpleNamespace
from datetime import datetime,timezone
from uuid import uuid4
import hashlib,importlib.util,json,socket,sys
root=Path(ROOT_VALUE);tools=root/'operator/normal-runtime-rc7-gpg-v1'
finalizer=root/'operator/gpg-operations-v1/finalize_first_metadata.py'
assert not any(x.is_symlink() for x in (finalizer,*finalizer.parents)) and hashlib.sha256(finalizer.read_bytes()).hexdigest()==FINALIZER_SHA_VALUE
spec=importlib.util.spec_from_file_location('d4_first_metadata_finalizer',finalizer)
finished=importlib.util.module_from_spec(spec);spec.loader.exec_module(finished)
original,q,previous,lifecycle=finished.load_dependencies()
records,audit,baseline=finished.validate_history(original,q)
path=Path(RESULT_VALUE);record=q.strict_json(finished.raw(path,RESULT_SHA_VALUE))
assert record['schema']=='d4-first-supervisor-metadata-finalization/v1'
finished.validate_result(record,FINALIZER_SHA_VALUE)
assert record['original_operator_sha256']==ORIGINAL_SHA_VALUE and record['finalizer_source_sha256']==FINALIZER_SHA_VALUE
assert record['audit_sha256']==AUDIT_SHA_VALUE and record['original_operator_successful'] is False
assert record['control_handle']==original.CONTROL['handle'] and record['retired_supervisor_handle']==original.FIRST_SUPERVISOR['handle']
assert finished.marker_state()=='archived'
for item in record['followup_originals']:finished.raw(Path(item['path']),item['sha256'])
gate_ref=next(r for r in record['followup_originals'] if Path(r['path']).name=='quiescence-final-followup.json')
gate=q.strict_json(finished.raw(Path(gate_ref['path']),gate_ref['sha256']))
assert gate['schema']=='d4-normal-rc7-quiescence/v1' and gate['passed'] is True and gate['facts']==baseline
check_events=root/'operator-events'/('second-start-prerequisites-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+uuid4().hex[:8])
check_events.mkdir(mode=0o700)
finished.inspect_resources(original,q,previous,lifecycle,check_events)
# Complete old-helper reads before switching to the separately pinned normal
# RC7 gpg lifecycle modules. Never mix the two setup/profile import closures.
for p in original.PINS:
 if p.stem in sys.modules:
  assert Path(sys.modules[p.stem].__file__)==p
  del sys.modules[p.stem]
for name,sha in {'setup_d4_linux.py':'9c626b20a4aeeb235eb4e01c9815653d33465d676d7f365bb8d721181b200d0b','prepare_d4_profile.py':'26bc3dd9190a34ef33756974d457a6e241cbc1beafb23a742309f3d17bba78a0','gpg_binding.py':'630fc325c6bc60d10840f0c402e670c62e7038445956e03786bf1aaefbf7907d'}.items():
 p=tools/name;assert not any(x.is_symlink() for x in (p,*p.parents)) and hashlib.sha256(p.read_bytes()).hexdigest()==sha
sys.path.insert(0,str(tools))
import gpg_binding as bound
from setup_d4_linux import Operator,read,process_identity
for name in ('setup_d4_linux','prepare_d4_profile','gpg_binding'):assert Path(sys.modules[name].__file__)==tools/(name+'.py')
bound.validate_environment_binding(root/'environment-preparations/rc7-gpg-v1/20261024T113451Z-6ed7b66c/environment-binding.json','2fb3b9b500d1f509f8ad317640474eb703a19181fd36ddd4f238805eeb8ebd4c')
for role in ('supervisor-inventree','supervisor-paperless'):
 for suffix in ('.json','.retiring.json'):
  p=root/'service-handles'/(role+suffix);assert not p.exists() and not p.is_symlink()
with socket.socket() as probe:probe.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);probe.bind(('127.0.0.1',18554))
role='supervisor-paperless';settings=root/'supervisor-secrets/rc7-gpg-v1/paperless/settings.ready-v1.json'
operator=Operator(SimpleNamespace(root=str(root),role=role,settings=str(settings),platform_image='sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea'))
operator.start();handle=read(operator.handle_path(role));fact_raw=(operator.events/(role+'-started.json')).read_bytes();fact=json.loads(fact_raw)
assert fact['handle']==handle and fact['state']['Running'] is True
process=fact['initial_process'];assert process_identity(process['pid'])['starttime']==process['starttime']
row={'role':role,'port':18554,'process':{k:process[k] for k in ('pid','starttime')},'handle':handle,'settings':str(settings),
 'settings_sha256':hashlib.sha256(settings.read_bytes()).hexdigest(),'started_sha256':hashlib.sha256(fact_raw).hexdigest(),'events':str(operator.events)}
print(json.dumps({'started':True,'environment_revision':'rc7-gpg-v1','project':'paperless','service_bindings':[row],'project_executions':0,
 'first_metadata_finalization_sha256':RESULT_SHA_VALUE,'original_retirement_operator_sha256':ORIGINAL_SHA_VALUE,'metadata_finalizer_source_sha256':FINALIZER_SHA_VALUE}))
'''
    for key,value in {'ROOT_VALUE':ROOT,'RESULT_VALUE':path,'RESULT_SHA_VALUE':digest,
            'FINALIZER_SHA_VALUE':FINALIZER_SHA,'ORIGINAL_SHA_VALUE':ORIGINAL_SHA,'AUDIT_SHA_VALUE':AUDIT_SHA}.items():
        source=source.replace(key,repr(value))
    return source

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--first-finalization-result');p.add_argument('--first-finalization-result-sha256');p.add_argument('--execute',action='store_true');args=p.parse_args(argv)
    if not args.execute:
        print(json.dumps({'prepared_only':True,'task_reads':0,'task_writes':0,'project_executions':0}));return 0
    result=run_python(build(args.first_finalization_result,args.first_finalization_result_sha256),label='start-gpg-v1-second-after-metadata-finalization',timeout_seconds=70)
    output={key:result[key] for key in ('exit_code','timed_out','diagnostics')}
    if result['exit_code']==0 and not result['timed_out']:output['result']=json.loads(result['stdout'].splitlines()[-1])
    print(json.dumps(output,ensure_ascii=False));return 0 if result['exit_code']==0 and not result['timed_out'] else 1

if __name__=='__main__':raise SystemExit(main())
