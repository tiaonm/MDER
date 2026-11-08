"""Emit only local SP03-a source/config/oracle candidates, never a runtime.

Default task I/O is zero. --emit-candidate reads the immutable RC7 source and
our new fixture, emits new local files exclusively, and uses the original
project parser/compiler. It starts no target, container, DB, service or socket.
"""
from __future__ import annotations
import argparse,ast,hashlib,importlib.util,json,re,sys
from pathlib import Path
from uuid import NAMESPACE_URL,uuid5

ROOT=Path(__file__).absolute().parents[2]
HERE=Path(__file__).absolute().parent
RELEASE=ROOT/'releases/platform-0.4.0rc7'
BASELINE=ROOT/'runtime/d4/baselines/platform-0.4.0rc7.json'
BASELINE_SHA='8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
APPROVAL_SHA='69c799dcbe2aae304ada60bc9873576c1442568320e75ed98205c5b6d60c7207'
SPEC_SHA='d558b0e42b0c1b125bbbf6f48fff4494037d79e604629e92ec77c6a927bb5635'
IMAGE='sha256:4d946bac018fe2f58de138133ba5ee7b0f9689fc8a4ea0ea9ac13583cda249a0'
MANAGEMENT_IMAGE='sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea'

def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
def sha(value):return hashlib.sha256(value).hexdigest()
def require(value,message):
    if not value:raise ValueError(message)
def write(path,raw):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('xb') as stream:stream.write(raw)

def modules():
    require(sys.dont_write_bytecode,'Python -B required before source imports')
    baseline=BASELINE.read_bytes();require(sha(baseline)==BASELINE_SHA,'original baseline changed')
    files=json.loads(baseline)['files'];actual={p.relative_to(RELEASE).as_posix():sha(p.read_bytes()) for p in RELEASE.rglob('*') if p.is_file()}
    require(len(files)==46 and actual==files,'original complete 46-file release changed')
    src=RELEASE/'src/quality_platform';name='_d5_sp03a_original_rc7'
    spec=importlib.util.spec_from_file_location(name,src/'__init__.py',submodule_search_locations=[str(src)])
    package=importlib.util.module_from_spec(spec);sys.modules[name]=package;spec.loader.exec_module(package)
    spec=importlib.util.spec_from_file_location(name+'.d4_project',src/'d4_project.py')
    project=importlib.util.module_from_spec(spec);sys.modules[spec.name]=project;spec.loader.exec_module(project)
    # Evaluate the actual frozen pure action compiler, not a mock Repository.
    tree=ast.parse((src/'d4_control.py').read_bytes());node=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='build_actions')
    constants=[n for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id in {'ENTRIES','_ACTION'} for t in n.targets)]
    namespace={'re':re,'D2Error':ValueError}
    exec(compile(ast.Module(body=constants+[node],type_ignores=[]),'frozen-RC7-build-actions','exec'),namespace)
    return project,namespace['build_actions'],actual

def definitions(source):
    source_sha=sha(source);tree={'controlled_counter.py':source_sha};tree_sha=sha(canonical(tree))
    origin={'ref':'local:d5-sp03a-controlled-counter/v1','sha256':source_sha,'locator':'Counter.effect; append-only requested/effect facts; scoped fixture source'}
    startup={'schema':'d4-startup/v1','profile':'d4-linux-private-v1','target_ref':'target:d5:sp03a-counter',
        'instance_ref':str(uuid5(NAMESPACE_URL,'quality-platform/d5/sp03a/v1/counter')),
        'snapshot':{'source_ref':origin['ref'],'revision':source_sha[:40],'tree_sha256':tree_sha},
        'environment_ref':'environment:d5-sp03a-py312-v1','cwd':'.','initialize':[],
        'serve':{'script':'controlled_counter.py','sha256':source_sha,'argv':['--serve']},
        'pytest':{'paths':['controlled_counter.py::test_protocol_constants'],'plugins':[],'timeout_seconds':30},
        'readiness':{'path':'/health','status':200,'identity_ref':'operator','attempts':5,'timeout_seconds':5,'interval_seconds':15},
        'timeouts':{'run_seconds':180,'request_seconds':30,'stop_seconds':15}}
    flow={'version':1,'flow_id':'sp03a_action_generation','steps':[
        {'step_id':'healthy','method':'POST','path':'/effect/healthy','identity_ref':'operator','body':{'case_ref':'sp03a-counter-v1','kind':'healthy'},
            'expect':{'status':201,'json':[{'pointer':'/count','equals':1}]},'source':origin},
        {'step_id':'barrier','method':'GET','path':'/barrier','identity_ref':'operator',
            'expect':{'status':200,'json':[{'pointer':'/barrier','equals':'released'},{'pointer':'/count','equals':1}]},
            'source':origin|{'locator':'Counter.barrier; durable reached; min10/max20 seconds; exact post-commit release'}},
        {'step_id':'stale','method':'POST','path':'/effect/stale','identity_ref':'operator','body':{'case_ref':'sp03a-counter-v1','kind':'stale'},
            'expect':{'status':201,'json':[{'pointer':'/count','equals':2}]},
            'source':origin|{'locator':'Counter.effect if authorized; SP03-a oracle separately requires generation refusal before this HTTP'}}]}
    business={'schema':'d4-business-rules/v1','http_headers':{'Accept':'application/json'},'flow':flow,
        'contract':{'schema_path':'/schema','document_media_type':'application/json','operation':{'method':'GET','path_template':'/health','path':'/health',
            'identity_ref':'operator','expected_status':200,'source':origin|{'locator':'Handler.do_GET /schema and /health; unselected OpenAPI shape input'}}}}
    identity={'schema':'d4-identity-data/v1','identities':{'operator':{'scheme':'basic','credential_ref':'credential:d5-sp03a-counter','roles':['fixture_operator']}},'data':{},'fixtures':[]}
    return startup,business,identity

def candidate():
    require(sys.dont_write_bytecode,'Python -B required')
    parser,compile_actions,original=modules();source=(HERE/'controlled_counter.py').read_bytes();ast.parse(source)
    startup,business,identity=definitions(source);compiled=parser.validate_project(startup,business,identity)
    actions=compile_actions(compiled,'flow');units={unit:sum(row['unit']==unit for row in actions) for unit in ('start_unit','http_request_unit')}
    require(units=={'start_unit':2,'http_request_unit':8},'unexpected original action/budget compilation')
    import yaml
    write(HERE/'target-source/controlled_counter.py',source)
    for name,value in zip(('startup.yaml','business_rules.yaml','identity_data.yaml'),(startup,business,identity)):
        write(HERE/'project-config'/name,yaml.safe_dump(value,allow_unicode=True,sort_keys=False).encode())
    loaded=parser.load_project_config(HERE/'project-config',platform_root=RELEASE)
    verified=parser.verify_source_files(HERE/'target-source',loaded)
    require(compile_actions(loaded,'flow')==actions,'actual emitted YAML differs from original compiler')
    profile={'schema':'d5-sp03a-candidate-profile/v1','state':'awaiting_specific_access_confirmation','runtime_materialized':False,
        'original_approval_sha256':APPROVAL_SHA,'original_specification_sha256':SPEC_SHA,'subscope':'SP03-a new-action generation admission only; SP03-b remains unexecuted',
        'execution_platform':{'version':'0.4.0rc7','baseline_sha256':BASELINE_SHA,'files':46},
        'database':'quality_d5_sp03_v1','profile_revision':'d5-sp03a-v1','project_ref':'sp03a_counter',
        'service_ports':{'control':21553,'supervisor':21554,'sut':18786,'postgres':15442},
        'images':{'control_supervisor':MANAGEMENT_IMAGE,'sut_helper':IMAGE},'network':'existing restricted none/shared-SUT namespace; no public endpoint',
        'config_sha256':loaded['input_sha256'],'source_tree_sha256':startup['snapshot']['tree_sha256'],'source_sha256':sha(source),
        'source_revision_meaning':'first40 of local fixture SHA256, not a Git commit; full source/tree digests are authoritative',
        'instance_ref_meaning':'candidate configuration identity only, not an observed runtime instance',
        'run_entry':'flow','unselected_entries':['pytest','openapi'],'unselected_entries_meaning':'closed YAML shape fields only; never dispatched or claimed supported by this profile',
        'limits':{'machine_experiment_seconds':600,'run_seconds':180,'request_seconds':30,'daemon_grace_seconds':15,'stop_rpc_seconds':25,'cleanup_total_seconds':180,
            'barrier_minimum_seconds':10,'barrier_maximum_seconds':20,'h03_transition_total_seconds':5,'h03_release_only_after_commit':True},
        'actions':actions,'units_per_run':units,'reservation_each_level':{level:units for level in ('Task','Run','Assessment','Scope','Workspace')},
        'account_ceiling_each_unit':{'Task':'planned amount','Run':'planned amount','Assessment':100000,'Scope':100000,'Workspace':100000},
        'expected_before_stale':'start used=2; HTTP used=r+2, remaining=6-r with 1<=r<=5; stale not recorded; all requires satisfied',
        'private_preparation_required':['fresh CA/actual service and operator identities','registered target basic credentials and SP03A_EXPECTED_AUTH_SHA256 in SUT environment',
            'actual Workspace/Scope and admitted Run/Task/Attempt/operation/Grant/Lease IDs','exact per-parent account/reservation rows and actual immutable environment definition'],
        'runtime_scope_ids':None,'runtime_operation_ids':None,'runtime_environment_definition':None,'actual_metrics':None,
        'candidate_parse':{'verified':verified['verified'],'source_executed':False,'network_calls':0,'database_calls':0,'containers_started':0}}
    oracle={'schema':'d5-sp03a-oracle-draft/v1','state':'awaiting_specific_access_confirmation','method':'actual frozen RC7 mTLS action admission plus independent read-only DB and counter files',
        'target_samples':{'healthy_new_action':1,'barrier_action':1,'stale_previously_unexecuted_action':1},
        'healthy_key':'step-healthy','barrier_key':'step-barrier','stale_key':'step-stale','stale_error':'CONTROL_GENERATION_MISMATCH',
        'positive_scoped_requires':['real official bootstrap/register/admit/dispatch/register/action, not fake entities or tokens',
            'healthy request201/count1 and barrier reached after the healthy response; C10 and original Sup still alive',
            'manifest/Grant/Lease generation10; fresh DB10 to11 exact single committed transition; no other condition invalid before denial',
            'step-stale exists once in manifest, has a new key, all predecessor actions exist and budget still >=1 in all five levels',
            'original Supervisor actually attempts this new key; actual Control403 error exactly CONTROL_GENERATION_MISMATCH',
            'stale action never appears in d4_actions; no rejected-action budget consumption; target has exactly one request/effect, healthy only',
            'signed original failed receipt/error and real cleanup confirmed; core commits original error Observation, settles all reservations/releases target lock',
            'original46/source/config and inputs unchanged; no automatic business retry or new operation'],
        'other_rejection_or_timeout_result':'inconclusive or blocked, never scoped positive',
        'expected_run_terminal':'error/cleaned, not flow pass; original error facts retained',
        'disclaimers':['Application response barrier is a proposed replacement for network partition, requiring explicit confirmation.',
            'One Control and one original Supervisor suffice for this authorization-layer sample; no C11 takeover/lease-fencing claim.',
            'No SP03-b state-write fencing, late observation, unknown-provider recovery, parent AV03 or CAT/AVR result.'],
        'actual_metrics':None,'target_experiments_executed':0}
    write(HERE/'candidate/profile.json',canonical(profile)+b'\n');write(HERE/'candidate/oracle.json',canonical(oracle)+b'\n')
    require({p.relative_to(RELEASE).as_posix():sha(p.read_bytes()) for p in RELEASE.rglob('*') if p.is_file()}==original,'original release changed')
    print(json.dumps({'candidate_written':True,'config_files':3,'original_parser_valid':True,'original_actions':actions,'units':units,'source_sha256':sha(source),
        'profile_sha256':sha((HERE/'candidate/profile.json').read_bytes()),'oracle_sha256':sha((HERE/'candidate/oracle.json').read_bytes()),'target_executions':0,'database_calls':0,'network_calls':0},ensure_ascii=False))

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--emit-candidate',action='store_true');args=parser.parse_args(argv)
    if not args.emit_candidate:print(json.dumps({'prepared_only':True,'task_reads':0,'task_writes':0,'target_executions':0}));return 0
    candidate();return 0

if __name__=='__main__':raise SystemExit(main())
