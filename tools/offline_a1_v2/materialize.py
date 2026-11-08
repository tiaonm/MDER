"""Create D48-requested new materials only; never invokes validators/tests."""
from pathlib import Path
import copy,importlib.metadata,importlib.util,json
from .common import require,strict_json,digest,encoded,save_new,tree_digest,same_tree
from .mapping import yaml_dump,yaml_load,changed_pattern,pointer_value

ROOT=Path(__file__).resolve().parents[2]
HOME=ROOT/'verification/offline_a1_v2_inputs/0.2.0-rc1'
DEP=ROOT/'tools/security-engines/offline-a1/0.2.0-rc1'
def ref(p):
    p=Path(p);return {'path':p.relative_to(ROOT).as_posix(),'bytes':p.stat().st_size,'sha256':digest(p.read_bytes())}
def main():
    require(not (HOME/'input-lock.json').exists(),'MATERIALS_APPEND_ONLY')
    plan_path=ROOT/'规划/冻结计划/D48_offline_A1_input_mapping_v1.json';plan=strict_json(plan_path.read_bytes())
    require(digest((ROOT/'规划/冻结计划/D48_offline_A1_revision_plan_binding_v1.json').read_bytes())=='9a5f58aadebc354c33f19ae7c522d3365abc5a1920f1e132b4339e393a481fa4','APPROVED_D48_PLAN')
    require(importlib.metadata.version('PyYAML')=='6.0.3','FIXED_HOST_SERIALIZER')
    sources={};source_rows=[];materials=[]
    def material(relative,tree,fields):
        raw=yaml_dump(tree);same_tree(tree,yaml_load(raw));p=HOME/'materials'/relative;save_new(p,raw)
        row={**ref(p),**fields,'relative_path':relative,'bytes':len(raw),'sha256':digest(raw),'typed_tree_sha256':tree_digest(tree),'line_count':max(1,len(raw.splitlines()))}
        materials.append(row);return row
    for spec in plan['normal_configs']:
        path=ROOT/spec['source']['path'];raw=path.read_bytes();require(digest(raw)==spec['source']['sha256'],'ORIGINAL_SOURCE_HASH')
        tree=strict_json(raw);sources[spec['source_name']]=tree;require(tree_digest(tree)==spec['source_typed_tree_sha256'],'D48_TYPED_TREE')
        source_rows.append({**ref(path),'name':spec['source_name']})
        material(spec['projected_relative_path'],tree,{'role':'normal','case_id':'normal-'+spec['source_name'].split('.')[0],
            'source_name':spec['source_name'],'source':spec['source'],'rule_ids':spec['rule_ids']})
    for spec in plan['parser_rejection_probes']:
        tree=sources[spec['original_config']];old=pointer_value(tree,spec['json_pointer'])
        require(digest(old.encode())==spec['original_pattern_sha256'],'D48_PATTERN_LEAF')
        derived=changed_pattern(tree,spec['json_pointer'],spec['replacement_pattern'])
        material(spec['projected_relative_path'],derived,{'role':'probe','case_id':spec['case_id'],'source_name':spec['original_config'],
            'rule_id':spec['rule_id'],'json_pointer':spec['json_pointer'],'replacement_pattern':spec['replacement_pattern'],
            'original_pattern_sha256':spec['original_pattern_sha256'],'allowed_changes':'one selected existing pattern-string leaf only'})
    for spec in plan['metacheck_source_controls']:
        require(tree_digest(spec['tree'])==spec['tree_sha256'],'D48_CONTROL_TREE')
        material(spec['projected_relative_path'],spec['tree'],{'role':'control','case_id':spec['case_id'],'control_role':spec['role'],
            'definition_tree':spec['tree'],'expected_metacheck_ids':spec['expected_metacheck_ids'],'control_definition':ref(plan_path)})
    original=ROOT/plan['metachecks_original']['path'];raw=original.read_bytes();require(digest(raw)==plan['metachecks_original']['sha256'],'OLD_METACHECK_BYTES')
    registry=strict_json(raw);require(registry['missed']==0 and len(registry['rules'])==6,'REGISTRY_NOT_PARTIAL')
    material('dependencies/metachecks.yaml',{'rules':registry['rules']},{'role':'metachecks','case_id':'six-metachecks',
        'definition_tree':{'rules':registry['rules']},'rule_ids':plan['metacheck_ids'],'original_snapshot':ref(original),
        'transport_normalization':'registry missed=0 retained separately; all six rule objects and notices preserved exactly'})
    contract={'schema':'offline-a1-producer-contract/v2','engine_version':'1.179.0',
        'source':ref(DEP/'references/semgrep_output_v1.py.reference'),
        'fixed_core_path':'/usr/lib/python3.12/site-packages/semgrep/bin/semgrep-core',
        'core_error_fields':{'error_type':'two-element array [PatternParseError, list<string> YAML path]; rules/index prefix required',
            'rule_id':'native string, required by acceptance although optional in producer schema','location':'native path/start/end required by acceptance although optional in schema',
            'severity':'error','message':'native nonempty string'},
        'match_fields':['check_id','path','start.line','start.col','end.line','end.col'],
        'target_field':'paths.scanned list of paths; exact 15 unique authorized entries required',
        'unknown_or_missing_fields':'fail/unsupported, never fill from expectation or parse arbitrary English message',
        'probe_allowed_exit_codes':[0,2],'probe_must_have_native_structured_error':True,'normal_and_meta_exit_code':0,
        'no_runtime_validation_claim':True}
    save_new(HOME/'producer-contract.json',contract)
    yaml_root=Path(importlib.util.find_spec('yaml').origin).parent
    dist=importlib.metadata.distribution('PyYAML');serializer_files=[]
    for p in sorted(yaml_root.rglob('*')):
        if p.is_file() and '__pycache__' not in p.parts and p.suffix.lower() not in {'.pyc','.pyo'}:serializer_files.append(ref(p))
    for relative in dist.files or []:
        p=Path(dist.locate_file(relative))
        if p.is_file() and '.dist-info' in p.as_posix() and (p.name in {'METADATA','WHEEL','LICENSE'} or 'licenses' in p.parts):serializer_files.append(ref(p))
    serializer={'schema':'offline-a1-serializer/v2','distribution':'PyYAML','version':'6.0.3','dumper':'yaml.SafeDumper subclass NoAliasDumper',
        'parameters':{'allow_unicode':True,'sort_keys':False,'default_flow_style':False,'width':4096,'line_break':'LF','explicit_start':False,'explicit_end':False},
        'files':serializer_files,'host_roundtrip_performed_for_materialization':True,'engine_ruamel_roundtrip_executed':False,'TJSON':'D48 TJSON/v1, not RFC8785'}
    save_new(HOME/'serializer.json',serializer)
    old_profile=strict_json((ROOT/'tools/security-engines/semgrep-offline-a1/0.1.0-rc1/container-profile.json').read_bytes())
    profile={**old_profile,'schema':'offline-a1-container-profile/v2','id':'security-offline-rule-validation/v2','entry_arguments':None,
        'entry_template':['-B','/src/inside.py','--execute','--lock=/src/lock.json','--run-id=<admitted>','--binding-sha256=<confirmed>'],
        'helper':'unchanged D46 Python-entrypoint native isolation guard + bounded DockerCommands; actual observations never rewritten',
        'mounts':['/src:readonly code and bound YAML materials','/rules:readonly original JSON configs']}
    save_new(HOME/'profile.json',profile)
    code=[]
    for name in ('common.py','mapping.py','verdict.py','inside.py'):code.append({**ref(ROOT/'tools/offline_a1_v2'/name),'name':name})
    old_d46=strict_json((ROOT/'runtime/d45/acceptance/models-20261031-032947-3b5273f7/final/resources/result.json').read_bytes())['containers']
    lock={'schema':'offline-a1-input-lock/v2','method_version':'0.2.0-rc1','D48_plan_binding_sha256':'9a5f58aadebc354c33f19ae7c522d3365abc5a1920f1e132b4339e393a481fa4',
        'engine_image':'semgrep/semgrep@sha256:cab19964e6c93019934252a9cd591d9b27df1e5b5d1734b26f4069ae51c295f8',
        'source_configs':source_rows,'materials':materials,'staged_code':code,'producer_contract':contract,'meta_registry_missed':0,
        'metacheck_ids':plan['metacheck_ids'],'meta_scan_targets':[x['relative_path'] for x in materials if x['role'] in {'normal','control'}],
        'prior_container_ids':[x['container_id'] for x in old_d46]+['a97bb6d40f176d38b34135982195670174279778fa679796fdfc77825af99f86'],
        'serializer':ref(HOME/'serializer.json'),'profile':ref(HOME/'profile.json'),'engineering_cases':ref(ROOT/'规划/冻结计划/D48_offline_A1_engineering_cases_v1.json'),
        'counts':{'original_config_files':3,'original_rule_ids':13,'normal_YAML':3,'parser_probe_YAML':13,'meta_control_YAML':12,'metacheck_dependency_YAML':1,'total_YAML':29,'meta_actual_target_paths':15},
        'budget':strict_json((ROOT/'规划/冻结计划/D48_offline_A1_revision_plan_v1.json').read_bytes())['proposed_budget'],
        'source_code_or_models_executed':False,'native_interface_or_YAML_acceptance_executed':False,'A2_gate_open':False}
    save_new(HOME/'input-lock.json',lock)
    save_new(ROOT/'runtime/d49/implementation-20261031-v1/materialization.json',{'schema':'d49-materialization-result/v1','materials':len(materials),
        'normal':3,'probes':13,'meta_controls':12,'meta_dependency':1,'host_source_typed_roundtrip':True,
        'tests_run':0,'engine_calls':0,'Docker_DB_API_calls':0,'A2_or_capacity_actions':0,'new_tool_acceptance':False,'input_lock':ref(HOME/'input-lock.json')})
    print(encoded({'input_lock':ref(HOME/'input-lock.json'),'YAML_files':len(materials),'checks_executed':False,'new_native_contract':ref(HOME/'producer-contract.json')}).decode())

if __name__=='__main__':main()
