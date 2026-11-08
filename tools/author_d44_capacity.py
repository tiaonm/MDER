"""Author/freeze capacity revision only. No product/test import or host operations."""
from pathlib import Path
from datetime import datetime,timezone
import argparse,hashlib,json,uuid,copy

ROOT=Path(__file__).resolve().parents[1]
BASE='实施记录/D43_额度审查与引用基线_20261031.json'
BASE_SHA='2f952dea0cdc56bea9945722cbe5dd654cc78711f8f7ff8d208f702548a4ac4f'
OLD_BIND='规划/冻结计划/D42_process_crypto_artifact_binding_v1.json'
OLD_SHA='8fc3e372ffa0afff8ce987f51b240a0afe7d02e8e9dfd287eaa638b802857663'
PROPOSAL='规划/冻结计划/D43_来源容量最小调整待确认_v1.json'
PROPOSAL_SHA='95cb934bb541db014c04314d614724c813e4cd389f5128ed97c01d7536675052'
NEW_BIND='规划/冻结计划/D44_capacity_process_crypto_artifact_binding_v1.json'
PROFILE='project-configs/security-intake/d44-source-capacity-v1.json'

def read(p):return json.loads(Path(p).read_text(encoding='utf-8-sig'))
def encode(x):return (json.dumps(x,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode('utf-8')
def sha(p):
    h=hashlib.sha256()
    with Path(p).open('rb') as s:
        for b in iter(lambda:s.read(1024*1024),b''):h.update(b)
    return h.hexdigest()
def ref(p):
    p=Path(p);return {'path':p.relative_to(ROOT).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)}
def put(p,x):
    p=Path(p);p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb') as s:s.write(x if isinstance(x,bytes) else encode(x))
def require(x,why):
    if not x:raise ValueError(why)
def folder():
    f=Path((ROOT/'_work/d44_current.txt').read_text(encoding='utf-8').strip()).resolve()
    require(f.is_relative_to(ROOT/'runtime/d44/authoring'),'FOLDER_SCOPE');return f
def bootstrap():
    for n,d in [(BASE,BASE_SHA),(OLD_BIND,OLD_SHA),(PROPOSAL,PROPOSAL_SHA)]:require(sha(ROOT/n)==d,'PREVIOUS_IDENTITY:'+n)
    f=ROOT/'runtime/d44/authoring'/('capacity-'+datetime.now().strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:8]);f.mkdir(parents=True)
    base=read(ROOT/BASE)
    for row in base['files']:
        require(ref(ROOT/row['path'])==row,'PREVIOUS_CHANGED:'+row['path'])
        put(f/'before/source'/row['path'],(ROOT/row['path']).read_bytes())
    put(f/'before/source-manifest.json',base['files'])
    originals=[]
    for prefix in ('runtime/security','runtime/d34/acceptance','runtime/d35/review','runtime/d36','runtime/d37',
            'runtime/d38','runtime/d39','runtime/d40','runtime/d41','runtime/d42','runtime/d43',
            'rules','calibration','releases','tools/security-engines'):
        originals.extend(ref(p) for p in sorted((ROOT/prefix).rglob('*')) if p.is_file())
    put(f/'before/originals.json',originals)
    put(f/'authorization.json',{'schema':'d44-capacity-approval/v1',
        'source':'user reply to capacity question','answer':'确认10→11的最小容量方案',
        'proposal':{'path':PROPOSAL,'sha256':PROPOSAL_SHA},'capacity_revision_authorized':True,
        'new_actual_binding_approved':False,'build_authorized_this_turn':False,
        'acceptance_execution_authorized_this_turn':False,'preserve_history':True})
    (ROOT/'_work/d44_current.txt').write_text(str(f),encoding='utf-8')
    profile={'schema':'security-intake-capacity/v1','id':'d44-source-capacity/1.0.0',
        'workspace':hashlib.sha256(str(ROOT.resolve()).casefold().encode('utf-8')).hexdigest(),
        'default_upload_limit':10,'effective_upload_limit':11,
        'extension_calibration':{'dataset_id':'python-process-crypto-models-v1',
                                 'dataset_sha256':'d712c1ce104802e0a5f91697282cff67dde33b91e0bdf816adc265ede4016874'},
        'other_limits_unchanged':True,'proposal_sha256':PROPOSAL_SHA,
        'history_deletion':False,'automatic_rollback':False}
    put(ROOT/PROFILE,profile)
    put(f/'profile-identity.json',ref(ROOT/PROFILE))
    print(json.dumps({'folder':str(f),'profile':ref(ROOT/PROFILE),'old_files':len(originals),'source_references':len(base['files'])},ensure_ascii=False))

CAPACITY_FILES=['product_console/security/contracts.py','product_console/security/projects.py',
    'product_console/security/intake_capacity.py','verification/test_d44_source_quota.py',PROFILE,PROPOSAL]
ALLOWED_CHANGES={'DEVELOPMENT.md','规划/路线.md','product_console/__init__.py',
    'product_console/security/contracts.py','product_console/security/projects.py','product_console/security/routes.py',
    'product_console/security/process_crypto_rule_pack.py','product_console/security/process_crypto_pins.py'}

def freeze():
    require(sha(ROOT/OLD_BIND)==OLD_SHA and sha(ROOT/PROPOSAL)==PROPOSAL_SHA,'PARENT_IDENTITIES')
    f=folder();parent=read(ROOT/OLD_BIND);bound=copy.deepcopy(parent)
    # Rules, models, datasets and original 28 engineering contracts remain exact.
    for row in parent['rule_configs']+parent['model_files']+parent['datasets']+parent['adapter_files']:
        if row['path'] not in ALLOWED_CHANGES:
            p=ROOT/row['path'];require(p.stat().st_size==row['bytes'] and sha(p)==row['sha256'],'UNRELATED_BOUND_CHANGE:'+row['path'])
    pack=parent['rule_pack'];require(sha(ROOT/pack['path'])==pack['sha256'],'RULE_PACK_CHANGED')
    for row in read(ROOT/pack['path'])['files']+read(ROOT/pack['path'])['reference_files']:
        p=(ROOT/pack['path']).parent/row['path'];require(p.stat().st_size==row['bytes'] and sha(p)==row['sha256'],'PACKAGE_FILE_CHANGED')
    adapter_files=[ref(ROOT/r['path']) for r in parent['adapter_files']]
    capacity_files=[ref(ROOT/n) for n in sorted(CAPACITY_FILES)]
    source=(ROOT/'verification/test_d44_source_quota.py').read_text(encoding='utf-8')
    tests=[s.strip().split('(')[0].split()[1] for s in source.splitlines() if s.startswith('    def test_')]
    bound.update(schema='d44-capacity-process-crypto-artifact-binding/v1',
        parent_artifact_binding={'path':OLD_BIND,'sha256':OLD_SHA},
        parent_capacity_proposal={'path':PROPOSAL,'sha256':PROPOSAL_SHA},
        authorization='用户确认D43最小容量方案；本轮只实现并冻结新摘要，不构建/启停或开始A0/A1/A2。',
        capacity_revision_authorized=True,new_product_source_version='0.25.0rc2',
        runtime_reobserved_this_round=False,execution_authorized=False,execution_enabled=False,
        capacity_policy=ref(ROOT/PROFILE),capacity_files=capacity_files,
        capacity_scope={'workspace':read(ROOT/PROFILE)['workspace'],'default_upload_limit':10,
                        'effective_upload_limit':11,'extra_slot_calibration':read(ROOT/PROFILE)['extension_calibration'],
                        'other_limits_unchanged':True,'no_history_deleted':True},
        adapter_files=adapter_files,adapter_tree_sha256=hashlib.sha256(encode(adapter_files)).hexdigest(),
        capacity_tree_sha256=hashlib.sha256(encode(capacity_files)).hexdigest(),
        capacity_engineering_cases={'path':'verification/test_d44_source_quota.py','count':len(tests),'names':tests,'executed':False,
                                    'separate_from_D42_original28_engineering_cases':True},
        parent_authoring_tool=parent['authoring_tool'],authoring_tool=ref(ROOT/'tools/author_d44_capacity.py'),
        next_approval_required='confirm D44 actual binding and changed source identities before necessary builds/start and A0/A1/A2; capacity8 separately named; B/C/D excluded')
    bound['pin_bootstrap_note']='Current process_crypto_pins.py contains this binding hash; excluded from self-referential trees, exact bytes covered by the separate D44 source baseline. D42 original binding/pins backup retained.'
    put(ROOT/NEW_BIND,bound);binding_sha=sha(ROOT/NEW_BIND)
    dataset_pins={r['id']:(Path(r['path']).name,r['sha256']) for r in parent['datasets']}
    pins=('"""D44 capacity-bound identities; not runtime approval or validation scores."""\n'
          'PACK_SHA256 = '+repr(parent['rule_pack']['sha256'])+'\nBINDING_SHA256 = '+repr(binding_sha)+'\n'
          'DATASET_PINS = '+repr(dataset_pins)+'\n')
    (ROOT/'product_console/security/process_crypto_pins.py').write_text(pins,encoding='utf-8',newline='\n')
    output={'binding':ref(ROOT/NEW_BIND),'parent_binding_unchanged':ref(ROOT/OLD_BIND),
        'rule_pack_unchanged':ref(ROOT/pack['path']),'models_tree_sha256_unchanged':parent['models_tree_sha256'],
        'adapter_entrypoint_unchanged':ref(ROOT/'product_console/security/adapters/process_crypto.py'),
        'adapter_tree_sha256':bound['adapter_tree_sha256'],'capacity_tree_sha256':bound['capacity_tree_sha256'],
        'profile':ref(ROOT/PROFILE),'pins':ref(ROOT/'product_console/security/process_crypto_pins.py'),
        'original_engineering28_unchanged':parent['engineering_cases']['count'],'new_capacity_cases_not_executed':len(tests)}
    put(f/'actual-identities.json',output);print(json.dumps(output,ensure_ascii=False))

def seal():
    f=folder();ids=read(f/'actual-identities.json');bound=read(ROOT/NEW_BIND)
    for field in ('binding','parent_binding_unchanged','rule_pack_unchanged','adapter_entrypoint_unchanged','profile','pins'):
        require(ref(ROOT/ids[field]['path'])==ids[field],'FROZEN_IDENTITY_CHANGED:'+field)
    for row in bound['adapter_files']+bound['capacity_files']+bound['model_files']+bound['datasets']:
        p=ROOT/row['path'];require(p.stat().st_size==row['bytes'] and sha(p)==row['sha256'],'BOUND_FILE_CHANGED:'+row['path'])
    old=read(f/'before/originals.json')
    for row in old:require(ref(ROOT/row['path'])==row,'OLD_ORIGINAL_CHANGED:'+row['path'])
    previous=read(f/'before/source-manifest.json');changed=[]
    for row in previous:
        if ref(ROOT/row['path'])!=row:
            require(row['path'] in ALLOWED_CHANGES,'UNPLANNED_CHANGE:'+row['path']);changed.append(row['path'])
    require(len((ROOT/'DEVELOPMENT.md').read_text(encoding='utf-8').splitlines())<=60,'MANUAL_LINE_BUDGET')
    summary={'schema':'d44-capacity-authoring-summary/v1','sealed_utc':datetime.now(timezone.utc).isoformat(),
        'source_version':'0.25.0rc2','built_or_deployed':False,'runtime_reobserved':False,
        'effective_source_upload_limit_in_code':11,'default_and_other_workspace_limit':10,
        'extra_slot_only_A2':True,'old_files_unchanged':len(old),'previous_reference_files':len(previous),
        'changed_old_source_documents':changed,'parent_D42_binding_unchanged':OLD_SHA,
        'actual_binding_sha256':ids['binding']['sha256'],'rule_pack_sha256_unchanged':ids['rule_pack_unchanged']['sha256'],
        'model_tree_sha256_unchanged':ids['models_tree_sha256_unchanged'],
        'original_engineering_cases':28,'capacity_cases_authored_not_executed':8,
        'actions':{'tests':0,'A0':0,'A1':0,'A2':0,'engine':0,'build':0,'platform_lifecycle':0,
                   'database_or_API_access':0,'dataset_import':0,'history_deletion':0,'target_application':0,'new_evaluation':0},
        'execution_authorized':False,'new_actual_binding_approved':False,'human_person_days':None}
    put(f/'summary.json',summary)
    names={r['path'] for r in previous}|set(CAPACITY_FILES)|{NEW_BIND,'tools/author_d44_capacity.py',
        '实施记录/D44_最小容量修订任务卡.md','实施记录/D44_最小容量修订与实际摘要_20261031.md',
        '交付文档/D44_容量修订摘要确认与下一步.md'}
    baseline=ROOT/'实施记录/D44_rc2_源码与容量制品基线_20261031.json'
    put(baseline,{'schema':'d44-capacity-source-baseline/v1','source_version':'0.25.0rc2','built_or_deployed':False,
        'prior_baseline':{'path':BASE,'sha256':BASE_SHA},'parent_D42_binding_sha256':OLD_SHA,
        'actual_binding_sha256':ids['binding']['sha256'],'summary_sha256':sha(f/'summary.json'),
        'allowed_old_changes':sorted(ALLOWED_CHANGES),'files':[ref(ROOT/n) for n in sorted(names)]})
    index=[{'path':p.relative_to(f).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)} for p in sorted(f.rglob('*')) if p.is_file()]
    put(f/'evidence-index.json',{'schema':'d44-capacity-authoring-index/v1','private_local_not_customer_export':True,
                              'source_baseline_sha256':sha(baseline),'files':index})
    print(json.dumps({'capacity_revision_authored_not_run':True,'old_files_unchanged':len(old),'reference_files':len(names),
                      'actual_binding_sha256':ids['binding']['sha256'],'source_baseline_sha256':sha(baseline)},ensure_ascii=False))

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['bootstrap','freeze','seal']);a=p.parse_args()
    {'bootstrap':bootstrap,'freeze':freeze,'seal':seal}[a.action]()
