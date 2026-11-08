"""File/JSON/AST inspection only. No product imports, engine, test or service calls.

Writes a NEW receipt/baseline, never rewrites a previous seal. Not a test runner.
"""
from pathlib import Path
import ast
import hashlib
import json
from datetime import datetime, timezone

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'runtime/d36/implementation-20261031'


def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()
def read(path): return json.loads(path.read_bytes())
def entry(path):return {'path':path.relative_to(ROOT).as_posix(),'bytes':path.stat().st_size,'sha256':sha(path)}
def write_new(path,value):
    data=(json.dumps(value,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode('utf-8')
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('xb') as stream:stream.write(data)
def require(value,name):
    if not value:raise ValueError(name)
def literal(path,key):
    tree=ast.parse(path.read_bytes(),filename=str(path))
    matches=[n for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(x,ast.Name) and x.id==key for x in n.targets)]
    require(len(matches)==1,'CONSTANT:'+key)
    return ast.literal_eval(matches[0].value)


def main():
    old=read(ROOT/'实施记录/D35_计划与引用基线_20261030.json')
    require(len(old['files'])==193,'PRIOR_BASELINE_COUNT')
    changed=[]
    for row in old['files']:
        backup=OUT/'backup'/row['path']
        require(backup.stat().st_size==row['bytes'] and sha(backup)==row['sha256'],'BACKUP:'+row['path'])
        if sha(ROOT/row['path'])!=row['sha256']:changed.append(row['path'])
    protected=read(ROOT/'runtime/d35/review/http-closure-20261030-232850-e0ffad68/originals-after.json')
    for row in protected:
        path=ROOT/row['path']
        require(path.stat().st_size==row['bytes'] and sha(path)==row['sha256'],'OLD_ORIGINAL:'+row['path'])

    packdir=ROOT/'rules/python-sql-flow/0.1.0-rc1'
    pack=read(packdir/'manifest.json')
    module=ROOT/'product_console/security/sql_rule_pack.py'
    binding_path=ROOT/literal(module,'BINDING_PATH');binding=read(binding_path)
    require(sha(packdir/'manifest.json')==literal(module,'SHA256')==binding['rule_pack']['sha256'],'PACK_SHA')
    require(sha(binding_path)==literal(module,'BINDING_SHA256'),'BINDING_SHA')
    require(sha(ROOT/binding['parent_plan']['path'])==binding['parent_plan']['sha256']==literal(module,'PLAN_SHA256'),'PARENT_PLAN')
    require(binding['execution_enabled'] is False and binding['execution_authorized'] is False,'NOT_AUTHORIZED')
    for row in pack['files']+pack['reference_files']:
        path=packdir/row['path']
        require(path.stat().st_size==row['bytes'] and sha(path)==row['sha256'],'PACK_FILE:'+row['path'])
    require((packdir/'baseline.json').read_bytes()==(ROOT/'rules/security-baseline/0.1.0/rules.json').read_bytes(),'LEGACY_RULE_BYTES')
    configs=read(packdir/'rules.json')
    require([x['id'] for x in configs['rules']]==pack['new_rule_ids'],'RULE_IDS')
    require(not any(x in (packdir/'rules.json').read_text(encoding='utf-8') for x in ['BenchmarkTest','expectedresults','expected_source']),'NO_EXPECTED_LABEL_DETECTION')
    pins=literal(ROOT/'product_console/security/calibration_datasets.py','PINS')
    counts=[]
    for dataset in binding['datasets']:
        path=ROOT/dataset['path'];value=read(path)
        require(sha(path)==dataset['sha256']==pins[dataset['id']][1],'DATASET_SHA')
        require(value['expected_rule_pack_sha256']==binding['rule_pack']['sha256'],'DATASET_PACK')
        require(value['source_files']==sorted(value['source_files'],key=lambda x:x['path']),'INTAKE_ORDER')
        for row in value['source_files']:
            source=ROOT/value['file_origins'][row['path']]['local_path']
            require(source.stat().st_size==row['bytes'] and sha(source)==row['sha256'],'SOURCE_BYTES')
        counts.append({'id':value['id'],'cases':len(value['cases']),'files':len(value['source_files']),
                       'positive_expectations':sum(x['expected'] for x in value['cases'])})
    names={row['path'] for row in old['files']}
    for prefix in ('rules/python-sql-flow/0.1.0-rc1','calibration/security-baseline-v1/d36-models'):
        names.update(p.relative_to(ROOT).as_posix() for p in (ROOT/prefix).rglob('*') if p.is_file())
    names.update(['product_console/security/sql_rule_pack.py','product_console/security/adapters/python_sql.py',
        'frontend/src/security/SQLRuleSelection.jsx','verification/test_d36_python_sql.py','tools/inspect_d36_artifacts.py',
        '规划/冻结计划/D36_sql_artifact_binding_v1.json','实施记录/D36_Python_SQL规则包任务卡.md','实施记录/D36_验收记录.md',
        '交付文档/D36_Python_SQL候选包确认与下一步.md','_work/d36_author.py','_work/d36_integrate.py',
        *[row['path'] for row in binding['datasets']]])
    ast_names=sorted(name for name in names if name.endswith('.py') and
        (name.startswith('product_console/') and (name in changed or name not in {x['path'] for x in old['files']})
         or name in {'verification/test_d36_python_sql.py','tools/inspect_d36_artifacts.py'}))
    for name in ast_names:ast.parse((ROOT/name).read_bytes(),filename=name)
    receipt={'schema':'d36-file-ast-inspection/v1','created_utc':datetime.now(timezone.utc).isoformat(),
             'inspection_only':True,'ast_parsed_product_and_engineering_source':ast_names,
             'product_code_imported':False,'engine_rule_syntax_validated':False,'unit_tests_executed':0,
             'engine_runs':0,'target_requests':0,'apps_started':0,'containers_created':0,'builds':0,'service_restarts':0,
             'old_reference_backups_verified':len(old['files']),'old_originals_unchanged':len(protected),
             'changed_prior_reference_files':changed,'datasets':counts,'rule_pack_sha256':sha(packdir/'manifest.json'),
             'binding_sha256':sha(binding_path),'limitations':['AST语法不检查Python名称解析或规则DSL语法。',
                 'JSON/摘要/字节核对不等于引擎兼容、模型效果、UI构建或完整接线验收。',
                 '未读取数据库/调用平台或Docker，不声称当前运行状态再次通过。']}
    write_new(OUT/'artifact-inspection.json',receipt)
    write_new(ROOT/'实施记录/D36_rc1_源码基线_20261031.json',{
        'schema':'d36-source-baseline/v1','source_version':'0.24.0rc1','published':False,
        'frozen_utc':datetime.now(timezone.utc).isoformat(),'prior_baseline':'实施记录/D35_计划与引用基线_20261030.json',
        'files':[entry(ROOT/name) for name in sorted(names)],'artifact_inspection_sha256':sha(OUT/'artifact-inspection.json'),
        'rule_pack_sha256':receipt['rule_pack_sha256'],'binding_sha256':receipt['binding_sha256'],
        'runtime_version_not_upgraded':True,'validation':'not_executed','execution_authorized':False})
    print(json.dumps({'old_originals_unchanged':len(protected),'ast_files':len(ast_names),'bound_source_files':len(names),
                      'rule_pack_sha256':receipt['rule_pack_sha256'],'tests_or_checks_started':0},ensure_ascii=False))


if __name__=='__main__':main()
