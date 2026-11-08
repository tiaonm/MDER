"""D151三断点→原18/39实源统一回归；不取新源码、不执行目标或调用AI。

原预期不改。准确算法/材料相同时复用本批项目原件计算，不用旧标签补结果；
算法改变就换批次，新失败和旧冻结资料均不覆盖。旧内部40单列比较，冲突留失败。
"""
from pathlib import Path
from datetime import datetime,timezone
import base64
import json
import sys
import time
import uuid

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'src'),str(Path(__file__).parent)]
from product_console.security import contracts as c
from product_console.security.ai import recipe_registry as recipes
from product_console.security.ai import rule_datasets
from deserialization_regression import evaluate_regions

TARGETS={'tiwap-f01-r01','tiwap-f10-r04','logic-bench-f02-r02'}
BASELINES=['runtime/d150/development-regression-r2/payloads/1.json',
           'runtime/d150/development-regression-r2/payloads/2.json']
BASELINE_BINDING='runtime/d150/development-regression-r2/binding.json'
BASELINE_BINDING_SHA='3d98809bb57139c66dc9fab0af551743ad1b123dbd46c42cd75f8024a49c09ea'
HOLDOUT_ORACLE='runtime/d150/holdout/oracle-freeze.json'
HOLDOUT_ORACLE_SHA='edead6c2cee4ba28c6250e0963aad11e96c126cbdd0f6ed3fbcbc413c972274e'


def load(path):return json.loads(Path(path).read_bytes())


def save(path,value):
    """只追加，任何重派都必须有新的修订身份与独占批次。"""
    with Path(path).open('xb')as stream:stream.write(c.encoded(value))


def frozen(path,sha,size=None):
    """先核原始字节再解析；标签或参考清单被改时不能重新摘要后接收。"""
    raw=(ROOT/path).read_bytes()
    if c.digest(raw)!=sha or size is not None and len(raw)!=size:
        raise ValueError('D151_BASELINE_BYTES_CHANGED:'+path)
    return raw,json.loads(raw)


def prepare_materials(out,recipe):
    """只替换方法摘要和显示名；逐件证明原源/区间/预期/oracle相同。"""
    _,previous=frozen(BASELINE_BINDING,BASELINE_BINDING_SHA)
    _,independent=frozen(HOLDOUT_ORACLE,HOLDOUT_ORACLE_SHA)
    references={row['path']:row for row in previous['payloads']}
    references.update({row['dataset']['path']:row['dataset']for row in independent['datasets']})
    names=BASELINES+independent['dataset_inputs']
    if len(names)!=6 or len(set(names))!=6 or set(names)!=set(references):
        raise ValueError('D151_BASELINE_SET_CHANGED')
    groups=[];source_refs=[]
    for index,name in enumerate(names):
        reference=references[name];raw,before=frozen(name,reference['sha256'],reference['bytes'])
        value={**before,'name':'D151-development-'+str(index+1),'recipe_sha256':c.digest(c.encoded(recipe))}
        # 比较完整原件和预期，不从已存passed字段还原或重写oracle。
        assert value['files']==before['files'] and value['cases']==before['cases']
        assert value.get('dependency_files')==before.get('dependency_files')
        rule_datasets._manifest(value)
        material=out/('group-'+str(index+1)+'.json');save(material,value)
        groups.append({'id':str(index+1),'layer':'D149-real18'if index<2 else'D150-real39',
            'payload':value,'input_sha256':c.digest(c.encoded(value))})
        source_refs.append({'path':name,'sha256':c.digest(raw),'bytes':len(raw),
            'original_source_case_oracle_sha256':c.digest(c.encoded({k:before.get(k)for k in('files','cases','dependency_files')}))})
    all_cases=[row for group in groups for row in group['payload']['cases']]
    if len(all_cases)!=57 or sum(row['id']in TARGETS for row in all_cases)!=3:
        raise ValueError('D151_BASELINE_CASE_SET_CHANGED')
    save(out/'material-binding.json',{'role':'development_regression_not_unseen','source_refs':source_refs,
        'original_cases':sum(len(group['payload']['cases'])for group in groups),'target_case_ids':sorted(TARGETS),
        'model_calls':0,'new_source_fetches':0,'expectations_modified':False})
    return groups


def main():
    """先验证三真实断点，再统一实际分母；同输入的本批计算可准确回读。"""
    if sys.argv[1:]!=['--execute']:raise SystemExit('Requires --execute; new batch; no automatic retry')
    out=ROOT/'runtime/d151/regression'/('run-'+time.strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6])
    out.mkdir(parents=True,exist_ok=False);started=time.monotonic();result={'passed':False,'status':'preparing',
        'target_started':False,'model_calls':0,'docker_calls':0,'new_unseen_test_executed':False,
        'unseen_preparation_rejection':'runtime/d151/unseen-source-preparation-rejection.json'}
    cache={};events=[]
    try:
        recipe=recipes.recipe(recipes.DESERIALIZATION_V3_ID);identity=recipes.identity(recipe)
        groups=prepare_materials(out,recipe)
        save(out/'implementation.json',{'recipe':recipe,'engine_sha256':identity,'python_semantics':'explicit_method_python3_condition_not_runtime_execution'})

        def project(group):
            key=group['input_sha256']
            # 命中缓存也必须重核输入和算法，不能把最后一次fresh计算后的变化漏掉。
            if c.digest(c.encoded(group['payload']))!=key:
                raise RuntimeError('D151_MATERIAL_CHANGED_DURING_BATCH')
            if recipes.identity(recipe)!=identity:raise RuntimeError('D151_IMPLEMENTATION_CHANGED_DURING_BATCH')
            if key in cache:
                events.append({'group':group['id'],'kind':'same_batch_verified_result_reuse','engine_sha256':identity})
                return cache[key]
            payload=group['payload'];files={row['path']:base64.b64decode(row['content_base64'],validate=True)
                for row in payload['files']+payload.get('dependency_files',[])}
            value=recipes.analyze_project(files,recipe)
            save(out/('project-'+group['id']+'.json'),value);cache[key]=value
            events.append({'group':group['id'],'kind':'new_actual_static_analysis','source_files':len(payload['files'])})
            return value

        targeted=[]
        for group in groups:
            cases=[row for row in group['payload']['cases']if row['id']in TARGETS]
            if cases:
                target={**group['payload'],'cases':cases}
                targeted.extend(evaluate_regions(target,project(group))['results'])
        save(out/'targeted.json',{'results':targeted,'passed':len(targeted)==3 and all(row['passed']for row in targeted)})
        if len(targeted)!=3 or not all(row['passed']for row in targeted):
            result.update(status='targeted_effect_failed',targeted_passed=sum(row['passed']for row in targeted));return 1
        evaluations=[]
        for group in groups:
            evaluations.append({'layer':group['layer'],'group':group['id'],**evaluate_regions(group['payload'],project(group))})
        save(out/'unified-real-source-evaluations.json',evaluations)
        layers={}
        for layer in('D149-real18','D150-real39'):
            rows=[row for e in evaluations if e['layer']==layer for row in e['results']]
            layers[layer]={'total':len(rows),'passed':sum(row['passed']for row in rows),
                'positive':sum(row['expected']=='candidate'for row in rows),
                'positive_hit':sum(row['expected']=='candidate'and bool(row['candidates'])for row in rows),
                'normal':sum(row['expected']=='no_candidate'for row in rows),
                'normal_no_method_alert_or_gap':sum(row['expected']=='no_candidate'and row['passed']for row in rows),
                'normal_with_other_limits':sum(row['expected']=='no_candidate'and bool(row['coverage_limitations'])for row in rows),
                'expected_gap':sum(row['expected']=='gap'for row in rows)}
        # 冻结40保留原标签；新Python3类型证明旧conditional标签不成立时必须显式失败。
        corpus=load(ROOT/'rules/python-request-deserialization/0.2.0-rc1/corpus.json');compared=[]
        for case in corpus['cases']:
            actual=recipes.analyze(case['source'].encode('utf8'),case['path'],recipe)
            hit,gap=bool(actual['candidates']),bool(actual['gaps'])
            passed={'candidate':hit,'no_candidate':not hit and not gap,'gap':not hit and gap}[case['expected']]
            compared.append({'id':case['id'],'expected':case['expected'],'passed':passed,
                'source_sha256':c.digest(case['source'].encode('utf8')),'actual':actual})
        save(out/'unchanged-legacy40-comparison.json',{'cases':compared,'expectations_modified':False,
            'passed':all(row['passed']for row in compared),'counts':{'total':len(compared),'passed':sum(row['passed']for row in compared)},
            'notice':'旧0.2及其成绩保留；比较针对新Python3类型语义，不把冲突改标签或补unknown求过。'})
        full_pass=all(row['passed']==row['total']for row in layers.values())
        result.update(passed=full_pass,status='known_real_repairs_verified_unseen_not_executed'if full_pass else'unified_real_effect_failed',
            targeted_passed=3,layers=layers,legacy40_passed=sum(row['passed']for row in compared),legacy40_total=len(compared),
            unlabelled_candidates=sum(len(e['unlabelled_candidates'])for e in evaluations),engine_sha256=identity)
        return 0 if full_pass else 1
    except Exception as exc:
        import traceback
        result.update(status='failed',error_type=type(exc).__name__,error=str(exc))
        (out/'failure.traceback.txt').write_text(traceback.format_exc(),encoding='utf8');return 1
    finally:
        result['seconds']=time.monotonic()-started;save(out/'analysis-events.json',events);save(out/'result.json',result)
        print(json.dumps({'result':str(out/'result.json'),'status':result['status'],'passed':result['passed']},ensure_ascii=False))


if __name__=='__main__':raise SystemExit(main())
