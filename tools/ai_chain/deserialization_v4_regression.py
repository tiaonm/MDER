"""D153一次定向及同预期开发回归；复用原准备/判定器，不取新来源或执行目标。"""
from pathlib import Path
import base64
import json
import sys
import time
import uuid

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'src'),str(Path(__file__).parent)]
from product_console.security import contracts as c
from product_console.security.ai import recipe_registry as recipes
import deserialization_v3_regression as previous

TARGETS=previous.TARGETS
BASELINES=previous.BASELINES
BASELINE_BINDING=previous.BASELINE_BINDING
BASELINE_BINDING_SHA=previous.BASELINE_BINDING_SHA
HOLDOUT_ORACLE=previous.HOLDOUT_ORACLE
HOLDOUT_ORACLE_SHA=previous.HOLDOUT_ORACLE_SHA
frozen=previous.frozen
evaluate_regions=previous.evaluate_regions
load=previous.load
save=previous.save


def main():
    """只允许运行一个新批次；同批相同项目复用，算法/输入变更则明确拒绝。"""
    if sys.argv[1:]!=['--execute']:
        raise SystemExit('Requires --execute; new version; no automatic repeat')
    out=ROOT/'runtime/d153/regression'/('run-'+time.strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6])
    out.mkdir(parents=True,exist_ok=False)
    started=time.monotonic();events=[];cache={}
    result={'schema':'d153-v4-known-source-regression/1','passed':False,'status':'preparing',
        'target_started':False,'model_calls':0,'docker_calls':0,'new_unseen_test_executed':False,
        'unseen_preparation_rejection':'runtime/d151/unseen-source-preparation-rejection.json'}
    try:
        recipe=recipes.recipe(recipes.DESERIALIZATION_V4_ID);identity=recipes.identity(recipe)
        # 原助手只改准确配方SHA；旧显示名保留，不改源码/版本材料/区段/标签以求通过。
        groups=previous.prepare_materials(out,recipe)
        save(out/'implementation.json',{'recipe':recipe,'engine_sha256':identity,
            'python_semantics':'target_minor_declaration_or_explicit_unknown_not_host_inference',
            'material_helper':'D151 exact frozen source/oracle helper; display label is not run identity'})

        def project(group):
            key=group['input_sha256']
            if c.digest(c.encoded(group['payload']))!=key or recipes.identity(recipe)!=identity:
                raise RuntimeError('D153_INPUT_OR_IMPLEMENTATION_CHANGED')
            if key in cache:
                events.append({'group':group['id'],'kind':'same_batch_verified_result_reuse','engine_sha256':identity})
                return cache[key]
            payload=group['payload']
            inputs={row['path']:base64.b64decode(row['content_base64'],validate=True)
                for row in payload['files']+payload.get('dependency_files',[])}
            value=recipes.analyze_project(inputs,recipe)
            save(out/('project-'+group['id']+'.json'),value);cache[key]=value
            events.append({'group':group['id'],'kind':'new_actual_static_analysis','source_files':len(payload['files'])})
            return value

        targeted=[]
        for group in groups:
            cases=[row for row in group['payload']['cases']if row['id']in TARGETS]
            if cases:
                targeted.extend(evaluate_regions({**group['payload'],'cases':cases},project(group))['results'])
        ok=len(targeted)==3 and all(row['passed']for row in targeted)
        save(out/'targeted.json',{'results':targeted,'passed':ok})
        result['targeted_passed']=sum(row['passed']for row in targeted)
        if not ok:
            result['status']='targeted_effect_failed';return 1
        evaluations=[{'layer':g['layer'],'group':g['id'],**evaluate_regions(g['payload'],project(g))}for g in groups]
        save(out/'unified-real-source-evaluations.json',evaluations)
        layers={}
        for layer in ('D149-real18','D150-real39'):
            rows=[r for e in evaluations if e['layer']==layer for r in e['results']]
            layers[layer]={'total':len(rows),'passed':sum(r['passed']for r in rows),
                'positive':sum(r['expected']=='candidate'for r in rows),
                'positive_hit':sum(r['expected']=='candidate'and bool(r['candidates'])for r in rows),
                'normal':sum(r['expected']=='no_candidate'for r in rows),
                'normal_no_method_alert_or_gap':sum(r['expected']=='no_candidate'and r['passed']for r in rows),
                'normal_with_other_limits':sum(r['expected']=='no_candidate'and bool(r['coverage_limitations'])for r in rows),
                'expected_gap':sum(r['expected']=='gap'for r in rows)}
        # 新方法不适用旧模糊前提时仍按原标签失败，绝不另造“修正后40/40”覆盖历史。
        old=load(ROOT/'rules/python-request-deserialization/0.2.0-rc1/corpus.json');compared=[]
        for case in old['cases']:
            actual=recipes.analyze(case['source'].encode('utf8'),case['path'],recipe)
            hit,gap=bool(actual['candidates']),bool(actual['gaps'])
            passed={'candidate':hit,'no_candidate':not hit and not gap,'gap':not hit and gap}[case['expected']]
            compared.append({'id':case['id'],'expected':case['expected'],'passed':passed,
                'source_sha256':c.digest(case['source'].encode('utf8')),'actual':actual})
        save(out/'unchanged-legacy40-comparison.json',{'cases':compared,'expectations_modified':False,
            'passed':all(r['passed']for r in compared),'counts':{'total':len(compared),'passed':sum(r['passed']for r in compared)},
            'notice':'旧标签及成绩保留；新次版本或未知策略不把历史标签改成当前通过。'})
        complete=all(r['total']==r['passed']for r in layers.values())
        result.update(passed=complete,status='known_real_repairs_verified_unseen_not_executed'if complete else'unified_real_effect_failed',
            layers=layers,legacy40_passed=sum(r['passed']for r in compared),legacy40_total=len(compared),
            unlabelled_candidates=sum(len(e['unlabelled_candidates'])for e in evaluations),engine_sha256=identity)
        return 0 if complete else 1
    except Exception as exc:
        import traceback
        result.update(status='failed',error_type=type(exc).__name__,error=str(exc))
        (out/'failure.traceback.txt').write_text(traceback.format_exc(),encoding='utf8');return 1
    finally:
        result['seconds']=time.monotonic()-started
        save(out/'analysis-events.json',events);save(out/'result.json',result)
        print(json.dumps({'passed':result['passed'],'status':result['status'],'result':str(out/'result.json')},ensure_ascii=False))


if __name__=='__main__':raise SystemExit(main())
