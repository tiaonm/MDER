# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Host AST algorithm controls ONLY: no fixed-runtime/native success claim.

Uses the accepted IR builder directly, like D108 host units. The production
runtime gate is not called, patched, bypassed or changed; no task is published.
"""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import ast
import json
from pathlib import Path
import sys
import traceback

ROOT=Path(__file__).resolve().parents[2]


def run(label, composition):
    base=ROOT/'runtime/security/native-engine/v1/compositions'/composition
    sys.path.insert(0,str(base));sys.path.append(str(working_path(ROOT, 'verification')))
    from engine_protocol.rules import digest, RuleJob
    from security_engine.rules.catalog import Catalogue
    from security_engine.rules.bindings import ModelBindings
    from security_engine.rules.engine import RuleEngine
    from security_engine.rules.evidence import candidates
    from security_engine.rules.framework import collect
    from security_engine.source import prepare_owned
    from security_engine.semantics.ir import Program,SourcePermit
    from security_engine.semantics.limits import Budget
    from security_engine.semantics.lowering.common import Builder
    from security_engine.semantics.lowering.python import PythonLowerer
    from d108_cases import cases as old
    from d109_cases import cases as new
    oracle=[r for r in old()+new() if r['path'].endswith('.py')]
    pack=base/'rules/native-source/0.1.1-rc1'
    rules=json.loads((pack/'rules.json').read_bytes());models=json.loads((pack/'models.json').read_bytes())
    catalogue=Catalogue.parse(rules,models);budget=Budget()
    data={r['path']:r['text'] if type(r['text']) is bytes else r['text'].encode('utf8') for r in oracle}
    entries={p:{'path':p,'bytes':len(raw),'sha256':digest(raw),'language':'python'} for p,raw in data.items()}
    bind={'workspace_id':'w.d109.host-algorithm','project_id':'p.d109.authored-controls','snapshot_id':'s.d109.host-algorithm'}
    table={**bind,'files':[{'path':p,'language_hint':'python','content_ref':{
        'schema':'se.content_ref/1','protocol_version':'1.0.0-rc1',**bind,'content_id':'c.'+r['sha256'],
        'bytes':r['bytes'],'sha256':r['sha256']}} for p,r in entries.items()]}
    units=[];facts={}
    for p,raw in data.items():
        source=prepare_owned(table,p,raw);budget.begin_parse(source)
        tree=ast.parse(source.data.decode('utf8'));model,imports=collect(tree,budget)
        facts[p]={'models':model,'imports':imports}
        builder=Builder(source,budget,'host-algorithm-only/not-native')
        units.append(builder.finish(PythonLowerer(builder,ast).body(tree.body)));budget.end_parse()
    permit=SourcePermit(tuple(sorted(bind.items())),frozenset((p,r['sha256'],'python') for p,r in entries.items()),'d109.host-only')
    bindings=ModelBindings(Program(tuple(units)),catalogue,budget,facts)
    engine=RuleEngine(bindings.transform(),permit,budget,catalogue,bindings);engine.run()
    job=RuleJob('host-algorithm','w.d109.host-algorithm','s.d109.host-algorithm','p.d109.authored-controls',
        tuple(entries.values()),catalogue.rule_sha,catalogue.model_sha,'0'*64,tuple(r['id'] for r in rules['rules']))
    observations,suppressed,gaps=candidates(engine,catalogue,job.selected_rules,entries,data,job)
    rows=[]
    for row in oracle:
        actual=sorted({r['rule_id'] for r in observations if r['source']['path']==row['path']})
        rows.append({'id':row['id'],'path':row['path'],'ok':actual==row['expected_rules'],'expected':row['expected_rules'],'actual':actual})
    out=ROOT/'runtime/d109/source-review-20261103-v1'/label;out.mkdir(exist_ok=False)
    value={'ok':all(r['ok'] for r in rows),'scope':'host AST algorithm controls ONLY, not fixed native/runtime acceptance',
           'cases':rows,'observations':observations,'activations':sorted(bindings.activations),'gaps':gaps,'suppressed':suppressed}
    (out/'result.json').write_text(json.dumps(value,ensure_ascii=False,indent=2),encoding='utf8')
    print(json.dumps({'ok':value['ok'],'tests':len(rows),'passed':sum(r['ok'] for r in rows),'failed':[r for r in rows if not r['ok']]},ensure_ascii=False))
    return 0 if value['ok'] else 1


if __name__=='__main__':raise SystemExit(run(sys.argv[1],sys.argv[2]))
