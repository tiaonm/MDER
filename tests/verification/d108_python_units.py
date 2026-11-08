# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Host algorithm units, NOT fixed-runtime/native acceptance.

Exercise the Python lowering builder directly with the host stdlib AST. Never
changes the production runtime gate and never counts these as native cases.
"""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import ast
from dataclasses import replace
from pathlib import Path
import json
import sys
import traceback

ROOT=Path(__file__).resolve().parents[2]
HOME=ROOT/'runtime/d108/rules-platform-20261103-v1'


def run(label, composition):
    sys.path.insert(0,str(ROOT/'runtime/security/native-engine/v1/compositions'/composition))
    from engine_protocol.rules import digest
    from security_engine.rules.catalog import Catalogue
    from security_engine.rules.bindings import ModelBindings
    from security_engine.rules.engine import RuleEngine
    from security_engine.rules.evidence import candidates
    from security_engine.source import prepare_owned
    from security_engine.semantics.ir import Program,SourcePermit
    from security_engine.semantics.limits import Budget
    from security_engine.semantics.lowering.common import Builder
    from security_engine.semantics.lowering.python import PythonLowerer
    from engine_protocol.rules import RuleJob
    sys.path.append(str(working_path(ROOT, 'verification')))
    from d108_cases import cases
    pack=ROOT/'rules/native-source/0.1.0-rc1'
    rules=json.loads((pack/'rules.json').read_bytes());models=json.loads((pack/'models.json').read_bytes())
    catalogue=Catalogue.parse(rules,models)
    rows=[]
    for case in cases():
        if case['language']!='python':continue
        try:
            raw=case['text'].encode() if type(case['text']) is str else case['text']; path=case['path']
            entry={'path':path,'bytes':len(raw),'sha256':digest(raw),'language':'python'}
            bind={'workspace_id':'w.d108.unit','project_id':'p.d108.unit','snapshot_id':'s.d108.unit'}
            table={**bind,'files':[{'path':path,'language_hint':'python','content_ref':{
                'schema':'se.content_ref/1','protocol_version':'1.0.0-rc1',**bind,'content_id':'c.unit','bytes':len(raw),'sha256':digest(raw)}}]}
            source=prepare_owned(table,path,raw);budget=Budget();budget.begin_parse(source)
            builder=Builder(source,budget,'host-algorithm-units/not-native')
            unit=builder.finish(PythonLowerer(builder,ast).body(ast.parse(source.data.decode()).body));budget.end_parse()
            program=Program((unit,));permit=SourcePermit(tuple(sorted(bind.items())),frozenset(((path,digest(raw),'python'),)),'unit-only')
            binding=ModelBindings(program,catalogue,budget);engine=RuleEngine(binding.transform(),permit,budget,catalogue,binding);result=engine.run()
            job=RuleJob('unit','w.d108.unit','s.d108.unit','p.d108.unit',(entry,),catalogue.rule_sha,catalogue.model_sha,'0'*64,tuple(r['id']for r in rules['rules']))
            out,suppressed,gaps=candidates(engine,catalogue,job.selected_rules,{path:entry},{path:raw},job)
            actual=sorted({r['rule_id']for r in out}); ok=actual==case['expected_rules']
            rows.append({'id':case['id'],'ok':ok,'actual':actual,'expected':case['expected_rules'],'suppressed':suppressed,
                'observations':out,'activations':sorted(binding.activations),'diagnostics':[r.reason for r in result.diagnostics],
                'gaps':gaps})
        except Exception:
            rows.append({'id':case['id'],'ok':False,'traceback':traceback.format_exc()})
    output=HOME/label;output.mkdir(exist_ok=False)
    (output/'result.json').write_text(json.dumps({'scope':'host algorithm units, no native/runtime compatibility claim','cases':rows},ensure_ascii=False,indent=2),encoding='utf8')
    print(json.dumps({'total':len(rows),'passed':sum(r['ok']for r in rows),'failures':[{k:v for k,v in r.items()if k not in ('observations','activations')}for r in rows if not r['ok']]},ensure_ascii=False))
    return 0 if all(r['ok']for r in rows)else 1


if __name__=='__main__':raise SystemExit(run(sys.argv[1],sys.argv[2]))
