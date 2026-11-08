# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Algorithm controls ONLY; no production runtime gate changes or native credit."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import ast
import json
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[2]
HOME=ROOT/'runtime/d110/real-source-binding-20261103-v1'


def run(label,composition):
    base=ROOT/'runtime/security/native-engine/v1/compositions'/composition
    sys.path.insert(0,str(base));sys.path.append(str(working_path(ROOT, 'verification')))
    from engine_protocol.rules import digest,RuleJob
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
    from d108_cases import cases as a
    from d109_cases import cases as b
    from d110_cases import cases as c
    oracle=[r for r in a()+b()+c()if r['path'].endswith('.py')]
    data={r['path']:r['text']if type(r['text'])is bytes else r['text'].encode('utf8')for r in oracle}
    entries={p:{'path':p,'bytes':len(raw),'sha256':digest(raw),'language':'python'}for p,raw in data.items()}
    bind={'workspace_id':'w.d110.host','project_id':'p.d110.authored','snapshot_id':'s.d110.host'}
    table={**bind,'files':[{'path':p,'language_hint':'python','content_ref':{'schema':'se.content_ref/1','protocol_version':'1.0.0-rc1',**bind,'content_id':'c.'+r['sha256'],'bytes':r['bytes'],'sha256':r['sha256']}}for p,r in entries.items()]}
    pack=base/'rules'/json.loads((base/'composition-manifest.json').read_bytes())['rule_pack']
    catalogue=Catalogue.parse(json.loads((pack/'rules.json').read_bytes()),json.loads((pack/'models.json').read_bytes()))
    budget=Budget();units=[];facts={}
    for path,raw in data.items():
        source=prepare_owned(table,path,raw);budget.begin_parse(source);tree=ast.parse(source.data.decode('utf8'))
        models,imports=collect(tree,budget);facts[path]={'models':models,'imports':imports}
        builder=Builder(source,budget,'host-only/not-native');units.append(builder.finish(PythonLowerer(builder,ast).body(tree.body)));budget.end_parse()
    permit=SourcePermit(tuple(sorted(bind.items())),frozenset((p,r['sha256'],'python')for p,r in entries.items()),'host-only')
    bindings=ModelBindings(Program(tuple(units)),catalogue,budget,facts);engine=RuleEngine(bindings.transform(),permit,budget,catalogue,bindings);engine.run()
    job=RuleJob('host','w.d110.host','s.d110.host','p.d110.authored',tuple(entries.values()),catalogue.rule_sha,catalogue.model_sha,'0'*64,tuple(r['id']for r in catalogue.rules))
    observations,_,_=candidates(engine,catalogue,job.selected_rules,entries,data,job)
    cases=[{'id':r['id'],'expected':r['expected_rules'],'actual':sorted({o['rule_id']for o in observations if o['source']['path']==r['path']})}for r in oracle]
    for r in cases:r['ok']=r['expected']==r['actual']
    out=HOME/label;out.mkdir(exist_ok=False)
    value={'ok':all(r['ok']for r in cases),'scope':'host AST algorithm only, not native','cases':cases}
    (out/'result.json').write_text(json.dumps(value,ensure_ascii=False,indent=2),encoding='utf8')
    print(json.dumps({'ok':value['ok'],'cases':len(cases),'failed':[r for r in cases if not r['ok']]},ensure_ascii=False));return 0 if value['ok']else 1


if __name__=='__main__':raise SystemExit(run(sys.argv[1],sys.argv[2]))
