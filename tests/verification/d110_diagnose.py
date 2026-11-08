# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Host AST diagnostic of approved bytes; NOT fixed native acceptance.
No target imports, no runtime-gate patch, no target application or network.
"""
import ast
from pathlib import Path
import json
import sys
ROOT=Path(__file__).resolve().parents[2]
HOME=ROOT/'runtime/d110/real-source-binding-20261103-v1'


def run(label,composition):
    base=ROOT/'runtime/security/native-engine/v1/compositions'/composition
    sys.path.insert(0,str(base))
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
    task=ROOT/'runtime/security/v1/tasks/st-bd268cf5989357b4aed3fdbc4a5c9d59'
    original=json.loads((task/'job/job.json').read_bytes())
    data={r['path']:(task/'job/source'/r['path']).read_bytes()for r in original['files']if r['language']=='python'}
    entries={p:{'path':p,'bytes':len(raw),'sha256':digest(raw),'language':'python'}for p,raw in data.items()}
    bind={'workspace_id':original['workspace'],'project_id':original['project_id'],'snapshot_id':original['snapshot_id']}
    table={**bind,'files':[{'path':p,'language_hint':'python','content_ref':{'schema':'se.content_ref/1',
        'protocol_version':'1.0.0-rc1',**bind,'content_id':'c.'+r['sha256'],'bytes':r['bytes'],'sha256':r['sha256']}}for p,r in entries.items()]}
    budget=Budget();units=[];facts={}
    for path,raw in data.items():
        source=prepare_owned(table,path,raw);budget.begin_parse(source)
        tree=ast.parse(source.data.decode('utf8'));models,imports=collect(tree,budget)
        facts[path]={'models':models,'imports':imports}
        builder=Builder(source,budget,'host-diagnostic/not-native')
        units.append(builder.finish(PythonLowerer(builder,ast).body(tree.body)));budget.end_parse()
    pack=base/'rules'/json.loads((base/'composition-manifest.json').read_bytes())['rule_pack']
    catalogue=Catalogue.parse(json.loads((pack/'rules.json').read_bytes()),json.loads((pack/'models.json').read_bytes()))
    program=Program(tuple(units));bindings=ModelBindings(program,catalogue,budget,facts)
    permit=SourcePermit(tuple(sorted(bind.items())),frozenset((p,r['sha256'],'python')for p,r in entries.items()),'d110.host-diagnostic')
    engine=RuleEngine(bindings.transform(),permit,budget,catalogue,bindings);private=engine.run()
    job=RuleJob('diagnostic',bind['workspace_id'],bind['snapshot_id'],bind['project_id'],tuple(entries.values()),catalogue.rule_sha,catalogue.model_sha,'0'*64,tuple(r['id']for r in catalogue.rules))
    observations,_,gaps=candidates(engine,catalogue,job.selected_rules,entries,data,job)
    relevant=[]
    for descriptor,request in engine.sinks.values():
        point=request.origin;line=point.point('start_line')
        if point.path=='introduction/views.py'and line in (159,211,869):
            relevant.append({'model':descriptor['id'],'line':line,'caller':request.caller,
                'arguments':[{'sources':sorted(v.sources),'types':sorted(v.types),'unknowns':sorted(v.unknowns),'init':sorted(v.init)}for v in request.arguments]})
    fn_rows=[]
    for fn in private.functions:
        source=engine.resolver.functions[fn.function_id]
        if source.path=='introduction/views.py'and (source.name in ('sql_lab','insec_des_lab')or source.origin.point('start_line')==846):
            steps=[{'op':e.operation,'line':e.origin.point('start_line'),'unknowns':sorted(e.unknowns),'sources':sorted(e.sources)}for e in engine.evidence.values()if e.function_id==source.id]
            fn_rows.append({'name':source.name,'id':source.id,'line':source.origin.point('start_line'),'state':fn.processing_state,'reasons':list(fn.reasons),'steps':steps})
    value={'scope':'host AST diagnostic only; not native','observations':[{'rule':r['rule_id'],'path':r['source']['path'],'line':r['start']['line']}for r in observations],
        'relevant_sinks':relevant,'functions':fn_rows,'activations':sorted(bindings.activations),
        'sources':[{'path':v['origin'].path,'line':v['origin'].point('start_line'),'target':v['target']}for v in bindings.sources.values()if v['origin'].path=='introduction/views.py'],
        'gaps':gaps,'sealed':budget.sealed}
    out=HOME/label;out.mkdir(exist_ok=False);(out/'result.json').write_text(json.dumps(value,ensure_ascii=False,indent=2),encoding='utf8')
    print(json.dumps({k:v for k,v in value.items()if k not in ('activations','sources','gaps')},ensure_ascii=False))


if __name__=='__main__':run(sys.argv[1],sys.argv[2])
