# 从受限静态绑定生成项目地图、适用计划和本地上下文；这不是运行轨迹、模型调用或漏洞可利用性确认。
"""Bounded source-derived project facts -> applicability -> local context."""
from engine_protocol.rules import digest
from engine_protocol.project import LIMITS,SCHEMA,ProjectAnalysis
from security_engine.rules.bindings import expressions
from .planner import plan
from .context import prepare

def source_span(origin):return dict(origin.coordinates)if origin.kind=='span'else None

# 登记全部输入元数据并有界收集函数、导入、调用与缺口；实际计数独立于截断后保存的列表。
def index(bindings,coverage,job,inventory):
    budget=bindings.budget;units=bindings.units;functions=[];imports=[];calls=[];gaps=[];counts={'functions':0,'calls':0,'gaps':0,'imports':0}
    files=[];by_path={r['path']:r for r in coverage}
    for row in inventory:
        c=by_path.get(row['path']);u=units.get(row['path'])
        files.append({**{k:row[k]for k in ('path','bytes','sha256')},'language':c['language']if c else 'unsupported',
            'state':c['state']if c else 'manifest_only','module_id':u.module_id if u else None,'reasons':list(c['reasons'])if c else ['metadata_only_not_parsed']})
    # 缺口计数先增加，保存列表受上限约束；不因超限丢失条目就宣称没有缺口。
    def gap(kind,path,span,fid=None,cid=None,reason=''):
        counts['gaps']+=1
        if len(gaps)>=LIMITS['gaps']:return
        body=[kind,path,span,fid,cid,reason]
        gaps.append({'id':'gap.'+digest(body),'kind':kind,'path':path,'span':span,'function_id':fid,'call_id':cid,
            'reason':reason[:2048],'impact':'此区域或关系尚未闭合，不得把无候选视为安全。','next_step':'核对相应源码、框架/模型条件或准备有引用的独立审查；当前不调用模型。'})
    for fn in bindings.program.functions:
        budget.poll();counts['functions']+=1
        if len(functions)>=LIMITS['functions']:continue
        is_request=any(bindings.parameter_roles.get(bindings.resolver.cell(fn.id,p.name,for_write=True),('',))[0].endswith('.request')for p in fn.parameters)
        functions.append({'id':fn.id,'path':fn.path,'name':fn.name[:512],'kind':fn.kind,'parent':fn.parent,'span':source_span(fn.origin),
            'entry_role':'module'if fn.kind=='module'else 'request_handler'if is_request else 'function'})
    fids={f['id']for f in functions};fpaths={f['id']:f['path']for f in functions}
    # 包装器能力冲突保留参数的真实原点/函数范围；文件级原点不补造精确位置。
    for item in getattr(getattr(bindings,'capability_links',None),'gaps',()):
        fn=bindings.functions[item.function_id]
        gap('binding_ambiguity',fn.path,source_span(item.origin),
            item.function_id if item.function_id in fids else None,
            reason=item.reason+':'+item.parameter)
    for f in functions:
        if f['parent']not in fids:f['parent']=None
    for unit in bindings.program.units:
        for spec in unit.imports:
            budget.poll();counts['imports']+=1
            targets=sorted(bindings.resolver.locate(unit,spec))
            if len(targets)>32:gap('import_targets_truncated',unit.source.path,source_span(spec.origin),reason='模块目标超过32个，仅保存部分引用，完整关系未闭合。')
            if len(imports)<LIMITS['imports']:
                imports.append({'id':'import.'+digest([unit.source.path,spec.local,spec.module,source_span(spec.origin)]),
                    'path':unit.source.path,'local':spec.local,'module':spec.module,'targets':targets[:32],
                    'span':source_span(spec.origin),'certainty':'static_module'if targets else 'external_or_missing'if spec.module else 'unknown'})
            if not targets:gap('import_boundary',unit.source.path,source_span(spec.origin),unit.module_id if unit.module_id in fids else None,
                reason='模块未纳入或为外部库；只使用已声明模型，不假定执行过模块初始化。')
        for diag in unit.diagnostics:
            gap('syntax_or_model',unit.source.path,source_span(diag.origin),reason=diag.reason)
    seen=set();observed_rules=set();possible_rules=set();possible_refs={}
    for fn in bindings.program.functions:
        for stmt in bindings.statements(fn.body):
            for expr in expressions(stmt):
                if expr.id in seen or expr.kind not in ('call','optional_call','construct')or not expr.args:continue
                seen.add(expr.id);budget.poll();counts['calls']+=1
                bound=bindings.calls.get(expr.id)
                if bound and bound['model'].get('rule'):observed_rules.add(bound['model']['rule'])
                hypothesis=getattr(bindings,'possible_calls',{}).get(expr.id)
                if hypothesis and hypothesis['model']['id']=='e-i3.possible-sequelize-query':
                    # 仅本次具体原件关系可安排条件分析；它从不写进公开model_bound行。
                    possible_rules.add(hypothesis['model']['rule'])
                    possible_refs[expr.id]=hypothesis['model']['rule']
                # 计数/完整绑定规则在公开截断之前收集；不引用未保存的caller或调用ID。
                if fn.id not in fids or len(calls)>=LIMITS['calls']:continue
                target=bound['target']if bound else bindings.qualify(expr.args[0],fn)
                descriptor=bound['model']if bound else None
                targets=tuple(t for t in (bindings.js_links.targets(expr.args[0],fn)if fn.language=='javascript'else bindings.local_functions(expr.args[0],fn))if t in fids)
                targets=sorted(set(targets));clipped=len(targets)>32;targets=targets[:32]
                row={'id':expr.id,'caller':fn.id,'path':fn.path,'span':source_span(expr.origin),'target_api':target,
                    'model_id':descriptor['id']if descriptor else None,'model_role':descriptor['role']if descriptor else None,
                    'targets':targets,'resolution':'model_bound'if descriptor else 'static_unique'if len(targets)==1 else 'static_multiple'if targets else 'unknown',
                    'cross_file':any(fpaths[t]!=fn.path for t in targets),'rule':descriptor.get('rule')if descriptor else None}
                calls.append(row)
                if clipped:
                    row['resolution']='unknown';gap('call_targets_truncated',fn.path,row['span'],fn.id,row['id'],'调用目标超过32个，只保留部分引用，完整关系未知。')
                if not descriptor and not targets:gap('unresolved_call',fn.path,row['span'],fn.id,row['id'],'没有唯一静态目标或受支持的API模型；运行时目标与副作用未知。')
                elif descriptor and descriptor['role']in ('opaque','callback'):gap('opaque_effect',fn.path,row['span'],fn.id,row['id'],'接口身份已建模，但I/O、回调和非局部副作用保持不透明。')
    for row in files:
        if row['state']in ('failed','not_run'):
            gap('source_not_analyzed',row['path'],None,reason=';'.join(row['reasons']))
        if row['language']=='unsupported'and row['path'].lower().endswith(('.html','.dust','.ejs','.pug','.jinja','.jinja2')):
            gap('template_body_not_analyzed',row['path'],None,reason='此模板正文只登记材料元数据，当前原生输入未解析，不能声称模板/存储型链路全覆盖。')
    # Duplicate import statements can legitimately share a module alias, but
    # their source spans distinguish facts; no duplicate public IDs permitted.
    imports=list({i['id']:i for i in imports}.values());gaps[:]=list({g['id']:g for g in gaps}.values())
    plans=plan(calls,job.selected_rules,[r['path']for r in files],observed_rules=observed_rules,
               possible_rules=possible_rules,possible_refs=possible_refs)
    bindings._mapped_call_ids=frozenset(row['id']for row in calls)
    return {'files':files,'functions':functions,'imports':imports,'calls':calls,'gaps':gaps,'plans':plans,'counts':counts,
            'units':units,'gap':gap,'bindings':bindings}

# 把使用槽位的真实缺口并入已截断地图；引用超限时保原点/原因，不引用不存在的公开call。
def usage_gaps(facts):
    bindings=facts['bindings'];budget=bindings.budget
    known_functions={f['id']for f in facts['functions']};known_calls={c['id']for c in facts['calls']}
    for origin,fid,cid,reason in getattr(bindings,'usage_gaps',()):
        budget.poll()
        if cid is not None and cid not in known_calls:
            reason += ';call_not_in_map:' + cid
        facts['gap']('binding_ambiguity',origin.path,source_span(origin),
                     fid if fid in known_functions else None,cid if cid in known_calls else None,reason=reason)

# 把规则求解覆盖缺口并入地图，再准备本地上下文和截断分母；未调用模型或补跑其他入口。
def finish(facts,rule_result,job,data,inventory):
    bindings=facts['bindings'];budget=bindings.budget
    usage_gaps(facts)
    analyzed={r['path']:r for r in rule_result['coverage']}
    for row in facts['files']:
        if row['path']in analyzed:
            row['state']=analyzed[row['path']]['state'];row['reasons']=list(analyzed[row['path']]['reasons'])
    for path,name in sorted(bindings.ambiguities):facts['gap']('binding_ambiguity',path,None,reason='绑定不唯一：'+name)
    # Coverage reasons include solver unknowns and budget seals, not merely CST
    # status. Preserve their file anchors instead of fabricating exact sites.
    for row in rule_result['coverage']:
        if row['reasons']:facts['gap']('coverage_partial',row['path'],None,reason=';'.join(row['reasons'])[:2048])
    # The closure may have appended to the captured list; deduplicate once.
    gaps=list({g['id']:g for g in facts['gaps']}.values())
    contexts=prepare(facts['functions'],facts['calls'],gaps,rule_result['observations'],data,facts['units'],budget)
    trunc=[]
    for name in ('functions','calls','gaps','imports'):
        if facts['counts'][name]>LIMITS[name]:trunc.append(name)
    # 函数上限也会使其调用行无法公开；总调用未达4000时仍须标调用引用不完整。
    if facts['counts']['calls']>len(facts['calls'])and'calls'not in trunc:trunc.append('calls')
    body={'schema':SCHEMA,'version':'0.1.0-rc1','task_id':job.task_id,'workspace':job.workspace,'project_id':job.project_id,'snapshot_id':job.snapshot_id,
        'input_sha256':digest([{k:r[k]for k in ('path','bytes','sha256')}for r in inventory]),
        'composition_sha256':job.composition_sha256,'rule_pack_sha256':job.rule_pack_sha256,'model_pack_sha256':job.model_pack_sha256,
        'source_execution':False,'model_calls':0,'dispatch_allowed':False,'processing_state':'partial'if gaps or trunc or rule_result['analysis_state']=='partial'else 'complete',
        **{k:facts[k]for k in ('files','functions','imports','plans')},'calls':[{k:v for k,v in c.items()if k!='rule'}for c in facts['calls']],
        'gaps':gaps,'contexts':contexts,'execution_rules':sorted({r for p in facts['plans']if p['execution']=='scheduled_native'for r in p['rule_ids']}),
        'coverage':{'input_files':len(facts['files']),'supported_files':len(job.files),'total_functions':facts['counts']['functions'],
                    'total_calls':facts['counts']['calls'],'total_gaps':facts['counts']['gaps'],'truncated':trunc},
        'limitations':['关系是获准源码的静态关系，不是运行轨迹或可利用性确认。','未知/未纳入/模板正文、复杂动态对象与业务预期仍保留缺口。',
            '上下文只在本地准备，来源为不可信材料；未批准任何模型、费用、外发或工具调用。','既有OSV/Semgrep方法需在原入口另行确认，当前任务没有替它们运行。']}
    body['id']='analysis.'+digest(body);return ProjectAnalysis.parse(body).as_dict()
