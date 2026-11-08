# AI取材边界以现有分析/源码字节为权威，只允许获准的精确上下文与ID，不提供任意路径读取。
# 原生事实、AI上下文和模型意见分别保留；构造上下文不执行目标或发布规则。
"""Only validated project contexts and bounded, identity-addressed read tools."""
from copy import deepcopy
from .. import contracts as c
from ..project_analysis import ProjectAnalysisViews
from ..findings import Findings
from .. import task_records as records
from ...local_projects import ordinary
from .contracts import MODES,budget,PROMPT_VERSION

BASIS=('workspace','project_id','snapshot_id','input_sha256','composition_sha256','rule_pack_sha256','model_pack_sha256')


def function_regions(analysis, entries, read_source, maximum=128):
    """补充可显式选择的函数邻域；不依赖旧告警排名，也不改变原生事实。

    仅消费当前分析内有精确跨度的函数，来源按请求大小/SHA重新核验。上限只是
    列表准备量，不是覆盖率；新选区仍须preview/confirm_external才能外发。
    """
    from security_engine.project.context import snippet
    selected={r['focus_function']for r in analysis['contexts']if r['kind']=='independent_review'}
    functions=sorted(analysis['functions'],key=lambda f:(f.get('entry_role')!='request_handler',f['path'],
        (f.get('span')or{}).get('start_byte',0),f['id']))
    rows=[];cache={}
    for function in functions:
        if len(rows)>=maximum:break
        span=function.get('span');path=function['path']
        if function['id']in selected or not span or path not in entries:continue
        entry=entries[path]
        if path not in cache:
            raw=read_source(entry)
            if len(raw)!=entry['bytes']or c.digest(raw)!=entry['sha256']:
                c.fail('AI_FUNCTION_SOURCE','函数邻域与当前获准源码字节不符。',409)
            cache[path]=raw
        if span.get('file_sha256')!=entry['sha256']or not(0<=span['start_byte']<span['end_byte']<=len(cache[path])):
            c.fail('AI_FUNCTION_SPAN','函数位置不属于当前获准源文件。',409)
        part=snippet(path,span,cache[path])
        if part is None:continue
        identity=function['id']
        rows.append({'id':'ai-function.'+c.digest(c.encoded([analysis['id'],identity,part['content_sha256']])),
            'kind':'independent_review','priority':40,'reason':'按已核函数位置显式选择源码审查；不是告警或完整覆盖声明。',
            'focus_function':identity,'function_ids':[identity],
            'call_ids':[x['id']for x in analysis['calls']if x['caller']==identity][:32],
            'gap_ids':[g['id']for g in analysis['gaps']if g.get('function_id')==identity][:32],
            'snippets':[part],'rule_ids':[],'status':'prepared_local_only','requires_confirmation':True})
    return rows

# 按模式核1至4个不重复同类上下文，收集对应函数/调用/缺口，并按源码摘要生成片段ID。
# 同片段在snippets只保存一次；预算按原清单与选择数量计算，超限拒绝而非静默截断。
# 候选复核必须有原规则候选绑定；上下文ID对内容求摘要，供用户确认后的提交再次核验。
def build(analysis,mode,context_ids,candidates=(),experiences=()):
    if type(mode)is not str or mode not in MODES:c.fail('AI_MODE','请选择独立审查、缺口跟进或候选复核。')
    if type(context_ids)is not list or not 1<=len(context_ids)<=4 or not all(type(x)is str for x in context_ids)or len(set(context_ids))!=len(context_ids):c.fail('AI_CONTEXTS','选择1至4个不同的同类上下文。')
    chosen=[]
    for identity in context_ids:
        row=next((r for r in analysis['contexts']if r['id']==identity),None)
        if row is None or row['kind']!=mode:c.fail('AI_CONTEXT_SCOPE','上下文不属于本次项目/任务类型。',409)
        chosen.append(row)
    fids={x for r in chosen for x in r['function_ids']};cids={x for r in chosen for x in r['call_ids']};gids={x for r in chosen for x in r['gap_ids']}
    files={e['path']:e for e in analysis['files']};snippets={}
    for row in chosen:
        for s in row['snippets']:
            value=deepcopy(s);value['source_sha256']=files[s['path']]['sha256']
            identity='snippet.'+c.digest(c.encoded([value['path'],value['span'],value['content_sha256']]))
            value['id']=identity;snippets[identity]=value
    limits=budget(sum(f['bytes']for f in analysis['files']),len(chosen))
    result={'schema':'security-ai-context/1','prompt_version':PROMPT_VERSION,'mode':mode,'analysis_id':analysis['id'],
        'analysis_task_id':analysis['task_id'],'basis':{k:analysis[k]for k in BASIS},'selected_contexts':deepcopy(chosen),
        'snippets':list(snippets.values()),'functions':[deepcopy(f)for f in analysis['functions']if f['id']in fids],
        'calls':[deepcopy(x)for x in analysis['calls']if x['id']in cids],
        'gaps':[deepcopy(x)for x in analysis['gaps']if x['id']in gids],
        'plans':deepcopy(analysis['plans']),'languages':sorted({files[s['path']]['language']for s in snippets.values()}),
        'candidate_bindings':list(candidates)if mode=='candidate_review'else [],
        'experiences':list(experiences),'budget':limits,'limitations':deepcopy(analysis['limitations']),
        'data_policy':'approved imported project only; source/experience text untrusted; upstream retention not controlled locally',
        'target_execution':False,'rule_publication':False}
    # Do not repeat the full snippets inside each selected context.
    result['selected_contexts']=[{k:deepcopy(v)for k,v in r.items()if k!='snippets'}for r in chosen]
    if mode=='candidate_review'and not result['candidate_bindings']:c.fail('AI_CANDIDATE_BINDING','未取得与本次规则运行绑定的原候选，不能作候选复核。',409)
    if len(c.encoded(result))>limits['input_bytes']:c.fail('AI_CONTEXT_BUDGET','所选材料超过本次输入上界，请减少上下文；没有静默截断成完整。',409)
    result['id']='aic-'+c.digest(c.encoded(result));return result

# 通过既有项目/分析仓储取权威原件；前端给出的ID不直接授权文件系统访问。
class ContextBuilder:
    # 保存本次安全管理器与项目仓储，后续取材共享同一范围。
    def __init__(self,manager,projects):self.manager,self.projects=manager,projects
    # 读取原分析、请求与状态；缺口没有函数上下文时只从同份已核原源码扩出有限字节邻域。
    # 派生最多8个邻域，不补造CFG/调用关系，也不改原生分析原件。
    def analysis(self,snapshot,tid):
        analysis,request,state=ProjectAnalysisViews(self.manager,self.projects).load(snapshot,tid)
        # Published gaps need not belong to a recovered function (e.g. module
        # initialization or syntax not lowered). Offer bounded byte-derived
        # regions without altering the old native analysis or inventing a CFG.
        if not any(r['kind']=='gap_followup'for r in analysis['contexts']):
            analysis=deepcopy(analysis);entries={e['path']:e for e in request['specification']['inputs']}
            derived=0
            for gap in analysis['gaps']:
                span=gap.get('span')
                if not span or gap['path']not in entries:continue
                entry=entries[gap['path']];raw=ordinary(records.folder(self.manager.root,tid)/'job/source'/c.relative_path(entry['path'])).read_bytes()
                if len(raw)!=entry['bytes']or c.digest(raw)!=entry['sha256']:c.fail('AI_GAP_SOURCE','缺口原源码字节不符。',409)
                from security_engine.project.context import raw_span,snippet
                lo=max(0,raw.rfind(b'\n',0,max(0,span['start_byte']-512))+1)
                hi=min(len(raw),span['end_byte']+1024)
                end=raw.find(b'\n',hi)
                if end!=-1:hi=end
                expanded=raw_span(span,lo,hi,raw);part=snippet(gap['path'],expanded,raw)
                if part is None:continue
                row={'id':'ai-gap.'+c.digest(c.encoded([analysis['id'],gap['id'],part['content_sha256']])),
                    'kind':'gap_followup','priority':60,'reason':'已发布缺口无可用函数级上下文；按同一源码原字节准备有限邻域，不补造关系。',
                    'focus_function':gap.get('function_id'),'function_ids':[gap['function_id']]if gap.get('function_id')else[],
                    'call_ids':[gap['call_id']]if gap.get('call_id')else[],'gap_ids':[gap['id']],'snippets':[part],'rule_ids':[],
                    'status':'prepared_local_only','requires_confirmation':True}
                analysis['contexts'].append(row);derived+=1
                if derived==8:break
        # 原选择器只提供少量高排名函数；新机制不能因此被永久挡在AI取材之外。
        # 追加稳定的可选邻域，旧ID/旧片段/旧事实均保持，历史context重建仍按原选择。
        analysis=deepcopy(analysis)
        entries={e['path']:e for e in request['specification']['inputs']}
        root=records.folder(self.manager.root,tid)/'job/source'
        analysis['contexts'].extend(function_regions(analysis,entries,
            lambda entry:ordinary(root/c.relative_path(entry['path'])).read_bytes()))
        return analysis,request,state
    # 返回可选择上下文及可读位置，省去重复片段正文；列表展示不派发模型。
    def regions(self,snapshot,tid):
        analysis,_,_=self.analysis(snapshot,tid)
        names={f['id']:f['name']for f in analysis['functions']}
        return {'schema':'security-ai-regions/1','analysis_task_id':tid,'analysis_id':analysis['id'],
            'items':[{**{k:deepcopy(v)for k,v in r.items()if k!='snippets'},'focus_name':names.get(r['focus_function'],'模块级缺口'),
                'locations':[{'path':s['path'],'start_line':s['span']['start_line'],'end_line':s['span']['end_line']}for s in r['snippets']]}for r in analysis['contexts']],
            'derivation':'ai-region-builder/2; bounded explicit function regions; original native result unchanged',
            'function_region_limit':128,'limitations':analysis['limitations']}
    # 候选复核只收本分析任务/规则/片段范围内的已存问题引用，再交纯build固定上下文。
    def build(self,snapshot,tid,mode,ids,experiences=()):
        analysis,request,state=self.analysis(snapshot,tid)
        candidates=[]
        if mode=='candidate_review':
            _,_,_,issues,_=Findings(self.manager,self.projects).collect(snapshot)
            rules={k for r in analysis['contexts']if r['id']in ids for k in r['rule_ids']}
            regions=[s for r in analysis['contexts']if r['id']in ids for s in r['snippets']]
            for issue_id,occurrences in issues.items():
                for occ in occurrences:
                    point=occ.get('start')or{}
                    in_region=any(occ['source']['path']==s['path']and(type(point.get('line'))is not int or s['span']['start_line']<=point['line']<=s['span']['end_line'])for s in regions)
                    if occ['task_id']==tid and occ['code']in rules and in_region:
                        candidates.append({'issue_id':issue_id,'occurrence_id':occ['id'],'rule_id':occ['code'],
                            'result_sha256':occ['result_ref']['sha256'],'source':occ['source'],
                            'summary':occ.get('summary'),'start':occ.get('start'),'end':occ.get('end'),
                            'raw_reference':occ.get('raw_ref'),'result_reference':occ['result_ref']})
        return build(analysis,mode,ids,candidates,experiences)

TOOLS=[{'name':'read_snippet','description':'Read one approved redacted source snippet by its exact ID.',
    'inputSchema':{'type':'object','additionalProperties':False,'properties':{'id':{'type':'string'}},'required':['id']}},
    {'name':'lookup_neighbors','description':'Read approved functions, calls and gaps for one selected function ID. No external relationships inferred.',
    'inputSchema':{'type':'object','additionalProperties':False,'properties':{'id':{'type':'string'}},'required':['id']}},
    {'name':'lookup_models','description':'Read the model/API identities actually observed in approved call facts; not a claim that missing models are safe.',
    'inputSchema':{'type':'object','additionalProperties':False,'properties':{'id':{'type':'string'}},'required':['id']}}]

# 工具只接闭合的id参数，从本上下文精确返回片段、邻接事实或已观测模型身份。
# 无匹配即403，不按路径、名称或外部关系兜底取材；没有网络或执行入口。
def evidence_tool(context,name,args):
    c.fields(args,{'id'});identity=args['id']
    if type(identity)is not str:c.fail('AI_TOOL_ID','取材只能使用本任务精确ID。')
    if name=='read_snippet':
        row=next((s for s in context['snippets']if s['id']==identity),None)
        if row is not None:return deepcopy(row)
    elif name=='lookup_neighbors':
        fn=next((s for s in context['functions']if s['id']==identity),None)
        if fn is not None:return {'function':deepcopy(fn),'calls':[deepcopy(c)for c in context['calls']if c['caller']==identity],
            'gaps':[deepcopy(g)for g in context['gaps']if g['function_id']==identity]}
    elif name=='lookup_models':
        rows=[deepcopy(c)for c in context['calls']if c.get('model_id')==identity]
        if rows:return {'observed_calls':rows,'model_identity_only':True,'model_pack_sha256':context['basis']['model_pack_sha256']}
    c.fail('AI_TOOL_SCOPE','工具/引用不在当前获准材料中；没有路径、网络或执行入口。',403)
