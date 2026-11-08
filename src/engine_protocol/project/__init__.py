# 项目级分析的封闭扩展：规划／上下文只是本地准备材料，不执行项目源码或自动派发模型。
"""Explicit, bounded project-analysis extension. Rule result v1 stays immutable."""
from dataclasses import dataclass
import json,re
from engine_protocol.rules import canonical,digest,closed,require,path,RuleResult,validate_span

SCHEMA='se.project_analysis/1'
BUNDLE='se.project_analysis_bundle/1'
LIMITS={'files':5000,'functions':2000,'imports':3000,'calls':4000,'gaps':2000,'plans':16,'contexts':24}
FIELDS=('schema','id','version','task_id','workspace','project_id','snapshot_id','input_sha256','composition_sha256',
        'rule_pack_sha256','model_pack_sha256','source_execution','model_calls','dispatch_allowed','processing_state',
        'files','functions','imports','calls','gaps','plans','contexts','execution_rules','coverage','limitations')
ROWS={
 'files':('path','bytes','sha256','language','state','module_id','reasons'),
 'functions':('id','path','name','kind','parent','span','entry_role'),
 'imports':('id','path','local','module','targets','span','certainty'),
 'calls':('id','caller','path','span','target_api','model_id','model_role','targets','resolution','cross_file'),
 'gaps':('id','kind','path','span','function_id','call_id','reason','impact','next_step'),
 'plans':('family','title','rule_ids','api_calls','status','reason','conditions','expected_basis','method','execution','coverage_unit'),
 'contexts':('id','kind','priority','reason','focus_function','function_ids','call_ids','gap_ids','snippets','rule_ids','status','requires_confirmation')}

def text(v,n=2048,nullable=False):
    require((nullable and v is None)or(type(v)is str and len(v)<=n),'PROJECT_TEXT')
def sha(v):require(type(v)is str and re.fullmatch('[0-9a-f]{64}',v),'PROJECT_SHA')
def strings(v,n=100,size=512):
    require(type(v)is list and len(v)<=n,'PROJECT_LIST')
    for x in v:text(x,size)

@dataclass(frozen=True)
class ProjectAnalysis:
    encoded_bytes:bytes
    # 核闭合字段、各表限额、ID／引用、九族计划和覆盖计数；私有规范字节使调用者不能原位改已解析记录。
    # 这里对位置先核来源绑定，真实字节区间及脱敏内容在validate_bound中继续核对。
    @classmethod
    def parse(cls,v):
        closed(v,FIELDS);require(v['schema']==SCHEMA and v['version']=='0.1.0-rc1','PROJECT_SCHEMA')
        for k in ('task_id','workspace','project_id','snapshot_id'):text(v[k],256)
        for k in ('input_sha256','composition_sha256','rule_pack_sha256','model_pack_sha256'):sha(v[k])
        require(v['source_execution']is False and type(v['model_calls'])is int and v['model_calls']==0 and v['dispatch_allowed']is False,'PROJECT_NO_DISPATCH')
        require(v['processing_state']in ('complete','partial'),'PROJECT_STATE')
        require(v['id']=='analysis.'+digest({k:x for k,x in v.items()if k!='id'}),'PROJECT_DIGEST')
        for key,fields in ROWS.items():
            require(type(v[key])is list and len(v[key])<=LIMITS[key],'PROJECT_POPULATION')
            for row in v[key]:closed(row,fields)
        for row in v['files']:
            path(row['path']);sha(row['sha256']);require(type(row['bytes'])is int and 0<=row['bytes']<=2097152,'PROJECT_FILE_BYTES')
            require(row['language']in ('python','javascript','unsupported')and row['state']in ('complete','partial','failed','not_run','manifest_only'),'PROJECT_FILE_STATE')
            strings(row['reasons'],100);text(row['module_id'],256,True)
        entries={x['path']:x for x in v['files']};require(len(entries)==len(v['files']),'PROJECT_DUPLICATE_FILES')
        ids={}
        for key in ('functions','imports','calls','gaps','contexts'):
            ids[key]={x['id']for x in v[key]};require(len(ids[key])==len(v[key]),'PROJECT_DUPLICATE_IDS')
        def span(s,p):
            if s is None:return
            require(type(s)is dict and s.get('path')==p and p in entries and s.get('file_sha256')==entries[p]['sha256'],'PROJECT_SPAN_FILE')
            require(s.get('workspace_id')==v['workspace'] and s.get('project_id')==v['project_id']and s.get('snapshot_id')==v['snapshot_id'],'PROJECT_SPAN_SCOPE')
        for key in ('functions','imports','calls','gaps'):
            for row in v[key]:
                require(row['path']in entries,'PROJECT_ROW_FILE');span(row['span'],row['path'])
        for f in v['functions']:
            text(f['id'],256);text(f['name'],512);text(f['kind'],64)
            require(f['parent']is None or f['parent']in ids['functions'],'PROJECT_FUNCTION_PARENT')
            require(f['entry_role']in ('module','request_handler','function'),'PROJECT_ENTRY_ROLE')
        function_paths={f['id']:f['path']for f in v['functions']}
        for i in v['imports']:
            text(i['local'],512);text(i['module'],512,True);strings(i['targets'],32)
            require(set(i['targets'])<=set(entries),'PROJECT_IMPORT_SCOPE')
            require(i['certainty']in ('static_module','external_or_missing','unknown'),'PROJECT_IMPORT_CERTAINTY')
        for call in v['calls']:
            strings(call['targets'],32);text(call['target_api'],512,True);text(call['model_id'],256,True);text(call['model_role'],64,True)
            require(call['caller']in ids['functions']and set(call['targets'])<=ids['functions'],'PROJECT_CALL_TARGET')
            require(call['resolution']in ('static_unique','static_multiple','model_bound','unknown')and type(call['cross_file'])is bool,'PROJECT_CALL_RESOLUTION')
            require(call['cross_file']==any(function_paths[fid]!=call['path']for fid in call['targets']),'PROJECT_CROSS_FILE')
        for g in v['gaps']:
            text(g['kind'],64);text(g['reason']);text(g['impact']);text(g['next_step'])
            require(g['function_id']is None or g['function_id']in ids['functions'],'PROJECT_GAP_FUNCTION')
            require(g['call_id']is None or g['call_id']in ids['calls'],'PROJECT_GAP_CALL')
        families=set()
        require(len(v['plans'])==9,'PROJECT_PLAN_FAMILIES')
        for plan in v['plans']:
            require(plan['family']not in families,'PROJECT_PLAN_DUPLICATE');families.add(plan['family'])
            for k in ('family','title','status','reason','expected_basis','method','execution','coverage_unit'):text(plan[k])
            strings(plan['rule_ids']);strings(plan['api_calls'],4000,256);strings(plan['conditions'],30,2048)
            require(set(plan['api_calls'])<=ids['calls'],'PROJECT_PLAN_CALL')
            require(plan['status']in ('applicable','not_observed','requires_input','not_implemented'),'PROJECT_PLAN_STATUS')
            require(plan['execution']in ('scheduled_native','separate_confirmation','not_scheduled'),'PROJECT_PLAN_EXECUTION')
        strings(v['execution_rules']);require(set(v['execution_rules'])=={z for p in v['plans']if p['execution']=='scheduled_native'for z in p['rule_ids']},'PROJECT_PLAN_RULES')
        for ctx in v['contexts']:
            require(ctx['kind']in ('independent_review','gap_followup','candidate_review'),'PROJECT_CONTEXT_KIND')
            require(ctx['status']=='prepared_local_only'and ctx['requires_confirmation']is True,'PROJECT_CONTEXT_NO_DISPATCH')
            require(type(ctx['priority'])is int and 0<=ctx['priority']<=100,'PROJECT_CONTEXT_PRIORITY');text(ctx['reason'])
            require(ctx['focus_function']is None or ctx['focus_function']in ids['functions'],'PROJECT_CONTEXT_FUNCTION')
            for field,table in (('function_ids','functions'),('call_ids','calls'),('gap_ids','gaps')):
                strings(ctx[field],64,256);require(set(ctx[field])<=ids[table],'PROJECT_CONTEXT_REFERENCE')
            strings(ctx['rule_ids']);require(type(ctx['snippets'])is list and len(ctx['snippets'])<=4,'PROJECT_SNIPPETS')
            for sn in ctx['snippets']:
                closed(sn,('path','span','text','redactions','truncated','content_sha256','untrusted_source'))
                span(sn['span'],sn['path']);text(sn['text'],8192);sha(sn['content_sha256'])
                require(sn['content_sha256']==digest(sn['text'].encode('utf8'))and sn['untrusted_source']is True and type(sn['truncated'])is bool,'PROJECT_SNIPPET_IDENTITY')
                require(type(sn['redactions'])is list and len(sn['redactions'])<=100,'PROJECT_REDACTIONS')
                for mask in sn['redactions']:
                    closed(mask,('kind','start_byte','end_byte'));require(mask['kind']=='credential_literal'and type(mask['start_byte'])is int and type(mask['end_byte'])is int and 0<=mask['start_byte']<mask['end_byte'],'PROJECT_REDACTION')
        closed(v['coverage'],('input_files','supported_files','total_functions','total_calls','total_gaps','truncated'))
        for key in ('input_files','supported_files','total_functions','total_calls','total_gaps'):require(type(v['coverage'][key])is int and v['coverage'][key]>=0,'PROJECT_COVERAGE')
        require(v['coverage']['input_files']==len(entries)and v['coverage']['supported_files']==sum(e['language']!='unsupported'for e in entries.values()),'PROJECT_COVERAGE_FILES');strings(v['coverage']['truncated'],20)
        for key,rows in (('total_functions','functions'),('total_calls','calls'),('total_gaps','gaps')):
            require(v['coverage'][key]>=len(v[rows]),'PROJECT_COVERAGE_COUNTS')
        strings(v['limitations'],30,2048)
        raw=canonical(v);require(len(raw)<=24*1024*1024,'PROJECT_BYTES');return cls(raw)
    def as_dict(self):return json.loads(self.encoded_bytes)

# 计划与当前job／inventory精确绑定，逐位置读取获准源原件，并重算上下文片段与脱敏掩码。
def validate_bound(v,job,reader,inventory):
    ProjectAnalysis.parse(v)
    for k in ('task_id','workspace','project_id','snapshot_id','composition_sha256','rule_pack_sha256','model_pack_sha256'):require(v[k]==job[k],'PROJECT_BINDING')
    known={e['path']:e for e in job['files']}
    require([{k:e[k]for k in ('path','bytes','sha256')}for e in v['files']]==inventory and v['input_sha256']==digest(inventory),'PROJECT_INVENTORY_BINDING')
    for row in v['files']:
        if row['language']!='unsupported':require(row['path']in known and all(row[k]==known[row['path']][k]for k in ('bytes','sha256','language')),'PROJECT_SOURCE_BINDING')
    require({e['path']for e in v['files']if e['language']!='unsupported'}==set(known),'PROJECT_SOURCE_SET')
    cache={}
    def check(s):
        if s is None:return
        name=s['path'];require(name in known,'PROJECT_SPAN_INPUT')
        if name not in cache:cache[name]=reader(known[name])
        validate_span(s,known[name],cache[name])
    for key in ('functions','imports','calls','gaps'):
        for row in v[key]:check(row['span'])
    for ctx in v['contexts']:
        for sn in ctx['snippets']:
            check(sn['span']);s=sn['span']
            require(0<s['end_byte']-s['start_byte']<=4096,'PROJECT_SNIPPET_BOUND')
            from .redaction import redact
            actual,masks=redact(cache[sn['path']][s['start_byte']:s['end_byte']].decode('utf8'),s['start_byte'])
            require(sn['text']==actual and sn['redactions']==masks,'PROJECT_SNIPPET_SOURCE')
    return v

# 分别验证规则结果和项目分析后组合；包装不产生新的检测或模型调用。
def bundle(rule_result,analysis):
    RuleResult.parse(rule_result);ProjectAnalysis.parse(analysis)
    return {'schema':BUNDLE,'rule_result':rule_result,'project_analysis':analysis}

# 解包只接受固定三字段，且实际候选规则须属于项目计划的execution_rules集合。
def unbundle(value):
    closed(value,('schema','rule_result','project_analysis'));require(value['schema']==BUNDLE,'PROJECT_BUNDLE_SCHEMA')
    RuleResult.parse(value['rule_result']);ProjectAnalysis.parse(value['project_analysis'])
    require({x['rule_id']for x in value['rule_result']['observations']}<=set(value['project_analysis']['execution_rules']),'PROJECT_OBSERVATION_PLAN')
    return value['rule_result'],value['project_analysis']
