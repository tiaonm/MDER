"""Display recorded fields only: client and server ages have different origins."""
import hashlib
import json
from pathlib import PurePosixPath
import posixpath

VERSION='0.4.0rc1'
CLIENT_ORIGIN='successful_login_response_completed'

def sha(raw):return hashlib.sha256(raw).hexdigest()
def need(value,reason):
    if not value:raise ValueError(reason)

def schema():
    import artifact_contract as c
    server=c.obj({'sequence':c.integer(1,20),'request_id':c.ID,'session_fp':c.HASH,'started_at':c.UTC,'finished_at':c.UTC,
                  'issued_monotonic':c.NUM,'observed_monotonic':c.NUM,'replay_age_seconds':c.NUM,
                  'status':c.integer(100,599),'state_after':c.string(enum=['active','revoked']),
                  'readback_state':c.string(enum=['active','revoked'])})
    row=c.obj({'round':c.integer(1,3),'logout_request_id':c.ID,'replay_request_id':c.ID,
               'client_logout_finished_at':c.UTC,'client_replay_started_at':c.UTC,
               'client_replay_age_seconds':c.NUM,'client_age_origin':c.string(enum=[CLIENT_ORIGIN]),
               'logout':c.nullable(server),'replay':c.nullable(server),
               'replay_http':c.integer(100,599),'ttl_seconds':c.integer(1800,1800)})
    return c.obj({'schema':c.string(enum=['d8-recorded-time-view/v1']),'analysis_id':c.ID,'sample_id':c.string(enum=['V','N','F','I']),
                  'source_archive_sha256':c.HASH,'execution_tool_version':c.string(enum=['0.2.0rc1']),
                  'projection_tool_version':c.string(enum=[VERSION]),'projection_kind':c.string(enum=['offline-original-field-projection']),
                  'new_target_requests':c.integer(0,0),'new_advisory_queries':c.integer(0,0),
                  'source_files':c.arr(c.DESC,10),'rows':c.arr(row,3)})

def provenance():
    return {'rows/*/logout':'original/session/audit.jsonl joined by logout_request_id, copy listed fields verbatim',
            'rows/*/replay':'original/session/audit.jsonl joined by replay_request_id, copy listed fields verbatim',
            'rows/*/client_replay_age_seconds':'original/http/<replay_request_id>/observation.json:/replay_age_seconds_from_login',
            'rows/*/client_age_origin':'same observation:/replay_age_origin',
            'rows/*/client_logout_finished_at':'original/http/<logout_request_id>/observation.json:/finished_at',
            'rows/*/client_replay_started_at':'original/http/<replay_request_id>/observation.json:/started_at',
            'rows/*/replay_http':'replay observation:/response/status',
            'rows/*/ttl_seconds':'original/scope.json:/ttl_seconds',
            'rows/*/round-and-request-ids':'verified original result:/replay_observations',
            'server_age_origin':'session creation, as recorded by audit.replay_age_seconds; not client login response completion',
            'display':'format recorded ages to three decimals only; never subtract clock values or substitute client ages for absent server evidence',
            'missing_server_evidence':'null and 未交付; not zero, not copied from HTTP or cached result',
            'source_files':'actual source member SHA256 and bytes; unknown derived fields recursively rejected',
            'new_target_requests':'constant zero, offline projection only'}

def descriptor_schema():
    import artifact_contract as c
    return c.obj({'analysis_id':c.ID,'sample_id':c.string(enum=['V','N','F','I']),
                  'report_path':c.string(),'bindings_path':c.string(),'bindings_sha256':c.HASH})

def validate_descriptors(values,items):
    import artifact_contract as c
    need(type(values) is list and len(values)==len(items),'display_view_count')
    seen=set()
    for value in values:
        c.validate(value,descriptor_schema());aid=value['analysis_id']
        need(aid not in seen,'duplicate_display_view');seen.add(aid)
        need(value['report_path']=='views/d8/'+aid+'/report.md' and value['bindings_path']=='views/d8/'+aid+'/time-bindings.json','display_path_binding')
        need(any(x['analysis_id']==aid and x['sample_id']==value['sample_id'] for x in items),'display_sample_binding')

def build(members,result,archive_sha):
    import artifact_contract as c
    from evaluate import strict_json,timestamp
    c.validate_named(result,'result')
    need(result['profile_id']=='d8-kali-v1' and result['execution_domain']=='docker' and result['tool_version']=='0.2.0rc1','kali_execution_source_required')
    used={}
    def get(name):
        raw=members[name];used[name]={'path':name,'sha256':sha(raw),'size_bytes':len(raw)}
        return strict_json(raw)
    scope=get('original/scope.json')
    need(get('result.json')==result,'time_verified_result_binding')
    need(scope['analysis_id']==result['analysis_id'],'time_scope_binding')
    audits={}
    audit_name='original/session/audit.jsonl'
    if audit_name in members:
        raw=members[audit_name];used[audit_name]={'path':audit_name,'sha256':sha(raw),'size_bytes':len(raw)}
        for line in raw.splitlines():
            event=strict_json(line);rid=event['request_id'];need(rid not in audits,'duplicate_audit_request')
            audits[rid]=event
    if not audits:need(result['normalized_code']=='inconclusive','missing_audit_cannot_support_confirmed_view')
    fields=schema()['properties']['rows']['items']['properties']['logout']['anyOf'][0]['required']
    rows=[]
    for source in result['replay_observations']:
        logout_id,replay_id=source['logout_request_id'],source['replay_request_id']
        logout=get('original/http/'+logout_id+'/observation.json');replay=get('original/http/'+replay_id+'/observation.json')
        for obs,rid,action in [(logout,logout_id,'logout'),(replay,replay_id,'replay')]:
            need(obs['analysis_id']==result['analysis_id'] and obs['instance_nonce']==scope['instance_nonce'] and obs['request_id']==rid and obs['action']==action,'time_HTTP_request_binding')
            need(obs['request']['session_fp']==source['session_fp'],'time_session_binding')
        need(replay['replay_age_origin']==CLIENT_ORIGIN,'unknown_client_age_origin')
        server=[]
        for rid,action in [(logout_id,'logout'),(replay_id,'me')]:
            if not audits:server.append(None);continue
            event=audits[rid]
            need(event['analysis_id']==result['analysis_id'] and event['instance_nonce']==scope['instance_nonce'] and event['action']==action and event['session_fp']==source['session_fp'],'time_audit_request_binding')
            timestamp(event['started_at']);timestamp(event['finished_at'])
            server.append({key:event[key] for key in fields})
        rows.append({'round':source['round'],'logout_request_id':logout_id,'replay_request_id':replay_id,
                     'client_logout_finished_at':logout['finished_at'],'client_replay_started_at':replay['started_at'],
                     'client_replay_age_seconds':replay['replay_age_seconds_from_login'],'client_age_origin':replay['replay_age_origin'],
                     'logout':server[0],'replay':server[1],'replay_http':replay['response']['status'],'ttl_seconds':scope['ttl_seconds']})
    value={'schema':'d8-recorded-time-view/v1','analysis_id':result['analysis_id'],'sample_id':result['sample_id'],'source_archive_sha256':archive_sha,
           'execution_tool_version':result['tool_version'],'projection_tool_version':VERSION,'projection_kind':'offline-original-field-projection',
           'new_target_requests':0,'new_advisory_queries':0,'source_files':sorted(used.values(),key=lambda x:x['path']),'rows':rows}
    c.validate(value,schema());need([r['round'] for r in rows]==[1,2,3],'three_ordered_time_rows_required')
    need(len({r['replay_request_id'] for r in rows})==3 and len({r['logout_request_id'] for r in rows})==3,'time_request_ids_not_distinct')
    return value

def seconds(value):return '未交付' if value is None else f'{value:.3f}'

def render(view,result,view_path):
    import artifact_contract as c
    c.validate(view,schema())
    need(view_path=='views/d8/'+view['analysis_id']+'/report.md','timing_report_path_binding')
    def link(source):return './'+posixpath.relpath('original/sources/d8/'+view['analysis_id']+'/'+source,posixpath.dirname(view_path))
    lines=['# 会话检查报告 · '+view['sample_id'],'',
           '**指定 Kali 受控合成靶场自测，未经独立复核；本页是本批原件的离线展示，汇编器未重新执行。**','',
           '目标 `d8_session_lab` · 实例 `'+view['analysis_id']+'`',
           '统一值：'+result['verdict']+'；原判定：'+result['raw_verdict']+'；'+str(result['formal_requests_executed'])+'次正式请求；TTL'+str(view['rows'][0]['ttl_seconds'])+'秒。','',
           '## 审计原记录：logout 与旧会话重放','',
           '下列秒数直接取各条服务端审计的 `replay_age_seconds`，起点是该会话创建；seq直接取 `sequence`。展示保留三位小数，完整原值在[字段绑定](./time-bindings.json)。渲染器不做时差计算。','',
           '| 轮次 | logout(seq) | 重放(seq) | logout距会话创建(s) | 重放距会话创建(s) | 重放HTTP | 退出后/重放状态 | 原记录 |',
           '| --- | --- | --- | --- | --- | --- | --- | --- |']
    for row in view['rows']:
        logout,replay=row['logout'],row['replay']
        sequence=['未交付','未交付'] if logout is None else [str(logout['sequence']),str(replay['sequence'])]
        ages=[None,None] if logout is None else [logout['replay_age_seconds'],replay['replay_age_seconds']]
        state='未交付' if logout is None else logout['readback_state']+' / '+replay['readback_state']
        evidence='[HTTP]('+link('original/http/'+row['replay_request_id']+'/observation.json')+')'
        if logout is not None:evidence='[审计]('+link('original/session/audit.jsonl')+') · '+evidence
        lines.append('| '+str(row['round'])+' | '+' | '.join(sequence)+' | '+seconds(ages[0])+' | '+seconds(ages[1])+' | '+str(row['replay_http'])+' | '+state+' | '+evidence+' |')
    lines += ['','## 原始 UTC 时刻与客户端起点','',
              '| 轮次 | logout审计开始 UTC | 重放审计开始 UTC | 客户端登录响应完成→重放开始(s) |',
              '| --- | --- | --- | --- |']
    for row in view['rows']:
        logout,replay=row['logout'],row['replay']
        lines.append('| '+str(row['round'])+' | '+('未交付' if logout is None else logout['started_at'])+' | '+('未交付' if replay is None else replay['started_at'])+' | '+seconds(row['client_replay_age_seconds'])+' |')
    lines += ['',
      '客户端秒数直接取 HTTP 观察 `replay_age_seconds_from_login`，其 `replay_age_origin=successful_login_response_completed`；与服务端从会话创建起算的秒数不是同一个量。当前审计表直接引用各条服务端原记录；本批执行报告和原件保持原字节。','',
      'I例没有交付服务端审计，seq/服务端秒数/UTC/状态全部为“未交付”，不能用客户端值或样例标签补齐。HTTP候选不升级成确认。','',
      '执行版 '+view['execution_tool_version']+'；离线报告投影版 '+VERSION+'；公开HTTP为入口保密处理的观察，非完整raw报文。秘密逐值扫描范围仍以原执行回执为准；本次只新增闭合字段/来源核对和整个新包形态扫描，未重新持有秘密，也未宣称全包逐值扫描。','',
      '[本批原执行报告]('+link('report.md')+') · [原HTTP观察列表]('+link('original/http/collection.json')+') · [当前时间字段绑定](./time-bindings.json)','']
    if result['retest']['status']=='bound':lines += ['F绑定原V `'+result['retest']['baseline_analysis_id']+'`；[最小修复diff]('+link('original/repair/change.diff')+')。','']
    return '\n'.join(lines).encode()

README_TARGETS=('report.md','original/sources/legacy/original/sources/d6/','original/sources/legacy/original/sources/d7/','views/d8/','original/sources/d8/','manifest.json','result.json')

def readme():
    return '''先看 report.md：三行总结“查了什么、查出什么、没查什么”。
D6 依赖公告匹配：original/sources/legacy/original/sources/d6/
D7 SQLi：original/sources/legacy/original/sources/d7/
D8 新版会话报告与直接引用的审计时间：views/d8/
D8 本批 Kali 执行原件与报告：original/sources/d8/
核对成员与摘要：manifest.json；结构化结果：result.json
时间说明：服务端从会话创建起算；客户端从登录响应完成起算，两者分栏。
新时间表直接引用审计seq及原字段；I例缺少审计的格子写“未交付”。
本次汇编不重新检测；D8为同一冻结Kali版本的新四例，未移算旧Stage1或Windows成绩。
注意：包含合成数据、自建靶场；自测，未经独立复核。
“本方法未发现”不表示安全；质量结果和原生安全Run不在本包范围。
原RC7、模板v4、旧报告与旧ZIP均保留；对外分享本完整ZIP。
'''.encode('utf-8')

def verify_readme(members):
    need(members['README.txt']==readme(),'README_changed')
    for name in README_TARGETS:
        need(any(n.startswith(name) for n in members) if name.endswith('/') else name in members,'README_path_missing')
