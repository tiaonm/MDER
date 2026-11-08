"""Offline formal safety sidecar assembly; no queries, HTTP, SSH or platform writes."""
from pathlib import Path
from datetime import datetime,timezone
import argparse
import hashlib
import json
import posixpath
import re
import sys
import time
from urllib.parse import unquote
import uuid
import zipfile
import timing

HERE=Path(__file__).resolve().parent
VERSION='0.4.0rc1'
LEGACY_SHA='3f553940ebd18392c6207ce6a15556a0e62557c6cc85c42fd1dc469c389eaa1c'
LABELS={'finding':'发现','no_finding':'本方法未发现','inconclusive':'无法判定','not_run':'未执行'}

def need(value,reason):
    if not value:raise ValueError(reason)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def read(p):return json.loads(p.read_bytes())
def encoded(value):return (json.dumps(value,ensure_ascii=False,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
def descriptor(name,raw):return {'path':name,'sha256':sha(raw),'size_bytes':len(raw)}

def filemap(root):return {p.relative_to(root).as_posix():sha(p.read_bytes()) for p in root.rglob('*') if p.is_file()}

def validate_mapping(mapping):
    need(set(mapping)=={'schema','version','labels','d6','d7','keep_raw_verdict_and_decision_basis','never_add_component_sample_advisory_or_request_counts','native_evaluation','d8'},'unknown_mapping_fields')
    need(mapping['labels']==LABELS and mapping['d6']==dict(zip(('命中','未命中','无法判定','未执行'),LABELS)),'legacy_d6_edges_changed')
    edges=dict(zip(('confirmed_in_lab','not_detected','inconclusive','not_run'),LABELS))
    need(mapping['d7']==edges and mapping['d8']==edges,'legacy_d7_or_d8_edges_changed')
    need(mapping['keep_raw_verdict_and_decision_basis'] is True and mapping['never_add_component_sample_advisory_or_request_counts'] is True and mapping['native_evaluation'] is False,'mapping_scope_changed')

def summarize_d8(items,mapping):
    need(len(items)==4 and {x['sample_id'] for x in items}=={'V','N','F','I'} and len({x['analysis_id'] for x in items})==4,'four_distinct_samples_required')
    counts={k:0 for k in LABELS}
    for x in items:
        need(x['evidence_origin']=='controlled_run' and x['real_sample_executions']==1,'fixture_cannot_enter_real_denominator')
        need(x['profile_id']=='d8-kali-v1' and x['execution_domain']=='docker' and x['tool_version']=='0.2.0rc1','kali_final_version_required')
        need(x['formal_requests_executed']==20 and 1<=x['readiness_requests']<=3,'complete_finite_request_sequence_required')
        need(mapping['d8'][x['raw_code']]==x['normalized_code'] and LABELS[x['normalized_code']]==x['verdict'],'verdict_mapping_changed')
        counts[x['normalized_code']]+=1
    by_sample={x['sample_id']:x for x in items}
    need({sample:row['normalized_code'] for sample,row in by_sample.items()}=={'V':'finding','N':'no_finding','F':'no_finding','I':'inconclusive'} and by_sample['I']['candidate'] is True,'four_case_oracles_not_met')
    need(by_sample['F']['retest']['status']=='bound' and by_sample['F']['retest']['baseline_analysis_id']==by_sample['V']['analysis_id'],'repair_not_bound_to_same_V')
    return {'target_ref':'d8_session_lab','synthetic':True,'unit':'session_sample','denominator':4,'counts':counts,'methods':1,'formal_requests':sum(x['formal_requests_executed'] for x in items),'readiness_requests':sum(x['readiness_requests'] for x in items),'real_sample_executions':4,'offline_fixture_count':0,'declared_samples':['V','N','F','I'],'profile_id':'d8-kali-v1','summary_scope':'controlled_run_only'}

def report(result):
    need(set(result)==set(read(HERE/'contracts.json')['result_fields']),'unknown_or_missing_summary_field')
    timing.validate_descriptors(result['display_views'],result['d8_items'])
    groups=result['groups'];items=result['d8_items'];views={x['analysis_id']:x for x in result['display_views']}
    need(set(views)=={x['analysis_id'] for x in items},'display_view_set_mismatch')
    lines=['# 安全检查结果汇编','','**既有 D6/D7＋指定 Kali 上本批 D8 受控自测 · 未经独立复核 · 含自建合成靶场。**',
      '本次汇编不发请求、不重新查公告。D8执行工具为d8-kali-0.2.0rc1，本批四例使用各自独享容器与内部网络；Stage1和旧Windows结果不移算到本批。质量模板 v4 与 RC7 保留，本包不是原生安全 Run 或质量安全联合判定。','',
      '## 查了什么、查出什么','',
      '| 原目标 / 方法 | 分母与单位 | 发现 | 本方法未发现 | 无法判定 | 未执行 | 证据 |',
      '| --- | --- | --- | --- | --- | --- | --- |']
    for key,label,unit,link in [('d6','InvenTree 真实后端清单 / 依赖公告匹配','个组件','./original/sources/legacy/original/sources/d6/report.md'),('d7','自建 SQLi 靶场 / 布尔型','类合成样例','./original/sources/legacy/original/sources/d7/report.md'),('d8_session_lab','指定 Kali 自建靶场 / 退出后旧会话重放','类真实执行的合成样例','./result.json')]:
        g=groups[key];lines.append('| '+label+' | '+str(g['denominator'])+unit+' | '+' | '.join(str(g['counts'][k]) for k in LABELS)+' | [打开]('+link+') |')
    lines += ['','三行是不同目标、方法与计量单位，不能相加成总体漏洞数。“本方法未发现”不表示安全；公告命中不等于已确认可利用性。','',
      '## D8：退出后会话重放与绑定修复','',
      '| 样例 / 实例 | 统一值 / 原判定 | 三轮旧会话 HTTP | 服务端退出后状态 | 证据 |','| --- | --- | --- | --- | --- |']
    for x in items:
        rounds=x['replay_observations'];states=' / '.join('未交付' if r['server_state_after_logout'] is None else r['server_state_after_logout'] for r in rounds)
        lines.append('| '+x['sample_id']+' / `'+x['analysis_id']+'` | '+x['verdict']+' / '+x['raw_verdict']+' | '+' / '.join(str(r['replay_status']) for r in rounds)+' | '+states+' | [时间与原件](./'+views[x['analysis_id']]['report_path']+') |')
    v=next(x for x in items if x['sample_id']=='V');f=next(x for x in items if x['sample_id']=='F')
    lines += ['',
      'V 三轮旧会话仍获准读取同账户受保护标记，实际会话 active 且 TTL 未到；N/F 三轮均 401，撤销提交与新连接读回为 revoked，新的正常登录仍有效。I 虽有 HTTP 候选，但外部未交付必需服务端证据，只能无法判定。新版时间页分别列出服务端审计原记录seq/秒数/UTC和客户端计时；两个起点不混用。TTL及正常对照仍以原执行证据为准。',
      'F 绑定本批 V `'+v['analysis_id']+'`；[原件与最小源码修复](./original/sources/d8/'+f['analysis_id']+'/original/repair/change.diff)，不是将旧 Stage1 成绩移算新版。',
      'D8 是 1 方法、1 会话链路、1 合成账户、4 类样例、80 次正式请求；请求数与嵌入的 V 复测基线都不增加样例分母。','',
      '## 秘密核验与来源','',
      'D8 每例封存原件由实际持密者逐值扫描；后生/派生成员递归闭合字段并逐字段核来源；各原包与本次整个统一包均做形态核验。统一包没有做全包秘密逐值比对。旧 D6/D7 公共原件按已冻结源包摘要重验，既有来源时间不替换成此次生成时间。','',
      '| D8 样例 | 封存成员逐值扫描 | 后生闭合与来源核对 | 原包形态扫描成员 |','| --- | --- | --- | --- |']
    for x in items:
        c=x['secret_verification'];lines.append('| '+x['sample_id']+' | '+str(c['sealed_literal_scanned'])+' | '+str(c['derived_closed_and_bound'])+' | '+str(c['package_members_shape_scanned'])+' |')
    lines += ['',
      '以上是逐例覆盖集合；F 包含 V 复测原件副本，不能把四行相加为唯一原件总数。HTTP 原件为首次落盘前保密处理的观察，不是完整 raw 报文；公开包不含可用口令、会话 Cookie 或私有账户/会话库。','',
      '## 没查什么','',
      '- InvenTree 的认证/SQLi未测；自建 D8 靶场不等于真实客户或黑盒第三方认证验证。其他认证方法、多身份、过期续期、JWT/OAuth/MFA、浏览器与 Cookie/TLS 专项均未覆盖。',
      '- 仅核本批指定 Kali 的实验隔离与停止事实，不代表生产多租户或所有宿主访问已验证；整机取证级擦除、系统分页与崩溃转储不覆盖。',
      '- 依赖全量、其他生态/版本格式、私有源与回移补丁等沿原D6限制；原公告不是今日新查询。',
      '- 质量结果、原生安全Run、共享占用、正式准入、独立复核和完整Q3仍未完成。','',
      '[先读阅读指南](./README.txt) · [既有 D6/D7 完整历史汇编（不含本次 D8）](./original/sources/legacy/report.md) · [结构化结果与原始值](./result.json) · [来源映射](./mapping.v2.json) · [成员摘要](./manifest.json) · [交付契约](./contracts.json)','',
      '---','平台 RC7 / 质量模板 v4 保留 · D8 Kali 方法工具 0.2.0rc1 · 汇编工具 '+VERSION+' / 映射 v2 · 生成于 '+result['generated_at'],'']
    return '\n'.join(lines).encode()

def verify_links(members):
    links=0
    for name,raw in members.items():
        if not name.endswith('.md'):continue
        for ref in re.findall(r'\]\(([^)]+)\)',raw.decode('utf-8')):
            if re.match(r'^(?:https?://|#)',ref):continue
            ref=unquote(ref.split('#')[0]);need(not re.match(r'^(?:[A-Za-z]:|/|\\)',ref),'absolute_delivery_link')
            target=posixpath.normpath(posixpath.join(posixpath.dirname(name),ref))
            need(not target.startswith('../') and target in members,'broken_delivery_link');links+=1
    return links

def assemble(workspace,baseline,batch,output):
    started=time.monotonic();need(filemap(HERE)==read(baseline)['files'],'merger_file_set_changed')
    need(HERE.is_relative_to(workspace/'releases') and output.parent==workspace/'runtime/security-delivery','frozen_merger_or_output_scope')
    need(not output.exists() and not output.with_suffix('.zip').exists(),'refuse_overwrite')
    deps=read(HERE/'dependencies.lock.json');mapping=read(HERE/'mapping.v2.json');validate_mapping(mapping)
    need(set(deps)=={'d8_release','d8_baseline','d8_baseline_sha256','python_executable_sha256','legacy_archive_sha256'} and re.fullmatch('[0-9a-f]{64}',deps['d8_baseline_sha256']) is not None,'dependency_pin_not_frozen')
    need(deps['d8_release']=='releases/d8-kali-0.2.0rc1' and deps['d8_baseline']=='runtime/d8/baselines/d8-kali-0.2.0rc1.json' and deps['legacy_archive_sha256']==LEGACY_SHA,'wrong_dependency_release')
    kit=workspace/deps['d8_release'];base=workspace/deps['d8_baseline']
    need(sha(base.read_bytes())==deps['d8_baseline_sha256'] and filemap(kit)==read(base)['files'],'d8_dependency_changed')
    need(sha(Path(sys.executable).read_bytes())==deps['python_executable_sha256'],'runtime_changed')
    sys.path.insert(0,str(kit));import audit_package,export_core,shape_scan
    from evaluate import ordinary
    ordinary(batch,directory=True)
    batch=batch.resolve();need(batch.parent==workspace/'runtime/d8/kali-stage2' and re.fullmatch('batch-[0-9a-f]{12}',batch.name) is not None,'batch_scope')
    outcome=read(batch/'outcome.json');need(outcome['status']=='four_case_methods_confirmed' and outcome['source_baseline_sha256']==deps['d8_baseline_sha256'],'batch_not_complete')
    legacy_path=workspace/'runtime/security-delivery/delivery-v1.zip';need(sha(legacy_path.read_bytes())==LEGACY_SHA,'legacy_archive_changed')
    with zipfile.ZipFile(legacy_path) as archive:legacy_members={n:archive.read(n) for n in archive.namelist()}
    legacy=json.loads(legacy_members['result.json']);members={'original/sources/legacy/'+n:r for n,r in legacy_members.items()};source_members=set(members)
    items=[];views=[];sources=[{'kind':'legacy_d6_d7','archive_sha256':LEGACY_SHA,'members':len(legacy_members)}]
    for case in outcome['cases']:
        need(time.monotonic()-started<300,'merge_deadline')
        need(case['sample_id'] in {'V','N','F','I'} and case['archive_relative']==case['sample_id']+'.zip','case_path_binding')
        path=batch/case['archive_relative'];need(path.resolve().parent==batch and not path.is_symlink(),'archive_scope')
        verified=audit_package.inspect_package(path,case['archive_sha256'],producer_metadata={'workspace_root':str(workspace),'producer_release':str(kit),'producer_baseline':str(base)})
        r=verified['result'];need(r['analysis_id']==case['analysis_id'] and r['sample_id']==case['sample_id'] and r['profile_id']=='d8-kali-v1' and r['execution_domain']=='docker' and r['tool_version']=='0.2.0rc1','case_result_binding')
        items.append(r);sources.append({'kind':'d8','sample_id':r['sample_id'],'analysis_id':r['analysis_id'],'archive_sha256':verified['archive_sha256'],'members':verified['members']})
        with zipfile.ZipFile(path) as archive:
            for n in archive.namelist():
                dest='original/sources/d8/'+r['analysis_id']+'/'+n;need(dest not in members,'duplicate_source');members[dest]=archive.read(n);source_members.add(dest)
            originals={n:archive.read(n) for n in archive.namelist()}
        time_view=timing.build(originals,r,verified['archive_sha256'])
        report_path='views/d8/'+r['analysis_id']+'/report.md';binding_path='views/d8/'+r['analysis_id']+'/time-bindings.json'
        members[report_path]=timing.render(time_view,r,report_path);members[binding_path]=encoded(time_view)
        views.append({'analysis_id':r['analysis_id'],'sample_id':r['sample_id'],'report_path':report_path,'bindings_path':binding_path,'bindings_sha256':sha(members[binding_path])})
        need(sha(path.read_bytes())==verified['archive_sha256'],'source_changed_during_copy')
    group=summarize_d8(items,mapping)
    result={'schema':'security-sidecar-summary/v3','mapping_version':'v2','generated_at':datetime.now(timezone.utc).isoformat(),'purpose':'正式安全旁页，离线汇编既有D6/D7与本批D8受控结果','native_platform_run':False,'quality_results_included':False,'new_target_requests':0,'new_advisory_queries':0,'merger_version':VERSION,'display_views':views,'legacy':legacy,'groups':{'d6':legacy['groups']['d6'],'d7':legacy['groups']['d7'],'d8_session_lab':group},'d8_items':items,'sources':sources,'privacy':{'whole_package_literal_scanned':False,'source_scope':'D8 literal-scan receipts and closed provenance reverified; legacy public bytes pinned; complete final ZIP shape scan required before publication'},'review':'自测，未经独立复核'}
    members['result.json']=encoded(result);members['report.md']=report(result);members['README.txt']=timing.readme()
    for name in ('mapping.v2.json','contracts.json'):members[name]=(HERE/name).read_bytes()
    members['manifest.json']=encoded({'schema':'security-sidecar-manifest/v2','files':[descriptor(n,r) for n,r in sorted(members.items())]})
    need(len(members)<=4096 and sum(map(len,members.values()))<=16*1024*1024 and max(map(len,members.values()))<=4*1024*1024,'merge_evidence_budget')
    timing.verify_readme(members)
    links=verify_links(members);stage=output.parent/('.security-stage-'+uuid.uuid4().hex);stage.mkdir();candidate=stage/'candidate.zip'
    export_core.write_zip(members,candidate);scan=shape_scan.scan_public_zip(candidate)
    names=sorted(members);raw=candidate.read_bytes()
    with zipfile.ZipFile(candidate) as archive:infos=archive.infolist();need(archive.namelist()==names and all(archive.read(n)==r for n,r in members.items()),'archive_bytes_changed')
    explanations=[]
    for hit in scan['shape_hits']:
        i,loc,offset=hit['member_index'],hit['location'],hit['byte_offset']
        if loc=='archive_raw_bytes':i,loc,offset=export_core.raw_location(raw,infos,offset,hit['byte_length'])
        need(i is not None and i<len(names),'unclassified_shape_metadata');name=names[i]
        need(hit['kind']!='private_key_marker','private_key_marker_refused')
        if loc=='member_name':basis='bound-safe-member-name'
        elif name in source_members and loc=='member_body':basis='byte-identical-source-from-pinned-legacy-or-recomputed-D8'
        else:
            need(loc=='member_body' and hit['kind'] in {'lowercase_hex_64','long_base64'},'unexplained_derived_shape')
            need(name in {'result.json','report.md','manifest.json','mapping.v2.json','contracts.json','README.txt'} or name in {v[k] for v in views for k in ('report_path','bindings_path')},'unclassified_derived_member');basis='exact-closed-derived-bytes'
        explanations.append({**hit,'basis':basis})
    need(time.monotonic()-started<300 and sha(legacy_path.read_bytes())==LEGACY_SHA and filemap(HERE)==read(baseline)['files'],'sources_or_deadline_changed')
    audit={'schema':'security-formal-export-audit/v1','generated_at':datetime.now(timezone.utc).isoformat(),'sources':sources,'source_members_copied':len(source_members),'members':len(members),'links':links,'broken_links':0,'whole_package_literal_scanned':False,'unexplained_shape_hits':0,'shape_scan':scan,'shape_explanations':explanations,'new_target_requests':0,'new_advisory_queries':0,'new_executions':0,'timing_display':'recorded server fields; separate client origin','display_views':views,'old_mapping_edges_preserved':8,'d8_mapping_edges':4,'merger_baseline_sha256':sha(baseline.read_bytes()),'archive_sha256':sha(raw),'elapsed_seconds':time.monotonic()-started,'independent_review':False}
    for name,content in members.items():
        dest=stage/name;dest.parent.mkdir(parents=True,exist_ok=True)
        with dest.open('xb') as h:h.write(content)
    with (stage/'export_audit.json').open('xb') as h:h.write(encoded(audit))
    candidate.rename(output.with_suffix('.zip'))
    stage.rename(output)
    return {'status':'formal_security_delivery_ready','report':str(output/'report.md'),'archive':str(output.with_suffix('.zip')),'archive_sha256':sha(raw),'members':len(members),'links':links,'new_target_requests':0,'d8_real_samples':4,'elapsed_seconds':audit['elapsed_seconds']}

def main():
    p=argparse.ArgumentParser();p.add_argument('--workspace',required=True);p.add_argument('--baseline',required=True);p.add_argument('--batch',required=True);p.add_argument('--output',required=True);a=p.parse_args()
    result=assemble(Path(a.workspace).resolve(),Path(a.baseline).resolve(),Path(a.batch).resolve(),Path(a.output).resolve());print(json.dumps(result,ensure_ascii=False))

if __name__=='__main__':main()
