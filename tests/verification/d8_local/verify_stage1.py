# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Separate read-only Stage1 readback. No HTTP and no process control."""
import ast
import ctypes as ct
from ctypes import wintypes as wt
import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile
from urllib.parse import unquote
import zipfile
ROOT=Path(__file__).resolve().parents[3]
RUN=ROOT/'runtime/d8/local-windows/d8-local-v-20261025T125004Z-60b8381f'
BASE=ROOT/'runtime/d8/baselines/d8-local-0.1.0rc4.json'
KIT=ROOT/'releases/d8-local-0.1.0rc4'
DIAG=ROOT/'runtime/d8/local-stage1/20261025T121134Z-b31bb1f3'
sys.path.insert(0,str(KIT))
import audit_package,windows_facts,export_core,evaluate
def read(p):return json.loads(p.read_bytes())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def need(value,reason):
    if not value:raise RuntimeError(reason)
checks=[]
def passed(name,**facts):checks.append({'name':name,'passed':True,**facts})
protected=read(DIAG/'protected-before.json')
for name,digest in protected['files'].items():need(sha(ROOT/name)==digest,'protected artifact changed')
passed('all_preexisting_release_baseline_and_archive_bytes_unchanged',files=len(protected['files']))
versions=[]
for version in ('0.1.0rc1','0.1.0rc2','0.1.0rc3','0.1.0rc4'):
    base=ROOT/('runtime/d8/baselines/d8-local-'+version+'.json');release=ROOT/('releases/d8-local-'+version)
    expected=read(base)['files'];actual={p.relative_to(release).as_posix():sha(p) for p in release.rglob('*') if p.is_file()}
    need(actual==expected,'local frozen source changed');versions.append({'version':version,'files':len(actual),'baseline_sha256':sha(base)})
passed('all_four_local_releases_match_complete_original_filemaps',versions=versions)
outcome=read(RUN/'outcome.json');launch=read(DIAG/'rc4-launch-exit.json')
need(outcome['status']=='stage1_v_confirmed' and launch['exit_code']==0 and outcome['real_sample_executions']==1 and not outcome['stage2_complete'],'wrong stage outcome')
passed('latest_frozen_stage1_V_completed_without_claiming_stage2',elapsed_seconds=outcome['elapsed_seconds'])
tempfile.tempdir=str(RUN/'scratch')
metadata={'workspace_root':str(ROOT),'producer_release':str(KIT),'producer_baseline':str(BASE)}
verification=audit_package.inspect_package(Path(outcome['delivery']['zip']),outcome['delivery']['archive_sha256'],producer_metadata=metadata)
result=verification['result'];need(result['evidence_origin']=='controlled_run' and result['real_sample_executions']==1 and result['normalized_code']=='finding','wrong real result')
passed('frozen_import_recomputes_scope_originals_receipts_closure_report_and_manifest',members=verification['members'],archive_sha256=verification['archive_sha256'])
evaluation=evaluate.evaluate_case(RUN/'case')
need(all(x['passed'] for x in evaluation['checks']),'evaluator check failed')
passed('all_named_method_evidence_checks_pass',checks=evaluation['checks'])
collection=read(RUN/'case/original/http/collection.json')
formal=[x for x in collection['requests'] if x['phase']=='formal'];ready=[x for x in collection['requests'] if x['phase']=='readiness']
need(len(formal)==20 and 1<=len(ready)<=3 and collection['completed'],'request count changed')
observations=[read(RUN/'case/original/http'/r['request_id']/'observation.json') for r in collection['requests']]
need(all(x['request']['host']=='127.0.0.1' and x['request']['port']==18768 for x in observations),'out of scope endpoint')
passed('all_20_formal_requests_and_readiness_bind_only_fixed_loopback',formal=20,readiness=len(ready),formal_started_at=collection['started_at'],formal_finished_at=collection['finished_at'])
replays=result['replay_observations']
need(len(replays)==3 and all(x['replay_status']==200 and x['server_state_after_logout']=='active' and 0<=x['replay_age_seconds_from_login']<1800 and 0<=x['server_replay_age_seconds']<1800 for x in replays),'V or TTL not established')
passed('three_old_session_replays_match_server_active_state_before_TTL',rounds=replays)
channel=read(RUN/'case/original/management/channel-proof.json')
need(channel['passed'] and channel['original_process_gone'] and channel['exit_code']==0 and channel['job_empty'] and channel['endpoint_absent'],'channel proof missing')
passed('actual_no_network_secret_channel_probe_passed_and_exited_before_collection',files_scanned=channel['files_scanned'])
coverage=result['secret_verification'];audit=read(RUN/'delivery/export_audit.json')
need(coverage['sealed_literal_scanned']==55 and coverage['derived_closed_and_bound']==8 and coverage['package_members_shape_scanned']==63 and not coverage['whole_package_literal_scanned'] and audit['unexplained_hits']==0 and audit['members_scanned']==63,'scan coverage false')
passed('three_real_coverage_layers_have_exact_sets_and_no_unexplained_shapes',coverage=coverage,shape_hits_explained=len(audit['explanations']))
closure=read(RUN/'case/closure.json');identities=read(RUN/'case/original/management/identities.json')
need(closure['confirmed'] and closure['private_materials_removed'] and not (RUN/'private').exists() and not (ROOT/'runtime/d8/local-windows/active.lock').exists(),'cleanup or lock remains')
need(all(closure[x]=='not_applicable' for x in ('container_domain','container_network','container_resource_removal')),'container guarantee fabricated')
passed('actual_private_materials_removed_lock_released_and_container_items_not_applicable')
started=[x for x in (readline for readline in map(json.loads,(RUN/'controller-journal.jsonl').read_text(encoding='utf-8').splitlines())) if x['event']=='controller_started']
need(len(started)==1 and windows_facts.original_gone(started[0]['identity']),'controller still active or unknown')
need(all(windows_facts.original_gone(p) for p in identities['processes']) and not windows_facts.listeners(),'owned process or listener remains')
passed('external_Win32_confirms_controller_and_both_original_workers_gone_and_listener_absent',controller_pid=started[0]['identity']['pid'],worker_pids=[p['pid'] for p in identities['processes']])
k=windows_facts.kernel();k.OpenJobObjectW.argtypes=[wt.DWORD,wt.BOOL,wt.LPCWSTR];k.OpenJobObjectW.restype=wt.HANDLE
for name in [channel['job_ref'],*[p['job_ref'] for p in identities['processes']]]:
    ct.set_last_error(0);handle=k.OpenJobObjectW(4,False,name);error=ct.get_last_error()
    if handle:k.CloseHandle(handle);raise RuntimeError('job object remains')
    need(error==2,'job absence not confirmed')
passed('external_Win32_confirms_all_three_owned_Job_objects_removed')
links=0
with zipfile.ZipFile(outcome['delivery']['zip']) as archive:
    names=set(archive.namelist())
    for name in names:
        if not name.endswith('.md'):continue
        from posixpath import normpath,dirname,join
        for link in re.findall(r'\]\(([^)]+)\)',archive.read(name).decode('utf-8')):
            if re.match(r'^(?:https?://|#)',link):continue
            link=unquote(link.split('#')[0]);need(not re.match(r'^(?:[A-Za-z]:|/|\\)',link),'absolute evidence link')
            target=normpath(join(dirname(name),link));need(not target.startswith('../') and target in names,'broken evidence link');links+=1
passed('self_contained_ZIP_all_relative_evidence_links_resolve',links=links,broken=0)
report=(RUN/'delivery/contents/report.md').read_text(encoding='utf-8')
need('本地Windows受控进程方法实验' in report and '非容器隔离' in report and '非原Kali profile验收' in report and '未经独立复核' in report and '夹具' not in report,'misleading front page')
passed('real_report_discloses_local_scope_and_review_limits_without_fixture_language')
for name in ('d8-local-v-20261025T121150Z-b7f283c8','d8-local-v-20261025T122546Z-f6bbf3af'):
    old=ROOT/'runtime/d8/local-windows'/name
    need(read(old/'failure.json')['status']=='blocked' and read(old/'resolution.json')['new_business_actions']==0 and read(old/'resolution-archive.json')['lock_archived'],'old failure overwritten or unresolved archive')
passed('both_prebootstrap_failures_remain_blocked_with_separate_limited_resolutions')
component=read(ROOT/'runtime/d8/local-components/20261025T124959Z-355dc48e/result.json')
need(component['exit_code']==0 and component['tests']==32 and component['files']==read(BASE)['files'],'components not bound to executed release')
passed('32_offline_components_bind_exactly_to_executed_rc4_files')
facts={'schema':'d8-local-stage1-final-audit/v1','checks':checks,'real_V_method_executions_this_window':2,'latest_delivery_real_sample_executions':1,'real_N_F_I_executions':0,'new_target_requests_by_this_audit':0,'independent_review':False,'verification_source_sha256':sha(Path(__file__))}
p=DIAG/'final-audit.json'
with p.open('x',encoding='utf-8') as h:json.dump(facts,h,ensure_ascii=False,indent=2)
print(json.dumps({'audit':str(p),'checks':len(checks),'links':links,'latest_real_V':1,'real_V_this_window':2,'N_F_I':0},ensure_ascii=False))
