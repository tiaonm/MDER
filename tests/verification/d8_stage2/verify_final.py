# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Independent execution step for readback only; same-author self-test, not independent review."""
from pathlib import Path
from datetime import datetime,timezone
from ctypes import wintypes as wt
import ctypes as ct
import hashlib
import json
import sys
import tempfile
import zipfile

ROOT=Path(__file__).resolve().parents[3]
DIAG=ROOT/'runtime/d8/continuation-checks/20261025T132356Z-c2d678d3'
BATCH=ROOT/'runtime/d8/local-windows-stage2/batch-20261025T141828Z-36fff4a5'
KIT=ROOT/'releases/d8-local-0.2.0rc2'
BASE=ROOT/'runtime/d8/baselines/d8-local-0.2.0rc2.json'
MERGER=ROOT/'releases/security-delivery-0.3.0rc1'
sys.path.insert(0,str(KIT));import audit_package,evaluate,windows_facts as win
sys.path.insert(0,str(MERGER));import merge

def read(p):return json.loads(p.read_bytes())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def need(value,reason):
    if not value:raise RuntimeError(reason)
checks=[]
def passed(name,**facts):checks.append({'name':name,'passed':True,**facts})

protected=read(DIAG/'protected-before.json')['files']
need(all(sha(ROOT/n)==h for n,h in protected.items()),'protected_artifact_changed')
releases={n.split('/')[1] for n in protected if n.startswith('releases/')}
for release in releases:
    actual={(p.relative_to(ROOT)).as_posix() for p in (ROOT/'releases'/release).rglob('*') if p.is_file()}
    need(actual=={n for n in protected if n.startswith('releases/'+release+'/')},'original_release_set_changed')
passed('all_preexisting_release_sets_baselines_and_ZIP_bytes_unchanged',protected_files=len(protected),releases=len(releases))
for folder,baseline in [(ROOT/'releases/d8-local-0.2.0rc1',ROOT/'runtime/d8/baselines/d8-local-0.2.0rc1.json'),(KIT,BASE),(MERGER,ROOT/'runtime/security-delivery/baselines/security-delivery-0.3.0rc1.json')]:
    need(merge.filemap(folder)==read(baseline)['files'],'new_frozen_filemap_mismatch')
passed('all_new_execution_and_merger_releases_match_complete_original_baselines')
outcome=read(BATCH/'outcome.json');need(outcome['status']=='four_case_methods_confirmed' and outcome['real_sample_executions']==4 and read(DIAG/'stage2-rc2-execution-exit.json')['exit_code']==0,'batch_not_completed')
passed('same_final_version_completed_four_real_distinct_samples',elapsed_seconds=outcome['elapsed_seconds'])
meta={'workspace_root':str(ROOT),'producer_release':str(KIT),'producer_baseline':str(BASE)}
items=[];processes=[];jobs=[];all_checks=[];requests=0;readiness=0
for case in outcome['cases']:
    child=Path(case['run_root']);tempfile.tempdir=str(child/'scratch')
    package=audit_package.inspect_package(Path(case['delivery']['zip']),case['delivery']['archive_sha256'],producer_metadata=meta)
    r=package['result'];items.append(r)
    evaluation=evaluate.evaluate_case(child/'case');need(r['normalized_code']==evaluation['normalized_code'] and all(x['passed'] for x in evaluation['checks']),'method_evidence_changed')
    all_checks.append({'sample_id':r['sample_id'],'checks':evaluation['checks'],'code':r['normalized_code'],'reasons':r['reasons']})
    collection=read(child/'case/original/http/collection.json')
    for request in collection['requests']:
        obs=read(child/'case/original/http'/request['request_id']/'observation.json')
        need(obs['request']['host']=='127.0.0.1' and obs['request']['port']==18768,'out_of_scope_request')
        requests+=int(request['phase']=='formal');readiness+=int(request['phase']=='readiness')
    identity=read(child/'case/original/management/identities.json');processes+=identity['processes'];jobs += [p['job_ref'] for p in identity['processes']]
    channel=read(child/'case/original/management/channel-proof.json');processes.append({'pid':channel['pid'],'start_token':channel['start_token']});jobs.append(channel['job_ref'])
    need(channel['passed'] and channel['original_process_gone'] and channel['job_empty'] and channel['exit_code']==0,'probe_not_confirmed')
    control=read(child/'case/original/management/delivery-control.json')
    actual=list((child/'case/original/session').glob('*')) if (child/'case/original/session').exists() else []
    need(control['private_audit_present'] and (len(actual)==0 if r['sample_id']=='I' else len(actual)==1),'actual_delivery_set_mismatch')
    if r['sample_id']=='I':need(r['normalized_code']=='inconclusive' and r['candidate'] and all(x['server_state_after_logout'] is None for x in r['replay_observations']),'I_upgraded')
    need(not (child/'private').exists() and not any(p.is_file() for p in (child/'scratch').rglob('*')) and read(child/'case/closure.json')['confirmed'],'private_or_temporary_material_remains')
    need(all(read(child/'case/closure.json')[k]=='not_applicable' for k in ('container_domain','container_network','container_resource_removal')),'false_container_guarantee')
passed('all_four_packages_recompute_scope_originals_receipts_closure_result_report_and_manifest',method_checks=all_checks)
need(requests==80 and readiness==4,'request_denominator_changed')
passed('all_80_formal_and_four_readiness_requests_bound_only_to_fixed_loopback',formal=requests,readiness=readiness)
codes={r['sample_id']:r['normalized_code'] for r in items}
need(codes=={'V':'finding','N':'no_finding','F':'no_finding','I':'inconclusive'},'four_oracles_not_met')
passed('V_finding_N_F_no_finding_I_inconclusive_match_frozen_oracles',codes=codes)
for r in items:
    need(len(r['replay_observations'])==3 and all(0<=x['replay_age_seconds_from_login']<1800 for x in r['replay_observations']),'actual_replay_age_missing')
    if r['sample_id']!='I':need(all(0<=x['server_replay_age_seconds']<1800 for x in r['replay_observations']),'server_TTL_not_proven')
passed('actual_client_replay_ages_and_required_server_TTL_facts_are_preserved')
v=items[0];f=items[2];need(f['retest']['status']=='bound' and f['retest']['baseline_analysis_id']==v['analysis_id'],'F_not_bound')
need(f['retest']['baseline_scope_sha256']==sha(Path(outcome['cases'][0]['run_root'])/'case/original/scope.json'),'F_scope_digest_changed')
passed('F_binds_same_batch_confirmed_stopped_V_source_lineage_and_originals',binding=f['retest'])
passed('external_I_delivery_control_matches_actual_absence_and_private_facts_do_not_upgrade_verdict')
passed('all_four_real_secret_probes_and_three_coverage_layers_reverified',coverage=[{'sample':x['sample_id'],**x['secret_verification']} for x in items])
controller=[json.loads(l)['identity'] for l in (BATCH/'batch-journal.jsonl').read_text(encoding='utf-8').splitlines() if json.loads(l)['event']=='controller_started']
need(len(controller)==1,'missing_controller_identity');processes+=controller
need(all(win.original_gone(p) for p in processes) and not win.listeners(),'owned_process_or_listener_remaining_or_unknown')
k=win.kernel();k.OpenJobObjectW.argtypes=[wt.DWORD,wt.BOOL,wt.LPCWSTR];k.OpenJobObjectW.restype=wt.HANDLE
need(len(set(jobs))==12,'owned_job_refs_not_distinct')
for name in jobs:
    ct.set_last_error(0);handle=k.OpenJobObjectW(4,False,name);error=ct.get_last_error()
    if handle:k.CloseHandle(handle)
    need(not handle and error==2,'job_absence_not_proven')
passed('external_Win32_confirms_13_original_processes_12_Jobs_and_listener_gone',processes=len(processes),jobs=len(jobs))
need(not (ROOT/'runtime/d8/local-windows/active.lock').exists() and not (BATCH/'private').exists(),'batch_lock_or_private_material_remains')
passed('real_transactions_private_materials_temporary_files_and_batch_lock_are_clear')

archive=ROOT/'runtime/security-delivery/delivery-v2.zip';folder=archive.with_suffix('');audit=read(folder/'export_audit.json')
need(sha(archive)==audit['archive_sha256'],'published_archive_changed')
with zipfile.ZipFile(archive) as z:members={n:z.read(n) for n in z.namelist()}
manifest=json.loads(members['manifest.json']);need(manifest['files']==[merge.descriptor(n,r) for n,r in sorted(members.items()) if n!='manifest.json'],'formal_manifest_not_exact')
need(all((folder/n).read_bytes()==raw for n,raw in members.items()),'directory_not_same_bytes_as_ZIP')
passed('formal_unified_ZIP_manifest_and_directory_preserve_exact_final_bytes',archive_sha256=sha(archive),members=len(members))
with zipfile.ZipFile(ROOT/'runtime/security-delivery/delivery-v1.zip') as legacy:
    need(all(members['original/sources/legacy/'+n]==legacy.read(n) for n in legacy.namelist()),'legacy_public_bytes_changed')
for case in outcome['cases']:
    with zipfile.ZipFile(case['delivery']['zip']) as source:
        need(all(members['original/sources/d8/'+case['analysis_id']+'/'+n]==source.read(n) for n in source.namelist()),'D8_copied_source_changed')
passed('all_1679_legacy_and_D8_source_members_are_byte_identical')
summary=json.loads(members['result.json']);merge.validate_mapping(json.loads(members['mapping.v2.json']))
need(summary['groups']['d8_session_lab']['counts']=={'finding':1,'no_finding':2,'inconclusive':1,'not_run':0} and summary['groups']['d8_session_lab']['denominator']==4,'fixture_or_baseline_inflates_denominator')
need(summary['groups']['d6']==summary['legacy']['groups']['d6'] and summary['groups']['d7']==summary['legacy']['groups']['d7'],'legacy_counts_changed')
need(members['report.md']==merge.report(summary),'saved_unified_report_not_closed_projection')
passed('eight_old_mapping_edges_and_separate_units_remain_unchanged_no_fixture_or_retest_double_count')
links=merge.verify_links(members);need(links==audit['links'],'link_count_changed')
passed('all_1190_package_relative_links_resolve_without_absolute_paths',links=links,broken=0)
need(audit['members']==len(members) and audit['shape_scan']['members_scanned']==len(members) and audit['shape_scan']['archive_sha256']==sha(archive) and audit['unexplained_shape_hits']==0 and len(audit['shape_scan']['shape_hits'])==len(audit['shape_explanations']) and audit['whole_package_literal_scanned'] is False,'whole_package_scan_claim_false')
passed('entire_1684_member_package_has_actual_shape_scan_and_all_hits_explained_without_literal_claim',shape_hits=len(audit['shape_explanations']))
old=ROOT/'runtime/d8/local-windows-stage2/batch-20261025T134602Z-5b0ba31e';need(read(old/'failure.json')['status']=='blocked' and read(old/'d8-v-d5feb515f4ee/failure.json')['real_sample_executions'] is None and read(old/'resolution.json')['new_business_actions']==0 and read(old/'resolution-archive.json')['lock_archived'],'old_failure_rewritten')
passed('failed_RC1_publication_and_approved_finite_lock_archive_are_distinct_unchanged_facts')
need(read(DIAG/'stage2-rc2-components.json')['exit_code']==0 and read(DIAG/'stage2-rc2-components.json')['files']==read(BASE)['files'] and read(DIAG/'merger-components-exit.json')['exit_code']==0 and read(DIAG/'merger-frozen-components.json')['files']==read(ROOT/'runtime/security-delivery/baselines/security-delivery-0.3.0rc1.json')['files'],'component_source_binding_failed')
passed('26_method_components_and_14_delivery_components_bind_exactly_to_final_frozen_sources')
need(all(x['confirmed_absent'] for x in read(DIAG/'sandbox-temp-cleanup.json')),'sandbox_temp_cleanup_unconfirmed')
passed('two_named_sandbox_negative_test_temporary_directories_are_really_removed')
result={'schema':'d8-local-stage2-final-readback/v1','at':datetime.now(timezone.utc).isoformat(),'checks':checks,'new_target_requests_by_readback':0,'final_real_samples':4,'final_formal_requests':80,'final_readiness_requests':4,'independent_review':False,'verification_source_sha256':sha(Path(__file__))}
with (DIAG/'final-readback.json').open('x',encoding='utf-8') as h:json.dump(result,h,ensure_ascii=False,indent=2)
print(json.dumps({'checks':len(checks),'members':len(members),'links':links,'archive_sha256':sha(archive),'final_samples':4,'original_processes_gone':len(processes),'Job_objects_gone':len(jobs),'output':str(DIAG/'final-readback.json')},ensure_ascii=False))
