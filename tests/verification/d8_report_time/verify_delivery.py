# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Read the final ZIP and independently join collection IDs to original audit records."""
from pathlib import Path
from datetime import datetime,timezone
import hashlib
import json
import re
import sys
import zipfile

ROOT=Path(__file__).resolve().parents[3];DIAG=Path((ROOT/'runtime/d8/report-time-v1/current-window.txt').read_text(encoding='utf-8'))
KIT=ROOT/'releases/security-delivery-0.3.1rc1';BASE=ROOT/'runtime/security-delivery/baselines/security-delivery-0.3.1rc1.json'
sys.path.insert(0,str(ROOT/'releases/d8-local-0.2.0rc2'));import artifact_contract as c
sys.path.insert(0,str(KIT));import merge,timing

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def read(p):return json.loads(p.read_bytes())
def need(value,reason):
    if not value:raise RuntimeError(reason)
checks=[]
def passed(name,**facts):checks.append({'name':name,'passed':True,**facts})

protected=read(DIAG/'protected-before.json')['files'];need(all(sha(ROOT/n)==h for n,h in protected.items()),'old_artifact_changed')
releases={n.split('/')[1] for n in protected if n.startswith('releases/')}
for rel in releases:
    actual={p.relative_to(ROOT).as_posix() for p in (ROOT/'releases'/rel).rglob('*') if p.is_file()}
    need(actual=={n for n in protected if n.startswith('releases/'+rel+'/')},'old_release_set_changed')
passed('all_963_protected_files_old_release_sets_baselines_and_archives_unchanged',files=len(protected),releases=len(releases),archives=sum(n.endswith('.zip') for n in protected))
need(merge.filemap(KIT)==read(BASE)['files'],'new_release_not_frozen');passed('new_six_file_renderer_matches_complete_frozen_baseline',baseline_sha256=sha(BASE))
old=ROOT/'runtime/security-delivery/delivery-v2.zip';need(sha(old)=='9285f1f717d2d05e281c6f0a95691e19ac6e6af3a1bb51591af55c3cf9521d76','old_delivery_overwritten')
with zipfile.ZipFile(old) as z:previous={n:z.read(n) for n in z.namelist()}
archive=ROOT/'runtime/security-delivery/delivery-v3.zip';folder=archive.with_suffix('')
with zipfile.ZipFile(archive) as z:members={n:z.read(n) for n in z.namelist()};expanded=sum(x.file_size for x in z.infolist())
sources={n:raw for n,raw in previous.items() if n.startswith('original/')}
need(all(members[n]==raw for n,raw in sources.items()) and {n for n in members if n.startswith('original/')}==set(sources),'source_originals_changed')
passed('all_1679_source_members_and_old_v2_archive_preserved_byte_for_byte',source_members=len(sources),old_archive_sha256=sha(old))
before=json.loads(previous['result.json']);result=json.loads(members['result.json'])
need(result['groups']==before['groups'] and result['d8_items']==before['d8_items'] and result['sources']==before['sources'],'facts_or_denominators_changed')
passed('all_conclusions_raw_results_retest_links_counts_and_units_unchanged')
need(members['mapping.v2.json']==previous['mapping.v2.json'],'mapping_changed');merge.validate_mapping(json.loads(members['mapping.v2.json']));passed('all_twelve_mapping_edges_unchanged')
timing.validate_descriptors(result['display_views'],result['d8_items'])
records=[];V=None
for view_desc in result['display_views']:
    aid=view_desc['analysis_id'];sample=view_desc['sample_id'];prefix='original/sources/d8/'+aid+'/'
    view=json.loads(members[view_desc['bindings_path']]);c.validate(view,timing.schema())
    need(merge.sha(members[view_desc['bindings_path']])==view_desc['bindings_sha256'],'view_binding_digest_changed')
    collection=json.loads(members[prefix+'original/http/collection.json'])
    events={e['request_id']:e for e in map(json.loads,members[prefix+'original/session/audit.jsonl'].splitlines())} if prefix+'original/session/audit.jsonl' in members else {}
    report=members[view_desc['report_path']].decode('utf-8')
    for round in (1,2,3):
        row=view['rows'][round-1]
        logout_id=next(q['request_id'] for q in collection['requests'] if q['round']==round and q['action']=='logout')
        replay_id=next(q['request_id'] for q in collection['requests'] if q['round']==round and q['action']=='replay')
        need(row['logout_request_id']==logout_id and row['replay_request_id']==replay_id,'wrong_round_join')
        HTTP=json.loads(members[prefix+'original/http/'+replay_id+'/observation.json'])
        need(row['client_replay_age_seconds']==HTTP['replay_age_seconds_from_login'] and row['client_age_origin']==HTTP['replay_age_origin'] and row['replay_http']==HTTP['response']['status'],'client_source_changed')
        if events:
            logout,replay=events[logout_id],events[replay_id]
            need(all(row['logout'][k]==logout[k] for k in row['logout']) and all(row['replay'][k]==replay[k] for k in row['replay']),'server_fields_not_direct_copy')
            expected=f"| {round} | {logout['sequence']} | {replay['sequence']} | {logout['replay_age_seconds']:.3f} | {replay['replay_age_seconds']:.3f} | {HTTP['response']['status']} | {logout['readback_state']} / {replay['readback_state']} |"
            need(report.count(expected)==1,'rendered_time_row_not_original_fields')
            need(logout['started_at'] in report and replay['started_at'] in report,'raw_UTC_not_displayed')
        else:
            need(row['logout'] is None and row['replay'] is None,'absent_server_evidence_filled')
            need(f'| {round} | 未交付 | 未交付 | 未交付 | 未交付 | 200 | 未交付 |' in report,'I_report_fills_missing_values')
        records.append({'sample_id':sample,'round':round,'logout_request_id':logout_id,'replay_request_id':replay_id,'server_replay_age_seconds':None if not events else events[replay_id]['replay_age_seconds'],'client_replay_age_seconds':HTTP['replay_age_seconds_from_login']})
    for d in view['source_files']:need(d==merge.descriptor(d['path'],members[prefix+d['path']]),'source_file_binding_wrong')
    r=next(x for x in result['d8_items'] if x['analysis_id']==aid)
    need(members[view_desc['report_path']]==timing.render(view,r,view_desc['report_path']),'view_not_closed_projection')
    if sample=='V':V=view
passed('all_twelve_rounds_independently_join_HTTP_collection_to_recorded_audit_fields',rounds=records)
need([f"{row['replay']['replay_age_seconds']:.3f}" for row in V['rows']]==['0.078','0.047','0.032'],'V_server_time_regression')
need(f"{V['rows'][0]['client_replay_age_seconds']:.3f}"=='0.047','client_original_was_replaced')
passed('V_displays_078_047_032_server_ages_and_keeps_distinct_047_client_origin')
I=next(x for x in result['d8_items'] if x['sample_id']=='I');need(I['normalized_code']=='inconclusive' and I['candidate'],'I_upgraded');passed('I_keeps_inconclusive_candidate_and_all_missing_server_fields_null')
passed('four_view_schemas_descriptors_original_file_digests_and_reports_recompute_exactly')
timing.verify_readme(members);need(len(members['README.txt'].decode('utf-8').splitlines())==12,'README_scope_changed');passed('twelve_line_README_lists_only_real_destinations_and_scope_limits')
links=merge.verify_links(members);top=len(re.findall(r'\]\(([^)]+)\)',members['report.md'].decode()))
need(members['report.md']==merge.report(result),'main_report_not_closed_projection')
passed('all_relative_links_and_current_main_report_view_links_resolve',links=links,top_level_links=top,broken=0)
manifest=json.loads(members['manifest.json']);need(manifest['files']==[merge.descriptor(n,r) for n,r in sorted(members.items()) if n!='manifest.json'],'manifest_changed')
need(all((folder/n).read_bytes()==r for n,r in members.items()),'directory_ZIP_differ')
passed('all_1693_members_manifest_and_unpacked_directory_match_exact_bytes',members=len(members),expanded_bytes=expanded)
audit=read(folder/'export_audit.json');need(audit['archive_sha256']==sha(archive) and audit['shape_scan']['archive_sha256']==sha(archive) and audit['shape_scan']['members_scanned']==len(members) and audit['unexplained_shape_hits']==0 and len(audit['shape_explanations'])==len(audit['shape_scan']['shape_hits']) and audit['whole_package_literal_scanned'] is False,'shape_or_literal_scan_claim_incorrect')
passed('complete_new_package_shape_scan_is_bound_and_not_mislabeled_as_literal_scan',shape_hits=len(audit['shape_explanations']))
need(audit['new_target_requests']==audit['new_advisory_queries']==audit['new_executions']==0,'projection_claims_new_execution')
passed('offline_revision_has_no_new_target_requests_advisory_queries_or_executions')
component=read(DIAG/'components.json');need(component['exit_code']==0 and component['tests']==23 and component['files']==read(BASE)['files'],'components_not_frozen_source')
passed('23_component_regressions_bind_exactly_to_published_renderer')
facts={'schema':'d8-report-time-final-audit/v1','at':datetime.now(timezone.utc).isoformat(),'checks':checks,'archive_sha256':sha(archive),'new_target_requests':0,'new_executions':0,'independent_review':False,'verification_source_sha256':sha(Path(__file__))}
with (DIAG/'final-audit.json').open('x',encoding='utf-8') as h:json.dump(facts,h,ensure_ascii=False,indent=2)
print(json.dumps({'checks':len(checks),'members':len(members),'expanded_bytes':expanded,'links':links,'top_level_links':top,'archive_sha256':sha(archive),'source_members_unchanged':len(sources)},ensure_ascii=False))
