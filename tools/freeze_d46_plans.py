"""D46 file-only preparation: metadata, source pins and pending plans; no checks run."""
from pathlib import Path
from datetime import datetime,timezone
import hashlib,json,os,stat,time,ast

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'runtime/d46/freeze-20261031-v1'
DEP=ROOT/'tools/security-engines/semgrep-offline-a1/0.1.0-rc1'
D45=ROOT/'runtime/d45/acceptance/models-20261031-032947-3b5273f7'
def read(p):return json.loads(Path(p).read_bytes())
def sha(p):
    h=hashlib.sha256()
    with Path(p).open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
    return h.hexdigest()
def ref(p):
    p=Path(p);return {'path':p.relative_to(ROOT).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)}
def save(p,v):
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb') as f:f.write((json.dumps(v,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode())
def require(v,label):
    if not v:raise AssertionError(label)

def directory_metadata():
    started=time.monotonic();base=ROOT/'runtime/d31/preparation';batches=[];total=0;files=0;skipped=[]
    for batch in sorted(base.iterdir()):
        if not batch.is_dir():continue
        count=0;size=0;stack=[batch];top_refs=[]
        for name in ('assets.json','result.json','tool.iid','target.iid'):
            p=batch/name
            if p.is_file():top_refs.append(ref(p))
        while stack:
            require(time.monotonic()-started<120,'READONLY_METADATA_TIME_BUDGET')
            directory=stack.pop()
            for e in os.scandir(directory):
                p=Path(e.path);s=e.stat(follow_symlinks=False)
                if e.is_symlink() or getattr(s,'st_file_attributes',0)&getattr(stat,'FILE_ATTRIBUTE_REPARSE_POINT',0x400):
                    skipped.append(p.relative_to(ROOT).as_posix());continue
                if e.is_dir(follow_symlinks=False):stack.append(p)
                elif e.is_file(follow_symlinks=False):
                    count+=1;size+=s.st_size;files+=1;require(files<=500000,'READONLY_METADATA_FILE_BUDGET')
        batches.append({'path':batch.relative_to(ROOT).as_posix(),'logical_bytes':size,'files':count,'top_metadata':top_refs,
            'active_use_checked':False,'payload_hashes_complete':False,'eligible_for_compression':False})
        total+=size
    require(len(batches)==11,'ONLY_EXISTING_ELEVEN_PREPARATION_BATCHES')
    # Bounded reference search does not establish absence of references. Only
    # matching file names are recorded, never customer/source text fragments.
    matches=[];scanned=0
    for prefix in ('规划','实施记录','交付文档','框架设计','project-configs'):
        for p in sorted((ROOT/prefix).rglob('*')):
            if not p.is_file() or p.suffix.lower() not in {'.json','.md','.py','.ps1'} or p.stat().st_size>4*1024*1024:continue
            scanned+=1;text=p.read_text(encoding='utf-8-sig',errors='replace').replace('\\\\','/').replace('\\','/')
            ids=[row['path'].split('/')[-1] for row in batches if row['path'].split('/')[-1] in text]
            if ids or 'runtime/d31/' in text:matches.append({'path':p.relative_to(ROOT).as_posix(),'sha256':sha(p),'batch_ids':ids})
    result={'schema':'d46-archive-candidate-metadata/v1','observed_at':datetime.now(timezone.utc).isoformat(),'candidate_root':base.relative_to(ROOT).as_posix(),
        'batches':batches,'logical_bytes':total,'files':files,'reparse_entries_not_traversed':skipped,
        'bounded_reference_search':{'files_read':scanned,'matches':matches,'completeness':'not exhaustive; absence is not clearance'},
        'physical_bytes_measured':False,'payload_hashes_complete':False,'active_use_checked':False,'seconds':time.monotonic()-started,
        'historical_D45_runtime_d31_bytes':6863228201,'historical_size_not_current_physical_reclaim':True}
    save(OUT/'archive-candidates.json',result);return result

def main():
    require(read(OUT/'acquisition/complete.json')['completed'],'OFFICIAL_REFERENCE_DOWNLOADS')
    # Exact body parse and identity listing only, not Semgrep schema/core validation.
    meta=read(DEP/'metachecks.yaml');require(meta.get('missed')==0 and len(meta['rules'])==6,'SIX_AVAILABLE_METACHECKS')
    metadata=[{'id':x['id'],'languages':x['languages'],'license':x['metadata']['license'],'registry_version':x['metadata']['semgrep.dev']['rule']} for x in meta['rules']]
    dep_files=[ref(p) for p in sorted(DEP.rglob('*')) if p.is_file()]
    save(DEP/'dependency-manifest.json',{'schema':'d46-offline-a1-dependencies/v1','id':'semgrep-rule-lints-snapshot/2026-10-31-v1',
        'official_registry':'https://semgrep.dev/c/p/semgrep-rule-lints','registry_snapshot_sha256':sha(DEP/'registry/response.json'),
        'metachecks':ref(DEP/'metachecks.yaml'),'metacheck_rules':metadata,'missed':0,'files':dep_files,
        'license_scope':'Semgrep Rules License v1.0; local internal validation only, no redistribution or service exposure',
        'engine_reference_tag':'v1.179.0','engine_commit_resolved':False,'reference_source_pin':'exact SHA256 of downloaded fixed-tag source; no tag immutability claim',
        'executed':False,'compatibility_with_fixed_image':'not yet verified by execution'})
    configs=[]
    for name in ('rules.json','sql.json','baseline.json'):
        p=ROOT/'rules/python-process-crypto/0.1.0-rc1'/name;value=read(p);configs.append({**ref(p),'name':name,'rule_ids':[x['id'] for x in value['rules']]})
    require([len(x['rule_ids']) for x in configs]==[3,2,8],'ORIGINAL_THIRTEEN_CONFIG_RULES')
    inner=ROOT/'tools/d46_offline_a1_inner.py';host=ROOT/'tools/run_d46_offline_a1.py'
    for p in (inner,host):ast.parse(p.read_text(encoding='utf-8'),filename=str(p))
    lock={'schema':'d46-offline-a1-input-lock/v1','D44_binding_sha256':'0e24b4ef23f1c5d603ae5105584a66b080003a33b1f5e271a8f75564dbc443e8',
        'driver':ref(inner),'configs':configs,'metachecks':{**ref(DEP/'metachecks.yaml'),'rule_ids':[x['id'] for x in meta['rules']]},
        'target_source_units':0,'rule_count':13,'metacheck_count':6}
    save(DEP/'input-lock.json',lock)
    profile={'schema':'d46-offline-a1-container-profile/v1','id':'security-offline-rule-validation/v1','entrypoint':'python3',
        'entry_arguments':['-B','/src/offline_a1_inner.py','--lock=/src/input-lock.json'],
        'environment':{'HOME':'/tmp','XDG_CACHE_HOME':'/tmp/cache','SEMGREP_SETTINGS_FILE':'/tmp/settings.yml','SEMGREP_LOG_FILE':'/tmp/semgrep.log',
            'SEMGREP_SEND_METRICS':'off','SEMGREP_ENABLE_VERSION_CHECK':'0','SEMGREP_APP_TOKEN':'','PYTHONDONTWRITEBYTECODE':'1'},
        'network':'none','platform':'linux/amd64','read_only':True,'uid_gid':'65532:65532','CPU':2,'memory_bytes':1610612736,
        'pids':128,'tmpfs_bytes':268435456,'tmpfs_flags':['nosuid','nodev','noexec'],'mounts':['/src:readonly driver/dependency metadata only','/rules:readonly three configs'],
        'cap_drop':['ALL'],'no_new_privileges':True,'ports':[],'mount_docker_socket':False,'restart':'no','auto_remove':False,
        'helper':'existing bounded DockerCommands/windows_job, frozen by references','separate_from_original_profile':True}
    save(DEP/'container-profile.json',profile)
    method={'schema':'d46-offline-a1-method/v1','id':'d46-offline-a1/0.1.0-rc1','status':'frozen_pending_confirmation_unexecuted',
        'approved':False,'executed':False,'platform_source_version':'0.25.0rc2','D44_binding_sha256':lock['D44_binding_sha256'],
        'engine_image':'semgrep/semgrep@sha256:cab19964e6c93019934252a9cd591d9b27df1e5b5d1734b26f4069ae51c295f8',
        'dependency_manifest':ref(DEP/'dependency-manifest.json'),'input_lock':ref(DEP/'input-lock.json'),
        'profile':ref(DEP/'container-profile.json'),'inner_driver':ref(inner),'host_owner':ref(host),'metachecks':ref(DEP/'metachecks.yaml'),
        'steps':['check actual binding and every execution reference before Docker','require 512MiB free disk and no earlier unresolved engine resource',
            'record append-only one-attempt intent','copy only fixed driver, lock, six metachecks and three unchanged rule configs to new acceptance directory',
            'create exact fixed-image isolated container with python3 entrypoint and verify actual native inspection',
            'force full JSON schema on each local config and combined set, require 3+2+8 distinct rules and missed=0',
            'force full JSON schema on six local metachecks, missed=0; materialize original raw rules using image ruamel.yaml',
            'invoke same-image semgrep-core -json -check_rules <local materialized metachecks> /rules/rules.json /rules/sql.json /rules/baseline.json -j 1 exactly once',
            'capture native stdout/stderr losslessly inside structured envelope, preserve decoded originals and materialized metachecks',
            'require native exit0, complete JSON, errors=[], results=[], exact inputs/counts and confirmed resource cleanup',
            'observe original container exit, remove it, query full ID absence and confirm bounded helper responsibility released'],
        'differences_from_previous_CLI':['explicitly replaces live registry fetch with actual-byte-pinned local snapshot; not a bit-for-bit CLI rerun',
            'uses fixed image library schema path plus native core -check_rules directly, without modifying image or monkey-patching modules',
            'new separate python3 entrypoint/profile; existing semgrep entrypoint inspector is not weakened or reused on altered observations',
            'fails also on nonempty native results/missing rules/skipped versions; no reliance on success wording or synthetic valid=true'],
        'success_is_not':'new24 model accuracy, original3 FN resolution, application safety, or old CLI remote snapshot equivalence',
        'proposed_budget':{'approved':False,'A1_admission_intents_max':1,'A1_containers_max':1,'native_core_check_rules_max':1,
            'native_timeout_seconds':240,'container_attach_timeout_seconds':300,'automatic_retries':0,'A0_runs_max':0,'A2_runs_max':0,
            'B_C_D_runs_max':0,'engineering_suite_reruns_max':0,'builds_max':0,'platform_start_stop_max':0,'target_starts_max':0,
            'engine_network_requests_max':0,'pulls_max':0,'new_rule_or_model_bytes':0,'host_evidence_budget_bytes':201326592,'minimum_free_host_bytes':536870912},
        'A2_remaining_original_allowance':{'max':1,'status':'held; no automatic start, report A1 result and request explicit confirmation first'},
        'prior_diagnostic_containers':[x['container_id'] for x in read(D45/'final/resources/result.json')['containers']],
        'failure_stop':'preserve original outputs, classify dependency/schema/native/runtime/cleanup separately; no third-method switch or retry without new confirmation'}
    save(ROOT/'规划/冻结计划/D46_offline_a1_method_v1.json',method)
    inventory=directory_metadata();vol=read(OUT/'volume-facts.json')
    archive={'schema':'d46-preserving-history-space-plan/v1','id':'d46-history-archive-and-in-place-compression/v1','approved':False,'executed':False,
        'candidate_inventory':ref(OUT/'archive-candidates.json'),'volume_observation':ref(OUT/'volume-facts.json'),
        'candidate_roots':[x['path'] for x in inventory['batches']],'candidate_logical_bytes':inventory['logical_bytes'],
        'payload_hashes_frozen':False,'active_use_clearance':False,'not_a_deletion_allowlist':True,
        'preferred_method':'verified external archival copy first; then separately approved reversible same-path NTFS compression of eligible cold regular files',
        'proposed_destination':'D:/SecurityArchives/dc2e2fdaaacb7ce1/D31/D46-v1',
        'destination_status':'proposal only; not created; outside workspace, destination write authorization required',
        'exclusions':['all current DB/data directories','runtime/security uploads, snapshots and task artifacts','rules and calibration','all D45 failures and OSV failed .part originals',
            'active mounted files or executable dependencies in use','symlinks/reparse points','hardlinks crossing approved boundary','EFS/sparse/unsupported attributes until separately evaluated'],
        'stages':[{'id':'S0','action':'Confirm destination/scope; readonly full SHA256+size+relative-path and attribute/file-ID/link-count inventory; map inbound references and current active use',
            'gate':'All 11 batch identities and top metadata still match; source set quiescent, no unknown traversal/reference/ownership; NTFS supported; no source mutation'},
            {'id':'S1','action':'Write new external backup payload and manifest directly on D:, keeping every C: original path and byte intact; verify every destination file hash and mandatory evidence path',
            'gate':'D: free >= ceil(logical bytes*1.2)+2GiB; bounded private ACL; no overwrite of existing archive; backup verified, not merely copied'},
            {'id':'S2','action':'Separate explicit approval: same-path ordinary NTFS compression only, one <=256MiB logical pilot chunk; file-by-file SHA256 and relative links/readability must remain',
            'gate':'Measure original physical allocation and deduplicated file IDs first; no compression yet under S0/S1 approval; C: reserve >= pilot uncompressed bytes+512MiB'},
            {'id':'S3','action':'Only if pilot is accepted, continue approved cold files in <=256MiB chunks, max 11 batches; preserve backup and original logical data',
            'gate':'Record actual physical before/after and volume free bytes, errors stop immediately; no minimum compression gain promised; do not silently switch to deletion or migration'},
            {'id':'S4','action':'Verify all source hashes/paths and archive manifest; compare frozen reference lookups by file only; report actual measured savings and retained originals',
            'gate':'No application or engine is launched for archive readback; logical size is not claimed as reclaimed capacity'}],
        'rollback':'Keep original path; use ordinary NTFS uncompression on exactly the recorded changed regular files, with sufficient allocation reserve; if rollback space is insufficient stop, do not remove originals. Verified D: backup remains available. No symlink/junction substitution.',
        'reserve':'Before continuation retain measured cumulative compression savings plus >=1GiB free for full rollback; each pilot/chunk additionally needs its full uncompressed size+512MiB. Do not spend that reserve on new outputs.',
        'proposed_budget':{'approved':False,'archive_copies_max':1,'destination_payload_upper_bound_bytes':inventory['logical_bytes'],
            'inventory_files_max':500000,'inventory_read_bytes_max':10737418240,'stage_seconds_max':1800,
            'compression_pilot_max':1,'compression_chunk_logical_bytes_max':268435456,'batch_roots_max':11,
            'migrations_max':0,'deletions_max':0,'target_starts_max':0,'platform_start_stop_max':0,'engine_runs_max':0},
        'goal_free_C_bytes':5368709120,'goal_is_not_guaranteed':True,'current_free_values_are_observations_not_due_to_this_task':True}
    save(ROOT/'规划/冻结计划/D46_history_archive_space_plan_v1.json',archive)
    save(OUT/'preparation-result.json',{'schema':'d46-plan-preparation-result/v1','engine_runs':0,'platform_actions':0,'target_starts':0,'migrations':0,'deletions':0,'compressions':0,
        'downloaded_dependencies':True,'metacheck_count':6,'frozen_config_rule_count':13,'config_counts':[3,2,8],
        'driver_source_AST_parsed_only':True,'driver_modules_imported_or_executed':False,'unit_or_engine_validation_run':False,
        'archive_candidates':11,'candidate_files':inventory['files'],'candidate_logical_bytes':inventory['logical_bytes'],
        'reference_count_before':341,'authorization_to_execute':False})
    print(json.dumps({'method':ref(ROOT/'规划/冻结计划/D46_offline_a1_method_v1.json'),'dependency_manifest':ref(DEP/'dependency-manifest.json'),
        'metachecks':ref(DEP/'metachecks.yaml'),'archive_plan':ref(ROOT/'规划/冻结计划/D46_history_archive_space_plan_v1.json'),
        'archive_files':inventory['files'],'archive_logical_bytes':inventory['logical_bytes'],'no_engine_or_legacy_data_operations_executed':True},ensure_ascii=False))

if __name__=='__main__':main()
