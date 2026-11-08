"""Approved finite local four-case batch. No SSH, public targets, retry or force kill."""
from local_runtime import *
import local_runtime as runtime
import stage2_contract as extra

PROFILE='d8-local-windows-v2'

def seed_bytes(root,password,salt):
    folder=root/'private';folder.mkdir();path=folder/'seed.db'
    verifier=hashlib.pbkdf2_hmac('sha256',password.encode(),bytes.fromhex(salt),600000)
    db=sqlite3.connect(path)
    try:
        db.execute('CREATE TABLE accounts (user_ref TEXT PRIMARY KEY, salt BLOB NOT NULL, verifier BLOB NOT NULL)')
        db.execute('INSERT INTO accounts VALUES (?,?,?)',('u-alice',bytes.fromhex(salt),verifier));db.commit()
    finally:db.close()
    raw=path.read_bytes();remove_private(root);return raw

def execute_case(root,baseline,journal,sample,password,bad,seed,batch_deadline,cleanup_remaining,baseline_case=None):
    started=time.monotonic();actors=[];completed=False;need(not win.listeners(),'fixed_port_occupied')
    try:
        # A real independent, no-network secret-channel probe precedes each instance.
        canaries=[secrets.token_hex(32),secrets.token_hex(32)]
        probe=Managed('probe',root,{'password_canary':canaries[0],'session_canary':canaries[1]},journal,actors)
        probe.event('ready',min(batch_deadline,started+30))
        records=bytes_records(root)+[memory_record('controller/argv.json',json.dumps(sys.argv).encode()),memory_record('controller/environment.json',json.dumps(dict(os.environ)).encode())]
        probe.send({'operation':'scan','files':records});scanned=probe.event('scanned',min(batch_deadline,started+60))
        need(scanned['passed'],'secret_channel_canary_leaked')
        stop,_=close_facts(probe,'finish');need(stop['endpoint_absent'],'probe_endpoint_conflict');canaries.clear()
        channel={'schema':'d8-local-channel-proof/v1','profile_id':PROFILE,'source_baseline_sha256':sha(baseline),'pid':probe.identity['pid'],'start_token':probe.identity['start_token'],'executable_sha256':probe.identity['executable_sha256'],'passed':True,'files_scanned':scanned['files_scanned'],'original_process_gone':True,'exit_code':0,'endpoint_absent':True,'job_ref':probe.identity['job_ref'],'job_empty':stop['job_empty'],'observed_at':utc_now()}
        contract.validate_named(channel,'channel')
        case=root/'case';original=case/'original';(original/'inputs').mkdir(parents=True);(original/'management').mkdir()
        aid=root.name;nonce=secrets.token_hex(16);salt=secrets.token_hex(32)
        mode='withheld' if sample=='I' else 'enabled';snapshot={'V':'v','N':'n','F':'f','I':'v'}[sample]
        profile={'schema':'d8-delivery-profile/v1','profile_id':PROFILE,'evidence_origin':'controlled_run','execution_domain':'windows_process','method_id':contract.METHOD,'stage':'four-case','ttl_seconds':1800,'formal_requests_planned':20}
        write_new(original/'inputs/profile.json',profile)
        # Scope including delivery decision and expected seed is durable before target bootstrap.
        scope={'analysis_id':aid,'instance_nonce':nonce,'profile_id':PROFILE,'method_id':contract.METHOD,'ttl_seconds':1800,'source_baseline_sha256':sha(baseline),'profile_sha256':sha(original/'inputs/profile.json'),'account_seed_sha256':hashlib.sha256(seed).hexdigest(),'fingerprint_salt_hex':salt,'audit_delivery':mode,'sample_id':sample,'retest_of':None if baseline_case is None else strict_object((baseline_case/'original/scope.json').read_bytes())['analysis_id']}
        write_new(original/'scope.json',scope)
        write_new(original/'inputs/source-lineage.json',extra.lineage())
        write_new(original/'inputs/binding.json',{'analysis_id':aid,'instance_nonce':nonce,'host':'127.0.0.1','port':18768})
        for name in ('startup.yaml','business_rules.yaml','identity_data.yaml'):write_bytes_new(original/'inputs'/name,(HERE/name).read_bytes())
        write_bytes_new(original/'inputs/source-baseline.json',baseline.read_bytes())
        if sample=='F':
            need(baseline_case is not None,'bound_V_required')
            for path in sorted(baseline_case.rglob('*')):
                if path.is_file():
                    name=path.relative_to(baseline_case);destination=original/'retest-baseline'/name;destination.parent.mkdir(parents=True,exist_ok=True);write_bytes_new(destination,path.read_bytes())
            (original/'repair').mkdir()
            for name,source in [('before.py','targets/v.py'),('after.py','targets/f.py'),('change.diff','repair.diff')]:write_bytes_new(original/'repair'/name,(HERE/source).read_bytes())
        case_start=time.monotonic();case_deadline=min(batch_deadline,started+120)
        target=Managed('target',root,{'schema':'d8-server-bootstrap/v1','analysis_id':aid,'instance_nonce':nonce,'fp_salt_hex':salt,'account':{'seed_b64':base64.b64encode(seed).decode()},'state_dir':str(root/'private/state'),'public_dir':str(root/'private/session-audit'),'runfacts_dir':str(root/'private/target-facts'),'audit_delivery':'enabled','target_snapshot':snapshot},journal,actors)
        ready=target.event('ready',min(case_deadline,case_start+30))
        need(ready['instance_nonce']==nonce and ready['account_seed_sha256']==scope['account_seed_sha256'] and ready['target_source_sha256']==extra.lineage()['sources'][snapshot+'.py'],'actual_target_seed_or_source_conflict')
        need(win.listeners()==[{'host':'127.0.0.1','port':18768,'pid':target.identity['pid'],'state':2}],'target_listener_ownership_conflict')
        collector=Managed('collector',root,{'schema':'d8-collector-bootstrap/v1','analysis_id':aid,'instance_nonce':nonce,'fp_salt_hex':salt,'password':password,'bad_password':bad,'binding':{'host':'127.0.0.1','port':18768},'public_dir':str(original/'http'),'runfacts_dir':str(root/'private/collector-facts')},journal,actors)
        need(collector.event('ready',min(case_deadline,case_start+30))['instance_nonce']==nonce,'collector_nonce_conflict')
        write_new(original/'management/identities.json',{'schema':'d8-runtime-identities/v1','analysis_id':aid,'instance_nonce':nonce,'profile_id':PROFILE,'execution_domain':'windows_process','evidence_origin':'controlled_run','processes':[target.identity,collector.identity]})
        write_new(original/'management/channel-proof.json',channel)
        collector.send({'operation':'run'});collected=collector.event('collected',case_deadline)
        need(collected['completed'] and collected['formal_requests_started']==20,'formal_collection_incomplete')
        cleanup_start=time.monotonic();cleanup_deadline=cleanup_start+cleanup_remaining
        target_stop,target_exit=close_facts(target,'stop');need(target_stop['endpoint_absent'],'target_endpoint_still_present')
        temporary_absent=not any(p.name.endswith(('-journal','-wal','-shm','.tmp')) for p in (root/'private').rglob('*') if p.is_file())
        closed={'schema':'d8-local-target-closed/v1','analysis_id':aid,'instance_nonce':nonce,'stop':target_stop,'database_closed':target_exit['database_closed'],'pending_transaction':target_exit['pending_transaction_before_close'],'account_seed_unchanged':target_exit['account_seed_unchanged'] and sha(root/'private/state/account.db')==scope['account_seed_sha256'],'private_value_scan_passed':target_exit['private_material_scan_passed'],'temporary_files_absent':temporary_absent,'observed_at':utc_now()}
        contract.validate_named(closed,'target_closed');need(closed['database_closed'] and not closed['pending_transaction'] and closed['account_seed_unchanged'] and closed['private_value_scan_passed'] and temporary_absent,'target_state_not_closed')
        write_new(original/'management/target-closed.json',closed)
        private_audit=root/'private/session-audit/audit.jsonl';need(private_audit.is_file(),'private_audit_missing')
        # This external controller, not the lab, selects actual public bytes.
        if mode=='enabled':
            (original/'session').mkdir();write_bytes_new(original/'session/audit.jsonl',private_audit.read_bytes())
        public_sessions=[export.descriptor(p.relative_to(case).as_posix(),p.read_bytes()) for p in sorted(original.rglob('*')) if p.is_file() and p.relative_to(original).parts[0]=='session']
        control={'schema':'d8-external-delivery-control/v1','analysis_id':aid,'instance_nonce':nonce,'profile_id':PROFILE,'scope_sha256':sha(original/'scope.json'),'source_snapshot':snapshot+'.py','target_source_sha256':ready['target_source_sha256'],'audit_delivery':mode,'private_audit_present':True,'public_session_members':public_sessions,'operator':'trusted-external-controller','at':utc_now()}
        contract.validate(control,extra.schema());write_new(original/'management/delivery-control.json',control)
        source={p.relative_to(case).as_posix():p.read_bytes() for p in sorted(original.rglob('*')) if p.is_file()}
        extra.validate(case,source,scope)
        write_new(case/'capture-index.json',{'schema':'d8-sealed-index/v1','analysis_id':aid,'instance_nonce':nonce,'files':[export.descriptor(n,r) for n,r in sorted(source.items())]})
        source['capture-index.json']=(case/'capture-index.json').read_bytes()
        public=[memory_record(n,r) for n,r in sorted(source.items())]
        private=bytes_records(root)+[memory_record('memory/'+a.role+'-stdout',b''.join(a.stdout)) for a in actors]+[memory_record('memory/'+a.role+'-stderr',b''.join(a.stderr)) for a in actors]
        collector.send({'operation':'scan','files':public,'private_files':private});scanned=collector.event('scan_complete',cleanup_deadline)
        need(scanned['passed'],'sealed_literal_scan_failed');write_bytes_new(case/'literal-scan.json',(root/'private/collector-facts/publicscanreceipt.json').read_bytes())
        collector_stop,collector_exit=close_facts(collector,'finish')
        need(collector_stop['endpoint_absent'] and collector_exit['collection_completed'] and collector_exit['public_candidate_scan_passed'] and collector_exit['memory_secret_slots_released'],'collector_not_drained')
        remove_private(root)
        closure={'schema':'d8-local-final-closure/v1','analysis_id':aid,'instance_nonce':nonce,'evidence_origin':'controlled_run','profile_id':PROFILE,'processes':[target_stop,collector_stop],'target_database_closed':True,'pending_transaction':False,'temporary_files_absent':temporary_absent,'private_materials_removed':True,'account_seed_unchanged':True,'collector_public_scan_passed':True,'collector_secret_slots_released':True,'container_domain':'not_applicable','container_network':'not_applicable','container_resource_removal':'not_applicable','attempts':[{'role':a.role,'action':'observe','resource_ref':a.identity['resource_ref'],'at':utc_now(),'outcome':'confirmed'} for a in (target,collector)],'confirmed':True,'finished_at':utc_now()}
        write_new(case/'closure.json',closure)
        need(time.monotonic()<=cleanup_deadline,'cleanup_total_limit')
        verify(baseline)
        from evaluate import evaluate_case
        evaluation=evaluate_case(case);write_new(root/'evaluation.json',evaluation)
        expected=contract.oracle_contract()['cases'][sample]['expected']
        need(evaluation['normalized_code']==expected and (sample!='I' or evaluation['candidate']),'case_oracle_not_met')
        metadata={'workspace_root':str(baseline.parents[3]),'producer_release':str(HERE),'producer_baseline':str(baseline)}
        delivered=export.deliver_case(case,root/'delivery',metadata)
        from audit_package import inspect_package
        tempfile.tempdir=str(root/'scratch');imported=inspect_package(Path(delivered['zip']),delivered['archive_sha256'],producer_metadata=metadata)
        need(imported['result']['normalized_code']==expected and imported['result']['real_sample_executions']==1,'reimport_oracle_not_met')
        verify(baseline);completed=True
        return {'schema':'d8-local-stage2-case-outcome/v1','sample_id':sample,'analysis_id':aid,'status':'case_confirmed','normalized_code':evaluation['normalized_code'],'candidate':evaluation['candidate'],'elapsed_seconds':time.monotonic()-started,'cleanup_seconds':time.monotonic()-cleanup_start,'formal_requests':20,'real_sample_executions':1,'delivery':delivered,'retest':imported['result']['retest']}
    finally:
        if not completed:
            for actor in reversed(actors):
                if actor.process.poll() is None:
                    try:actor.stop('stop')
                    except BaseException:journal.append({'event':'cleanup_unknown','role':actor.role,'pid':actor.process.pid,'at':utc_now()})
        journal.append({'event':'execution_exit_intent','at':utc_now(),'completed':completed,'controller_stop_reason':STOP_REASON})

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--workspace',required=True);parser.add_argument('--baseline',required=True);parser.add_argument('--execute-four',action='store_true');args=parser.parse_args()
    win.require_windows();workspace=Path(args.workspace).resolve();baseline=Path(args.baseline).resolve()
    need(HERE.is_relative_to(workspace/'releases') and baseline.is_relative_to(workspace/'runtime/d8/baselines'),'frozen_local_release_required')
    verify(baseline);declarations();extra.verify_sources();need(not win.listeners(),'fixed_port_occupied')
    if not args.execute_four:print(json.dumps({'status':'prepared_only','profile_id':PROFILE,'real_sample_executions':0}));return 0
    def stop(n,f):
        if not STOP.is_set():STOP_REASON.append({'signal':signal.Signals(n).name,'received_at':utc_now()});STOP.set()
    signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGINT,stop)
    parent=workspace/'runtime/d8/local-windows-stage2';parent.mkdir(parents=True,exist_ok=True)
    root=parent/(datetime.now(timezone.utc).strftime('batch-%Y%m%dT%H%M%SZ-')+uuid.uuid4().hex[:8]);lock=workspace/'runtime/d8/local-windows/active.lock'
    self_id=win.process_identity(os.getpid())
    with lock.open('x',encoding='utf-8') as h:json.dump({'run_root':str(root),'pid':os.getpid(),'start_token':self_id['start_token']},h);h.flush();os.fsync(h.fileno())
    root.mkdir();journal=JsonJournal(root/'batch-journal.jsonl');journal.append({'event':'controller_started','identity':self_id,'profile_id':PROFILE,'baseline_sha256':sha(baseline),'at':utc_now()})
    print(json.dumps({'event':'batch_created','batch_root':str(root)}),flush=True)
    started=time.monotonic();results=[];password=secrets.token_hex(32);bad=secrets.token_hex(32);seed=None
    try:
        seed=seed_bytes(root,password,secrets.token_hex(16));deadline=started+600;cleanup_remaining=180
        for sample in ('V','N','F','I'):
            need(time.monotonic()<deadline and cleanup_remaining>0 and not STOP.is_set(),'batch_budget_exhausted')
            child=root/('d8-'+sample.lower()+'-'+uuid.uuid4().hex[:12]);child.mkdir();(child/'scratch').mkdir();case_journal=JsonJournal(child/'controller-journal.jsonl')
            case_journal.append({'event':'controller_started','identity':self_id,'profile_id':PROFILE,'at':utc_now()})
            try:outcome=execute_case(child,baseline,case_journal,sample,password,bad,seed,deadline,cleanup_remaining,Path(results[0]['run_root'])/'case' if sample=='F' else None)
            except BaseException as exc:
                write_new(child/'failure.json',{'status':'blocked','sample_id':sample,'error_type':type(exc).__name__,'reason':str(exc) if isinstance(exc,(RuntimeError,TimeoutError,export.DeliveryBlocked)) else 'local_execution_failed','real_sample_executions':None,'ownership_lock_retained':True,'at':utc_now()});raise
            finally:case_journal.close()
            write_new(child/'outcome.json',outcome);results.append({'sample_id':sample,'run_root':str(child),**outcome});cleanup_remaining-=outcome['cleanup_seconds']
            print(json.dumps({'event':'case_completed','sample_id':sample,'normalized_code':outcome['normalized_code'],'run_root':str(child)}),flush=True)
        need(results[2]['retest']['status']=='bound' and results[2]['retest']['baseline_analysis_id']==results[0]['analysis_id'],'batch_retest_not_bound')
        outcome={'schema':'d8-local-stage2-batch-outcome/v1','status':'four_case_methods_confirmed','profile_id':PROFILE,'source_baseline_sha256':sha(baseline),'elapsed_seconds':time.monotonic()-started,'formal_requests':80,'real_sample_executions':4,'independent_review':False,'unified_delivery_complete':False,'cases':results}
        write_new(root/'outcome.json',outcome)
        current=strict_object(lock.read_bytes());need(current['run_root']==str(root) and current['pid']==os.getpid(),'ownership_lock_conflict');lock.unlink()
        print(json.dumps({'status':outcome['status'],'batch_root':str(root),'real_sample_executions':4,'formal_requests':80,'elapsed_seconds':outcome['elapsed_seconds']},ensure_ascii=False),flush=True);return 0
    except BaseException as exc:
        write_new(root/'failure.json',{'status':'blocked','error_type':type(exc).__name__,'completed_cases':[x['sample_id'] for x in results],'ownership_lock_retained':True,'at':utc_now()});print(json.dumps({'status':'blocked','batch_root':str(root),'error_type':type(exc).__name__}),flush=True);return 2
    finally:
        password=None;bad=None;seed=None;journal.append({'event':'controller_exit_intent','at':utc_now(),'secret_references_released':True,'completed_cases':[x['sample_id'] for x in results]});journal.close()

if __name__=='__main__':raise SystemExit(main())
