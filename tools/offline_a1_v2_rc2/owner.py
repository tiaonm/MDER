"""Explicitly confirmed A1-only host owner. Default invocation is inert."""
from pathlib import Path
import argparse,base64,shutil,time,traceback,uuid,sys
from .common import require,strict_json,verify_file,digest,encoded,save_new,context
from .artifacts import ROOT,load_binding,check_engineering_receipt,reference
from .mapping import verify_material_set
from . import verdict

def execute(binding_sha,engineering_receipt):
    bound=load_binding(binding_sha);check_engineering_receipt(engineering_receipt,binding_sha)
    lock_path=ROOT/bound['input_lock']['path'];lock=strict_json(verify_file(lock_path,bound['input_lock']))
    require(shutil.disk_usage(ROOT).free>=536870912,'EVIDENCE_DISK_RESERVE')
    run_id='a1v2-'+uuid.uuid4().hex;home=ROOT/'runtime/offline-a1/0.2.0-rc2';ledger=home/'admission-intent.json'
    save_new(ledger,{'schema':'offline-a1-admission/v2','run_id':run_id,'binding_sha256':binding_sha,'created_at_epoch':time.time(),
        'parent_D47_final_accepted':False,'new_explicit_user_execution_authorization_required':True,'automatic_retries':0})
    d=home/'acceptance'/run_id;d.mkdir(parents=True,exist_ok=False)
    cli=None;cid=None;create_intent=False;released=False;exit_seen=False;error=None;run=None;records=[];packet=[]
    profile=None;req=None
    try:
        save_new(d/'binding.json',bound);save_new(d/'input-lock.json',lock);save_new(d/'source/lock.json',lock_path.read_bytes())
        for row in lock['staged_code']:save_new(d/'source'/row['name'],verify_file(ROOT/row['path'],row))
        for row in lock['materials']:save_new(d/'source'/row['relative_path'],verify_file(ROOT/row['path'],row))
        for row in lock['source_configs']:save_new(d/'rules'/row['name'],verify_file(ROOT/row['path'],row))
        host_mapping=verify_material_set(lock,d/'source',d/'rules');save_new(d/'host-mapping.json',host_mapping)
        from product_console.security.docker_cli import DockerCommands
        from product_console.security.semgrep_tool import IMAGE,KNOWN_DOCKER_IDS,validate_image
        from product_console.security.semgrep_container import absent
        from . import isolation
        require(IMAGE==lock['engine_image'],'ENGINE_IMAGE_BINDING')
        workspace=digest(str(ROOT.resolve()).casefold().encode())
        profile=isolation.runtime_profile(strict_json((ROOT/bound['profile']['path']).read_bytes()),run_id,binding_sha)
        req={'name':'security-a1-'+run_id,'labels':{'security.workspace':workspace,'security.task':run_id,'security.profile':profile['id'],'security.method':binding_sha}}
        save_new(d/'request.json',req);save_new(d/'runtime-profile.json',profile);cli=DockerCommands(ROOT,d)
        image=validate_image(cli.require(cli.command(['image','inspect',IMAGE]))['out']);save_new(d/'image.json',image)
        for old in lock['prior_container_ids']:require(absent(cli,old),'EARLIER_RESOURCE_UNRESOLVED')
        names=cli.require(cli.command(['container','ls','--all','--no-trunc','--filter','label=security.workspace='+workspace,'--format','{{json .}}']))['out']
        require(not any(strict_json(line).get('Names','').startswith(('security-sast-','security-a1-')) for line in names.splitlines() if line.strip()),'WORKSPACE_ENGINE_NOT_QUIESCENT')
        args=isolation.arguments(req,d,profile,IMAGE);save_new(d/'invocation.json',{'arguments':args});create_intent=True
        cid=cli.require(cli.command(args))['out'].decode('ascii').strip()
        save_new(d/'container-created.json',isolation.inspect(cli,cid,req,d,profile,KNOWN_DOCKER_IDS,IMAGE))
        run=cli.command(['container','start','--attach',cid],timeout=300,stdout_limit=32*1024*1024,stderr_limit=4*1024*1024)
        save_new(d/'stdout.jsonl',run['out']);save_new(d/'stderr.log',run['err'])
        exited=isolation.inspect(cli,cid,req,d,profile,KNOWN_DOCKER_IDS,IMAGE);save_new(d/'container-exited.json',exited)
        exit_seen=exited['State'].get('Running') is False and exited['State'].get('Status') in {'exited','dead'}
        require(exit_seen and run['capture_complete'] and not run['output_truncated'] and run['helper_exit_confirmed'],'OWNER_CAPTURE_OR_EXIT')
        packet=[strict_json(line) for line in run['out'].splitlines() if line.strip()]
        require(packet and packet[0].get('event')=='preflight','PREFLIGHT_MISSING')
        for event in packet:
            context(event,run_id,binding_sha);require(event.get('event') in {'preflight','command','complete','failure'},'UNKNOWN_PROTOCOL_EVENT')
        preflight=packet[0];require(preflight['method_version']=='0.2.0-rc2' and preflight['engine_version']=='1.179.0' and preflight['lock_sha256']==digest(lock_path.read_bytes()),'INNER_PREFLIGHT_IDENTITY')
        require(preflight['mapping']['rule_count']==13 and preflight['mapping']['material_count']==29,'INNER_MAPPING_COUNTS')
        require([len(x['rule_ids']) for x in preflight['schema']]==[3,2,8,6] and all(x['errors']==0 and x['missed']==0 for x in preflight['schema']),'INNER_SCHEMA_IDENTITIES')
        schema_expected=[x for x in lock['materials'] if x['role'] in {'normal','metachecks'}]
        require(all(observed['case_id']==wanted['case_id'] and set(observed['rule_ids'])==set(wanted['rule_ids'])
            for observed,wanted in zip(preflight['schema'],schema_expected)),'INNER_SCHEMA_RULE_SET')
        records=[x for x in packet if x['event']=='command'];verdict.budget(records)
        for i,row in enumerate(records):
            save_new(d/'commands'/str(i+1).zfill(2)/'record.json',row)
            from .common import original
            save_new(d/'commands'/str(i+1).zfill(2)/'stdout.json',original(row,'stdout'))
            save_new(d/'commands'/str(i+1).zfill(2)/'stderr.log',original(row,'stderr'))
        for i,row in enumerate(records):
            try:
                _,_,audit=verdict.frame_record(row)
                save_new(d/'commands'/str(i+1).zfill(2)/'framing.json',audit)
            except Exception as exc:
                save_new(d/'commands'/str(i+1).zfill(2)/'framing-error.json',
                    {'framing_only_not_acceptance':True,'error':type(exc).__name__+':'+str(exc),
                     'stdout_sha256':row.get('stdout_sha256'),'originals_preserved':True})
                raise
        require(not any(x['event']=='failure' for x in packet),'INNER_FAILURE_EVENT')
        require(run['exit_code']==0 and packet[-1].get('event')=='complete' and sum(x['event']=='preflight' for x in packet)==1 and sum(x['event']=='complete' for x in packet)==1,'INNER_INCOMPLETE_OR_FAILED')
        require(packet[-1]['command_count']==17 and packet[-1]['elapsed_seconds']<=240,'INNER_TOTAL_BUDGET')
        verdict.processing(records,lock,run_id,binding_sha)
        require(sum(p.stat().st_size for p in d.rglob('*') if p.is_file())<=201326592,'HOST_EVIDENCE_BUDGET')
    except Exception as exc:
        error=type(exc).__name__+':'+str(exc);save_new(d/'failure.log',traceback.format_exc().encode())
    finally:
        if cli is not None and create_intent:
            try:
                item=isolation.inspect(cli,cid or req['name'],req,d,profile,KNOWN_DOCKER_IDS,IMAGE);cid=item['Id']
                if item['State'].get('Running'):
                    cli.require(cli.command(['container','stop','--time','5',cid],timeout=15));item=isolation.inspect(cli,cid,req,d,profile,KNOWN_DOCKER_IDS,IMAGE)
                exit_seen=item['State'].get('Running') is False and item['State'].get('Status') in {'created','exited','dead'}
                require(exit_seen,'ORIGINAL_RESOURCE_ACTIVE');cli.require(cli.command(['container','rm',cid]));released=absent(cli,cid) and not cli.unknown
            except Exception as exc:error=(error+'; ' if error else '')+type(exc).__name__+':'+str(exc)
        elif not create_intent:released=cli is None or not cli.unknown
        clean={'container_id':cid,'create_intent':create_intent,'original_exit_observed':exit_seen,'removed_and_absent':released,'unknown_helper':False if cli is None else cli.unknown,'evidence_deleted':False}
        save_new(d/'cleanup.json',clean);save_new(d/'management-index.json',{'commands':[] if cli is None else cli.index,'unknown_helper':clean['unknown_helper']})
    result={'schema':'offline-a1-host-result/v2','run_id':run_id,'binding_sha256':binding_sha,'accepted':False,'error':error,
        'records_observed':len(records),'container_attempts':int(create_intent),'released':released,'A2_runs':0,'capacity_actions':0,'platform_start_stop':0,'target_starts':0}
    if error is None:
        try:
            accepted=verdict.final(records,lock,run_id,binding_sha,clean);save_new(d/'final-adjudication.json',accepted);result['accepted']=accepted['accepted']
        except Exception as exc:result['error']=type(exc).__name__+':'+str(exc)
    save_new(d/'result.json',result)
    save_new(d/'evidence-index.json',{'files':[reference(p) for p in sorted(d.rglob('*')) if p.is_file()],'private_local_not_customer_export':True})
    print(encoded(result).decode());return 0 if result['accepted'] else 2

def main():
    p=argparse.ArgumentParser();p.add_argument('--execute',action='store_true');p.add_argument('--confirm-binding-sha256');p.add_argument('--engineering-receipt');a=p.parse_args()
    if not a.execute:print('No execution. Confirm actual D51 binding and fresh engineering52 receipt before A1.');return 0
    require(a.engineering_receipt,'ENGINEERING_RECEIPT_REQUIRED');return execute(a.confirm_binding_sha256,a.engineering_receipt)
if __name__=='__main__':sys.exit(main())
