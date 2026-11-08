"""Frozen image-side sequential owner. No action unless explicitly invoked."""
from pathlib import Path
import argparse,base64,os,signal,subprocess,threading,time,traceback,sys,shutil
from common import require,strict_json,verify_file,digest,encoded,VERSION,ENGINE_VERSION
from mapping import verify_material_set
import verdict

def emit(value):
    sys.stdout.buffer.write(encoded(value)+b'\n');sys.stdout.buffer.flush()

def capture(argv,timeout,role,case_id,run_id,binding_sha):
    started=time.monotonic();buffers=[bytearray(),bytearray()];limits=[512*1024,128*1024];truncated=threading.Event()
    # A separate process group is owned within this isolated container. Timeout
    # and capture-limit paths kill/wait the whole group, not just the CLI parent.
    process=subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
    def reader(index,pipe):
        try:
            while True:
                chunk=pipe.read(16384)
                if not chunk:break
                remaining=limits[index]-len(buffers[index]);buffers[index].extend(chunk[:remaining])
                if len(chunk)>remaining:truncated.set()
        finally:pipe.close()
    threads=[threading.Thread(target=reader,args=(i,p),daemon=True) for i,p in enumerate((process.stdout,process.stderr))]
    for t in threads:t.start()
    timed_out=False
    while process.poll() is None:
        if truncated.is_set() or time.monotonic()-started>=timeout:
            timed_out=time.monotonic()-started>=timeout
            try:os.killpg(process.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            break
        time.sleep(.02)
    try:rc=process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid,signal.SIGKILL);rc=process.wait(timeout=5)
    for t in threads:t.join(timeout=5)
    complete=not any(t.is_alive() for t in threads)
    if not complete:
        try:os.killpg(process.pid,signal.SIGKILL)
        except ProcessLookupError:pass
    row={'event':'command','role':role,'case_id':case_id,'run_id':run_id,'binding_sha256':binding_sha,
        'arguments':argv,'exit_code':rc,'seconds':time.monotonic()-started,'timed_out':timed_out,
        'capture_complete':complete,'output_truncated':truncated.is_set(),'direct_pid':process.pid,'process_group':process.pid}
    for key,raw in zip(('stdout','stderr'),buffers):
        data=bytes(raw);row[key+'_base64']=base64.b64encode(data).decode();row[key+'_sha256']=digest(data)
    return row

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--execute',action='store_true');parser.add_argument('--lock',required=True)
    parser.add_argument('--run-id',required=True);parser.add_argument('--binding-sha256',required=True);args=parser.parse_args()
    require(args.execute,'EXPLICIT_IMAGE_EXECUTION_REQUIRED')
    run_id=args.run_id;binding=args.binding_sha256;started=time.monotonic();records=[]
    try:
        lock=strict_json(Path(args.lock).read_bytes());require(lock['method_version']==VERSION,'METHOD_VERSION')
        from semgrep import __VERSION__
        from semgrep.config_resolver import Config
        from semgrep.semgrep_core import SemgrepCore
        require(__VERSION__==ENGINE_VERSION and sys.version_info[:2]==(3,12),'FIXED_ENGINE_RUNTIME')
        for row in lock['staged_code']:verify_file(Path('/src')/row['name'],row)
        for row in lock['source_configs']:verify_file(Path('/rules')/row['name'],row)
        actual_paths=sorted(p.relative_to('/src').as_posix() for p in Path('/src').rglob('*') if p.is_file())
        expected_paths=sorted([x['name'] for x in lock['staged_code']]+[x['relative_path'] for x in lock['materials']]+['lock.json'])
        require(actual_paths==expected_paths,'UNAPPROVED_STAGED_INPUT')
        mapped=verify_material_set(lock,'/src','/rules',backend='ruamel')
        normals=[x for x in lock['materials'] if x['role']=='normal'];meta_row=next(x for x in lock['materials'] if x['role']=='metachecks')
        schema=[]
        for row in normals+[meta_row]:
            c,errors=Config.from_config_list(['/src/'+row['relative_path']],None,force_jsonschema=True)
            ids=[x.id for x in c.get_rules(True)];expected=row['rule_ids']
            require(not errors and c.missed_rule_count==0 and set(ids)==set(expected) and len(ids)==len(expected),'FULL_SCHEMA_RULE_IDENTITY')
            schema.append({'case_id':row['case_id'],'rule_ids':ids,'errors':0,'missed':0})
        merged,errors=Config.from_config_list(['/src/'+x['relative_path'] for x in normals],None,force_jsonschema=True)
        require(not errors and merged.missed_rule_count==0 and len(merged.get_rules(True))==13,'COMBINED_THIRTEEN_RULES')
        core=SemgrepCore.executable_path();require(core==lock['producer_contract']['fixed_core_path'],'CORE_PATH_CHANGED')
        cli=shutil.which('semgrep');require(cli and cli.startswith('/usr/') and not cli.startswith('/src/'),'FIXED_CLI_PATH')
        emit({'event':'preflight','method_version':VERSION,'engine_version':__VERSION__,'run_id':run_id,'binding_sha256':binding,
            'mapping':mapped,'schema':schema,'core_path':core,'CLI_resolved_path':cli,'lock_sha256':digest(Path(args.lock).read_bytes())})
        meta_path='/src/'+meta_row['relative_path']
        for row in normals+[x for x in lock['materials'] if x['role']=='probe']:
            require(time.monotonic()-started<230,'INNER_WALL_BUDGET')
            verdict.budget(records+[{'role':row['role']}])
            argv=[core,'-json','-check_rules',meta_path,'/src/'+row['relative_path'],'-j','1']
            record=capture(argv,min(10,240-(time.monotonic()-started)),row['role'],row['case_id'],run_id,binding)
            records.append(record);emit(record);verdict.budget(records)
            (verdict.normal if row['role']=='normal' else verdict.probe)(record,row)
        require(time.monotonic()-started<230,'INNER_WALL_BUDGET')
        verdict.budget(records+[{'role':'meta'}])
        argv=['semgrep','scan','--oss-only','--strict','--config='+meta_path,'--json','--metrics=off','--disable-version-check',
            '--disable-nosem','--no-git-ignore','--no-rewrite-rule-ids','--x-ignore-semgrepignore-files','--jobs=1']+['/src/'+x for x in lock['meta_scan_targets']]
        record=capture(argv,min(60,240-(time.monotonic()-started)),'meta','meta-scan',run_id,binding)
        records.append(record);emit(record);verdict.processing(records,lock,run_id,binding)
        emit({'event':'complete','run_id':run_id,'binding_sha256':binding,'command_count':len(records),'elapsed_seconds':time.monotonic()-started,
            'inner_processing_complete':True,'not_final_acceptance':True,'CLI_internal_core_process_count':'not inferred'})
        return 0
    except Exception as exc:
        traceback.print_exc(file=sys.stderr)
        emit({'event':'failure','run_id':run_id,'binding_sha256':binding,'commands_observed':len(records),'error':type(exc).__name__+':'+str(exc)})
        return 2

if __name__=='__main__':sys.exit(main())
