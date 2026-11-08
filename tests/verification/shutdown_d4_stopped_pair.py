"""One normal mTLS shutdown/retirement of the fixed resolved RC5 manager pair.

Default performs no task I/O. Native host only; no signal, daemon stop, force,
business Run, old-manager operation or automatic retry exists. Actual DB/FS,
PID/cgroup/listener gates precede each non-force native retirement. Failure
retains the pair intent and all original handles/facts; there is no resume mode.
This observes a normal API exit, not implementation of the future B-012 spec.
"""
from __future__ import annotations
import argparse
from datetime import datetime,timezone
import hashlib
import http.client
import json
from pathlib import Path,PurePosixPath
import re
import ssl
import sys
import time
from types import SimpleNamespace

ROOT=Path('/srv/quality-platform-d4-6a76cca0b89a')
PROFILE=ROOT/'management-recovery/stopped-removed-rc5-v1'
START=ROOT/'operator-events/20261023T073238Z-5f3ddb33/management-start-result.json'
START_SHA='d408ec42191409ba057f4f8f70fc247ba5c01ce72f97d5d9e9e9647293f469f3'
AUDIT=ROOT/'stopped-resolution-audits/20261023T073308Z-after-2ac37610/result.json'
AUDIT_SHA='5cc4f38efdbab89b65a662ff5727dd9973ee1bbfc68bb38b034c9c4239bc5e0e'
REPORT=ROOT/'acceptance/stopped-removed-rc5/20261023T073247Z-14959fb5/report-after.json'
REPORT_SHA='708a317b4e0153ee360300aab749974173dd690ec4518deb7151700730f4c76f'
BASELINE='693d28f0584d76791b518d0632a72aadf33074328d8ae955a560140703054b1e'
RUN='a4cb226f-6fd3-4360-aa84-12cfee1edca3'
OP='71417056-0b45-4911-96a0-e35dd8e46a38'
INTENT=ROOT/'service-handles/stopped-rc5-pair.normal-mtls-shutdown.pending.json'
SOURCE_PINS={ROOT/'operator/runtime-rc5/setup_d4_linux.py':'ccad77d564ba9a1b660f21a2657ce70c8225b104cedf155d23c6417524527c3f',
    ROOT/'operator/runtime-rc5/prepare_d4_profile.py':'de493c1b81c25ae05a1ceba9c7fecf64988a2aa2e18a4d7edf168ddfe6e07a70',
    ROOT/'operator/sigint-followup-v3/d4_management_quiescence.py':'5aaf2e52becb52e1bd59e089d6458255b5564e3be2c03888cc24d1018f6c6c0f'}
SUBJECTS={'stopped-rc5-control':{'id':'5f1864a131b789cb190a7f2fde8c6f03ff43d3486f2853bd4709e76a1ac606d9',
    'pid':430433,'starttime':2966232,'port':18557,'inspect_sha256':'ed7bacac5668367479502af5959a0c61f2851dc055498c8692f175c283da1405'},
    'stopped-rc5-proof':{'id':'2f7b086a184465eff4d7ee467f8ac3651b219e9134b32db79aeac503a0a2875c',
    'pid':430327,'starttime':2966184,'port':18558,'inspect_sha256':'dc780061031ef7aa89aeb70b22d1411e17ace285c4595e89c1c4f17495476aff'}}


def require(value,message):
    if not value:raise ValueError(message)


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()


def raw(path,expected=None):
    path=Path(path)
    require(path.is_absolute() and path.is_relative_to(ROOT) and '..' not in path.parts,'fixed owned path required')
    require(not any(part.is_symlink() for part in (path,*path.parents)),'links forbidden')
    info=path.stat();require(path.is_file() and info.st_nlink==1 and info.st_size<=2*1024*1024,'bounded ordinary file required')
    value=path.read_bytes();require(expected is None or sha(value)==expected,'original bytes changed')
    return value


def validate_report(report,expected,proof):
    require(report==expected,'live committed report changed')
    require(report['schema']=='d4-stopped-removed-management-report/v1' and report['proof_kind']=='stopped_removed'
        and report['run_id']==RUN and report['operation_id']==OP and report['responsibility_retained'] is False
        and report['execution_outcome'] in {'error','cancelled'} and report['execution_state']==report['execution_outcome']
        and report['cleanup_state']=='cleaned' and report['observation_id'] is not None
        and all(report[key] is True for key in ('cleanup_confirmed','target_lock_absent','reservations_settled',
            'resolution_signature_verified','original_evidence_verified','management_proof_verified')),
        'authoritative committed closeout required')
    require(report['management_binding']=={'management_platform_version':'0.4.0rc5','management_baseline_sha256':BASELINE}
        and report['source_execution_binding']=={'execution_platform_version':'0.4.0rc4','execution_baseline_sha256':'9bd30e2f7e981ae06c33d2b789362f221705212b99743dfce9f07a5e42b6c390'}
        and sha(canonical(report['resolution_envelope']))==report['resolution_digest']
        and proof['schema']=='d4-stopped-removed-proof/v1' and proof['proof_kind']=='stopped_removed'
        and proof['status']=='resolved' and proof['cleanup']['confirmed'] is True and proof['new_business_actions']==0
        and proof['run_id']==RUN and proof['operation_id']==OP and proof['unknown_digest']==report['unknown_digest']
        and proof['management_baseline_sha256']==BASELINE,'resolution signature/binding differs')


def post_once(client,port,route,payload,timeout=5):
    require(port in {18557,18558} and route in {'/management/report','/shutdown'}
        and (port==18557 or route=='/shutdown'),'only exact normal management request allowed')
    context=ssl.create_default_context(cafile=client['ca']);context.load_cert_chain(client['cert'],client['key'])
    connection=http.client.HTTPSConnection('127.0.0.1',port,context=context,timeout=timeout)
    try:
        connection.request('POST',route,body=canonical(payload),headers={'Content-Type':'application/json'})
        response=connection.getresponse();value=response.read(256*1024+1)
        require(response.status==200 and len(value)<=256*1024,'one mTLS request unconfirmed; no retry')
        return json.loads(value)
    finally:connection.close()


def static_spec(value):
    result={key:value[key] for key in ('Id','Name','Created','Image','Config','HostConfig','Path','Args')}
    result['Mounts']=sorted(value['Mounts'],key=lambda item:canonical(item))
    return result


def allowed_daemon(arguments,subject,remove_allowed=False):
    return arguments in (['inspect',subject['id']],['inspect',subject['name']]) or remove_allowed and arguments==['rm',subject['id']]


def listener(port,proc=Path('/proc/1/net')):
    rows=[]
    for kind in ('tcp','tcp6'):
        text=(proc/kind).read_text(encoding='ascii')
        require(len(text)<=2*1024*1024,'host listener table limit')
        for line in text.splitlines()[1:]:
            fields=line.split();require(len(fields)>=10,'host listener table invalid')
            address,hexport=fields[1].split(':')
            if fields[3]=='0A' and int(hexport,16)==port:rows.append({'kind':kind,'address':address,'inode':fields[9]})
    return {'port':port,'listener_absent':not rows,'listeners':rows}


def group_path(pid,identifier):
    value=Path('/proc',str(pid),'cgroup').read_text(encoding='ascii')
    require(len(value)<=8192,'cgroup membership limit')
    paths=[row[3:] for row in value.splitlines() if row.startswith('0::')]
    require(len(paths)==1 and PurePosixPath(paths[0]).is_absolute() and '..' not in PurePosixPath(paths[0]).parts
        and identifier in PurePosixPath(paths[0]).name,'original cgroup identity differs')
    return Path('/sys/fs/cgroup')/paths[0].lstrip('/')


def group_fact(path,identity):
    require(path.parent.is_dir() and not any(part.is_symlink() for part in (path,*path.parents)),'host cgroup view invalid')
    fact={'path':str(path),'exists':path.exists(),'populated':None,'active_processes':[]}
    if not path.exists():return True,fact
    events=(path/'cgroup.events').read_text(encoding='ascii');require(len(events)<=4096,'cgroup events limit')
    pairs={}
    for row in events.splitlines():
        key,value=row.split();require(key not in pairs and value.isdecimal(),'cgroup events invalid');pairs[key]=int(value)
    fact['populated']=pairs.get('populated');require(type(fact['populated']) is int,'cgroup populated unavailable')
    directories=[path]
    for child in path.rglob('*'):
        require(len(directories)<4096 and not child.is_symlink(),'cgroup hierarchy invalid')
        if child.is_dir():directories.append(child)
    for directory in directories:
        text=(directory/'cgroup.procs').read_text(encoding='ascii');require(len(text)<=32768,'cgroup process limit')
        for token in text.split():
            require(token.isdecimal(),'cgroup PID invalid');current=identity(int(token))
            if current is not None and current['state'] not in {'Z','X','x'}:fact['active_processes'].append(current)
            require(len(fact['active_processes'])<=1024,'cgroup process limit')
    return fact['populated']==0 and not fact['active_processes'],fact


def database_activity(db):
    db.execute('SELECT pg_stat_clear_snapshot()')
    rows=db.execute("SELECT count(*) FILTER (WHERE state='active') AS active, count(*) FILTER (WHERE state IN ('idle in transaction','idle in transaction (aborted)')) AS idle_in_transaction, count(*) FILTER (WHERE xact_start IS NOT NULL) AS open_transactions FROM pg_stat_activity WHERE datname=%s AND pid<>pg_backend_pid()",('quality_d4_rc4',)).fetchone()
    prepared=db.execute('SELECT count(*) AS prepared FROM pg_prepared_xacts WHERE database=%s',('quality_d4_rc4',)).fetchone()
    facts=dict(rows)|{'prepared':prepared['prepared']}
    require(all(type(value) is int and value==0 for value in facts.values()),'original database is not quiescent')
    return facts


def gate_type(base):
    class Gate(base.ManagementQuiescence):
        def __init__(self,events):self.root,self.phase,self.events,self.connector=ROOT,'stopped-rc5-pair',events,None
        def credentials(self):
            value=base.strict_json(raw(ROOT/'preparation-secrets/rc4/db-admin.json'))
            require(set(value)=={'host','port','dbname','user','password'} and {key:value[key] for key in ('host','port','dbname','user')}=={'host':'127.0.0.1','port':15442,'dbname':'quality_d4_rc4','user':'d4_admin'} and type(value['password']) is str and value['password'],'fixed original database admin reference required')
            return value
        def protected_roots(self):
            case=json.loads(raw(PROFILE/'case.json'))
            return [PROFILE/'control-proof',PROFILE/'supervisor-proof',PROFILE/'docker-config',
                Path(case['original_intake_root']),ROOT/'store/rc4/staging',ROOT/'store/rc4/evidence']
        def filesystem(self):
            require(not any((ROOT/'store/rc4/staging').iterdir()),'original evidence staging must be empty')
            return super().filesystem()
        def observe(self,stage,expected=None):
            require(type(stage) is str and re.fullmatch('[a-z][a-z0-9-]{0,99}',stage),'fixed gate stage required')
            self.deadline=time.monotonic()+15
            try:
                first_db,first_files=self.database(),self.filesystem()
                last_db,last_files=self.database(),self.filesystem()
                require(first_db==last_db and first_files==last_files,'quiescence changed during observation')
                current={'database':last_db,'files':last_files}
                require(expected is None or current==expected,'database/files changed since preflight')
                base.save(self.events/('quiescence-'+stage+'.json'),{'schema':'d4-stopped-manager-quiescence/v1',
                    'stage':stage,'observed_at':datetime.now(timezone.utc).isoformat(),'passed':True,'facts':current,
                    'credential_reference':str(ROOT/'preparation-secrets/rc4/db-admin.json'),
                    'graceful_application_exit_proven':False,'point_in_time_only':True})
                return current
            except Exception as exc:
                base.save(self.events/('quiescence-'+stage+'-failed.json'),{'schema':'d4-stopped-manager-quiescence/v1',
                    'stage':stage,'passed':False,'error_type':type(exc).__name__,'responsibility_retained':True})
                raise
        def database(self):
            import psycopg
            from psycopg.rows import dict_row
            self.tick();credential=self.credentials()
            try:
                with psycopg.connect(**credential,connect_timeout=3,row_factory=dict_row) as db:
                    db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
                    db.execute("SET LOCAL statement_timeout='3000ms'");db.execute("SET LOCAL lock_timeout='1000ms'")
                    who=db.execute("SELECT current_database() AS db,current_user AS role,inet_server_port() AS port,current_setting('transaction_read_only') AS read_only").fetchone()
                    require(who=={'db':'quality_d4_rc4','role':'d4_admin','port':15442,'read_only':'on'},'original read-only database identity differs')
                    first=database_activity(db)
                    names=db.execute("SELECT tablename FROM pg_tables WHERE schemaname='d2' ORDER BY tablename").fetchall()
                    require({row['tablename'] for row in names}==set(base.TABLES)|{'schema_migrations'},'original table set differs')
                    facts={}
                    for name in (*base.TABLES,'schema_migrations'):
                        self.tick();facts[name]=base.multiset_digest(row['row_json'] for row in db.execute('SELECT to_jsonb(t)::text AS row_json FROM d2.'+name+' AS t'))
                    history=base.multiset_digest(row['row_json'] for row in db.execute('SELECT to_jsonb(t)::text AS row_json FROM public.d4_migration_history AS t'))
                    last=database_activity(db);self.tick()
                    return {'database':'quality_d4_rc4','tables':facts,'migration_history':history,'before':first,'after':last,'raw_rows_emitted':False}
            finally:credential.clear()
    return Gate


def execute():
    require(sys.platform=='linux' and sys.dont_write_bytecode and not Path('/.dockerenv').exists(),'native designated Linux host with -B required')
    for path,digest in SOURCE_PINS.items():raw(path,digest)
    require(not INTENT.exists() and not INTENT.is_symlink(),'prior pair intent exists; no shutdown retry')
    sys.path[:0]=[str(ROOT/'operator/runtime-rc5'),str(ROOT/'operator/sigint-followup-v3'),str(ROOT/'releases/platform-0.4.0rc5/src')]
    from setup_d4_linux import Operator,save,process_identity,validate_service_identity,atomic_archive_noreplace
    import d4_management_quiescence as base
    from quality_platform.d2_common import verify
    from quality_platform.release import verify_release
    require(verify_release(ROOT/'releases/platform-0.4.0rc5',ROOT/'baselines/platform-0.4.0rc5.json')=={'baseline_sha256':BASELINE,'platform_files_checked':46},'final management release changed')
    start=json.loads(raw(START,START_SHA));audit=json.loads(raw(AUDIT,AUDIT_SHA));expected=json.loads(raw(REPORT,REPORT_SHA))
    require(start['schema']=='d4-stopped-management-start/v1' and {row['role'] for row in start['services']}==set(SUBJECTS)
        and len(audit['checks'])==14 and audit['exit_satisfied'] is True and all(row['status']=='passed' for row in audit['checks']),'original resolved pair/audit required')
    control=json.loads(raw(PROFILE/'control-settings.json'));operator_client=json.loads(raw(PROFILE/'operator-client.json'))
    require(operator_client['url']=='https://127.0.0.1:18557','original operator endpoint differs')
    live=post_once(operator_client,18557,'/management/report',{'run_id':RUN})
    validate_report(live,expected,verify(live['resolution_envelope'],control['receipt_public_key']))
    rows={row['role']:row for row in start['services']};Gate=gate_type(base);results=[]
    baseline=None
    for role in ('stopped-rc5-control','stopped-rc5-proof'):
        row,fixed=rows[role],SUBJECTS[role]
        require(row['handle']['id']==fixed['id'] and row['process']['pid']==fixed['pid'] and row['process']['starttime']==fixed['starttime'] and row['port']==fixed['port'],'fixed original manager changed')
        original_inspect=json.loads(raw(START.parent/(role+'-actual-inspect.json'),fixed['inspect_sha256']))
        class ExactOperator(Operator):
            remove_allowed=False
            def docker(self,arguments,timeout=10,*,allowed_failure=False):
                require(allowed_daemon(arguments,row['handle'],self.remove_allowed),'only exact owned inspect/nonforce rm allowed')
                return super().docker(arguments,timeout=min(timeout,10),allowed_failure=allowed_failure)
        op=ExactOperator(SimpleNamespace(root=str(ROOT),role=role));attempts=[];dispatched=False
        try:
            require(json.loads(raw(op.handle_path(role)))==row['handle'],'original live handle differs')
            first=validate_service_identity(row['handle'],op.inspect(fixed['id']),expected_role=role)
            named=validate_service_identity(row['handle'],op.inspect(row['handle']['name']),expected_role=role)
            require(static_spec(first)==static_spec(named)==static_spec(original_inspect),'original full manager spec differs')
            current=process_identity(fixed['pid'])
            require(first['State']['Running'] is True and first['State']['Pid']==fixed['pid'] and current is not None and current['starttime']==fixed['starttime'] and current['state'] not in {'Z','X','x'},'original manager PID is not active')
            group=group_path(fixed['pid'],fixed['id']);ended,group_before=group_fact(group,process_identity)
            require(not ended and not listener(fixed['port'])['listener_absent'],'original manager cgroup/listener unavailable')
            gate=Gate(op.events);before=gate.observe('preflight',baseline);baseline=before
            save(op.events/'authoritative-report.json',live)
            if not INTENT.exists():save(INTENT,{'schema':'d4-stopped-pair-normal-shutdown-intent/v1','start_sha256':START_SHA,'report_sha256':REPORT_SHA,'run_id':RUN,'operation_id':OP,'subjects':SUBJECTS,'requests_per_role':1,'signals_allowed':False})
            client=operator_client if role=='stopped-rc5-control' else {key:control[key] for key in ('cert','key','ca')}
            save(op.events/'shutdown-dispatch.json',{'role':role,'port':fixed['port'],'path':'/shutdown','body':{},'request_limit':1,'handle':row['handle'],'original_process':row['process'],'cgroup':str(group),'signals_allowed':False})
            dispatched=True;deadline=time.monotonic()+15
            ack=post_once(client,fixed['port'],'/shutdown',{},timeout=5)
            require(ack=={'ok':True},'one normal shutdown ACK differs; no retry');save(op.events/'shutdown-ack.json',ack)
            while True:
                remaining=deadline-time.monotonic();require(remaining>0,'normal shutdown timeout; no fallback')
                actual=validate_service_identity(row['handle'],op.inspect(fixed['id'],timeout=min(2,remaining)),expected_role=role)
                require(static_spec(actual)==static_spec(original_inspect),'manager spec changed during exit')
                current=process_identity(fixed['pid']);ended,group_now=group_fact(group,process_identity);port=listener(fixed['port'])
                inactive=current is None or current['starttime']!=fixed['starttime'] or current['state'] in {'Z','X','x'}
                state=actual['State'];confirmed=state['Running'] is False and state['Pid']==0 and state['Status']=='exited' and inactive and ended and port['listener_absent']
                attempts.append({'at':datetime.now(timezone.utc).isoformat(),'state':state,'original_process_now':current,'cgroup':group_now,'listener':port,'confirmed':confirmed})
                if confirmed:break
                time.sleep(min(.1,max(0,deadline-time.monotonic())))
            save(op.events/'shutdown-observations.json',{'attempts':attempts,'physical_stop_confirmed':True,'signals_sent':0})
            gate.observe('post-shutdown',baseline)
            named=validate_service_identity(row['handle'],op.inspect(row['handle']['name']),expected_role=role)
            require(static_spec(named)==static_spec(original_inspect) and named['State']['Running'] is False and named['State']['Pid']==0,'original stopped name differs')
            op.remove_allowed=True;op.retire()
            gate.observe('post-retirement',baseline)
            result={'role':role,'events':str(op.events),'shutdown_requests':1,'signals_sent':0,'cleanup_confirmed':True,'handle_archived':True,'graceful_application_exit_proven':False}
            save(op.events/'stopped-manager-shutdown-result.json',result);results.append(result)
        except Exception as exc:
            save(op.events/'stopped-manager-shutdown-unconfirmed.json',{'role':role,'error_type':type(exc).__name__,'attempts':attempts,'shutdown_dispatched':dispatched,'cleanup_confirmed':False,'no_retry_signal_or_force_fallback':True})
            raise
    atomic_archive_noreplace(INTENT,op.events/'pair-shutdown-intent.json')
    result={'schema':'d4-stopped-pair-normal-shutdown/v1','services':results,'cleanup_confirmed':True,'signals_sent':0,'shutdown_requests':2,'old_managers_touched':False,'normal_services_touched':False,'database_mutations':0,'graceful_application_exit_proven':False}
    save(op.events/'pair-shutdown-result.json',result);return result


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--execute',action='store_true');args=parser.parse_args(argv)
    print(json.dumps(execute() if args.execute else {'prepared_only':True,'task_io':0,'shutdown_requests':0,'signals_sent':0,'remove_calls':0},ensure_ascii=False));return 0


if __name__=='__main__':raise SystemExit(main())
