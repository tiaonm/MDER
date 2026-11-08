"""Approved final temporary Control: only normal mTLS shutdown, no removal.

Default is zero task I/O. Original proposal section 6 expressly permits this
one normal shutdown. Container, original handle and pending intent are kept.
No signal, remove, archive, normal-service action or DB mutation is available.
"""
from __future__ import annotations
import argparse
from datetime import datetime,timezone
import hashlib,http.client,json
from pathlib import Path
import ssl,sys,time
from types import SimpleNamespace

ROOT=Path('/srv/quality-platform-d4-6a76cca0b89a')
ROLE='recovery-rc4-control'
START=ROOT/'operator-events/20261023T044706Z-recovery-rc4-51999610/management-start-result.json'
START_SHA='b5f528640d165c2642eca1379fde36b8991ea9be696e76e7f2a3524a04402d05'
JOB=ROOT/'operator-jobs/sigint-archive-v5-20261023T051331Z-9338ddd0'
JOB_SHA='d3ea173ca2f57c1dd7d8b9e5dca8db95e792fac5ef8a0fbb193ef426292f28f3'
FINAL=ROOT/'operator-events/20261023T051331Z-sigint-archive-1b572ac8/host-finalization.json'
FINAL_SHA='fe1b8d594ad9d943f04b4ba26fd49597a628b4471035260d68c22c5cfaaa2948'
PENDING=ROOT/'service-handles/recovery-rc4-control.final-mtls-shutdown.pending.json'
SOURCE_PINS={
    ROOT/'operator/runtime-rc4/setup_d4_linux.py':'b746dd8789ce9a4b8787889d71d82d6bb58799c704b8417dd9213034a66b083c',
    ROOT/'operator/runtime-rc4/prepare_d4_profile.py':'ea4d757a000b76eccd2c092e63767dd335fe120fa238049052bb8e077dfa188b',
    ROOT/'operator/runtime-rc4/retire_d4_approved_supervisor.py':'3d654e362f25cd996a197394af3e65abfa938ddbf3a8903492b0d3b2f8465d07',
    ROOT/'operator/runtime-rc4/retire_d4_temporary_managers.py':'afbb51e46cd7403801b04965f4e6e2405296edf07c7f9cba6943f8e1f525faa3',
    ROOT/'operator/sigint-followup-v3/followup_d4_temporary_sigint.py':'dc32bbb32632816ea617a2a996eb3e1abcd7300c0f3aea5b0d029c7f667db247',
    ROOT/'operator/sigint-followup-v3/d4_management_quiescence.py':'5aaf2e52becb52e1bd59e089d6458255b5564e3be2c03888cc24d1018f6c6c0f',
}


def require(value,message):
    if not value:raise ValueError(message)


def raw(path,expected=None):
    path=Path(path)
    require(path.is_absolute() and path.is_relative_to(ROOT) and '..' not in path.parts,'fixed owned path required')
    require(not any(p.is_symlink() for p in (path,*path.parents)),'symlink forbidden')
    info=path.stat();require(path.is_file() and info.st_nlink==1 and info.st_size<=2*1024*1024,'bounded original file required')
    value=path.read_bytes();require(expected is None or hashlib.sha256(value).hexdigest()==expected,'original bytes changed')
    return value


def shutdown_once(client,deadline):
    require(client['url']=='https://127.0.0.1:18555','only the temporary management listener is allowed')
    remaining=deadline-time.monotonic();require(remaining>0,'shutdown budget expired before request')
    context=ssl.create_default_context(cafile=client['ca']);context.load_cert_chain(client['cert'],client['key'])
    connection=http.client.HTTPSConnection('127.0.0.1',18555,context=context,timeout=min(5,remaining))
    try:
        connection.request('POST','/shutdown',body=b'{}',headers={'Content-Type':'application/json'})
        response=connection.getresponse();payload=response.read(256*1024+1)
        require(len(payload)<=256*1024 and response.status==200 and json.loads(payload)=={'ok':True},'one mTLS shutdown was not acknowledged; do not repeat')
        return {'http_status':response.status,'body':{'ok':True},'response_sha256':hashlib.sha256(payload).hexdigest()}
    finally:connection.close()


def execute():
    require(sys.platform=='linux' and sys.dont_write_bytecode,'native Linux -B required')
    for path,expected in SOURCE_PINS.items():raw(path,expected)
    require(not PENDING.exists() and not PENDING.is_symlink(),'prior shutdown intent exists; never repeat')
    sys.path[:0]=[str(ROOT/'operator/sigint-followup-v3'),str(ROOT/'operator/runtime-rc4'),str(ROOT/'releases/platform-0.4.0rc4/src')]
    from setup_d4_linux import Operator,save,read,process_identity,absent_owned_inspect
    import followup_d4_temporary_sigint as prior
    from retire_d4_approved_supervisor import authoritative_report,fixed_management_client,service_cgroup
    from d4_management_quiescence import ManagementQuiescence
    proposal=ROOT/'approvals/temporary-pid1-sigint-v1/approved-proposal.original.md'
    confirmation=ROOT/'approvals/temporary-pid1-sigint-v1/confirmation.json'
    approval=json.loads(raw(confirmation,'6dc22db81651f6843073eba35b1ce03c3ae7cba200d2f75278113f05e1961386'))
    original=raw(proposal,'7636b4caf4a11f70e173a2b984754953b45fb4743caceb49a6b086a2da72c45c')
    require(approval['proposal_original_sha256']==hashlib.sha256(original).hexdigest()
            and '随后 RC4 Control 走正常 mTLS shutdown' in original.decode('utf-8'),'original user-approved section 6 required')
    start=json.loads(raw(START,START_SHA));require(start['revision']=='rc4-v1' and len(start['services'])==2,'exact original management pair required')
    row=next(row for row in start['services'] if row['role']==ROLE)
    require(row['port']==18555 and row['settings']==str(ROOT/'management-recovery/rc4-v1/control-settings.json')
            and row['handle']['role']==ROLE and row['handle']['name']=='quality-d4-6a76cca0b89a-'+ROLE,'only original temporary Control is allowed')
    result=json.loads(raw(JOB/'result.json',JOB_SHA));final=json.loads(raw(FINAL,FINAL_SHA))
    require(result['worker']['exit_code']==0 and result['cleanup']['confirmed'] is True and result['host_finalizer']['exit_code']==0
            and final['cleanup_confirmed'] is True and final['phase']=='rc4-supervisor','v5 Supervisor cleanup not completed')
    reference=json.loads(raw(JOB/'archive-reference.json'))
    require(Path(reference['archive_plan']).parent==FINAL.parent and reference['archive_plan_sha256']==final['archive_plan_sha256'],'v5 finalization binding changed')
    raw(reference['archive_plan'],reference['archive_plan_sha256'])
    for move in final['moves']:
        require(not Path(move['source']).exists() and not Path(move['source']).is_symlink(),'v5 original service handle or intent remains')
        raw(move['destination'],move['sha256'])
    class ReadonlyDaemonOperator(Operator):
        def docker(self,arguments,timeout=10,*,allowed_failure=False):
            require(arguments[0]=='inspect','shutdown-only operator permits no daemon mutation')
            return super().docker(arguments,timeout=min(timeout,10),allowed_failure=allowed_failure)
    args=SimpleNamespace(root=str(ROOT),role=ROLE,management_profile=str(ROOT/'management-recovery/rc4-v1/control-settings.json'),
                         management_client_settings=str(ROOT/'management-recovery/rc4-v1/operator-client.json'))
    operator=ReadonlyDaemonOperator(args);checks=[];attempts=[];dispatched=False
    def check(name,facts):checks.append({'name':name,'satisfied':True,'facts':facts})
    try:
        check('user_confirmed_original_section6_normal_mtls_shutdown',{'confirmation_sha256':hashlib.sha256(raw(confirmation)).hexdigest(),'proposal_sha256':hashlib.sha256(original).hexdigest()})
        check('fixed_original_temporary_control_and_port18555',{'start_sha256':START_SHA,'handle':row['handle'],'process':row['process'],'port':18555})
        check('v5_supervisor_cleanup_and_archives_verified',{'result_sha256':JOB_SHA,'finalization_sha256':FINAL_SHA})
        sup=next(item for item in start['services'] if item['role']=='recovery-rc4-supervisor')
        for identifier in (sup['handle']['id'],sup['handle']['name']):
            absent_owned_inspect(operator.docker(['inspect',identifier],allowed_failure=True),identifier)
        require(prior.previous.inactive(process_identity(sup['process']['pid']),sup['process']) and prior.listener_fact(18556)['listener_absent'],'Supervisor physical cleanup changed')
        check('supervisor_id_name_original_pid_and_listener_absent',{'handle':sup['handle'],'original_process':sup['process']})
        original_inspect,source=prior.recorded_inspect(START.parent,row)
        first=prior.previous.validate_manager(row,original_inspect,operator.inspect(row['handle']['id']),live=True)
        second=prior.previous.validate_manager(row,original_inspect,operator.inspect(row['handle']['name']),live=True)
        require(prior.previous.static_spec(first)==prior.previous.static_spec(second) and first['State']==second['State'],'temporary Control ID/name differ')
        process=process_identity(row['process']['pid'])
        require(process is not None and process['starttime']==row['process']['starttime'] and process['state'] not in {'Z','X'},'original Control PID changed')
        relative=service_cgroup(Path('/proc',str(process['pid']),'cgroup').read_text(),row['handle']['id'])
        group=Path('/sys/fs/cgroup')/Path(relative).relative_to('/')
        ended,before_group=prior.previous.cgroup_observation(group);require(not ended,'original live cgroup missing')
        check('full_original_control_spec_pid_and_cgroup',{'original_inspect_source':source,'original_process':row['process'],'cgroup':str(group),'cgroup_fact':before_group})
        listener=prior.listener_fact(18555);require(not listener['listener_absent'],'original management listener missing')
        check('host_listener_readable_before_shutdown',listener)
        report=authoritative_report(operator)
        check('live_original_run_committed_and_unknown_responsibility_released',{'resolution_digest':report['resolution_digest'],'observation_id':report['observation_id']})
        client=fixed_management_client(read(args.management_client_settings),ROOT)
        gate=ManagementQuiescence(ROOT,'rc4-supervisor',operator.events);baseline=gate.observe('preflight')
        check('old_rc2_database_and_original_files_preflight_quiescent',{'business_tables':22,'d2_schema_metadata':True,'actual_public_migration_history':True,'roles':['d2_control','d4_admin']})
        handle_raw=raw(operator.handle_path(ROLE));require(json.loads(handle_raw)==row['handle'],'original active handle changed')
        save(operator.events/'preflight.json',{'checks':checks,'normal_rc4_services_touched':False,'normal_rc4_database_touched':False,
            'source_sha256':{str(p):s for p,s in SOURCE_PINS.items()},'container_remove_allowed':False,'handle_archive_allowed':False})
        save(PENDING,{'schema':'d4-final-temporary-control-shutdown-only-intent/v1','events':str(operator.events),'handle':row['handle'],
            'original_process':row['process'],'startup_sha256':START_SHA,'method':'normal_mtls_shutdown','requests_allowed':1,
            'signals_allowed':False,'container_remove_allowed':False,'handle_archive_allowed':False})
        save(operator.events/'shutdown-dispatch.json',{'at':datetime.now(timezone.utc).isoformat(),'url':'https://127.0.0.1:18555','path':'/shutdown','body':{},
            'handle':row['handle'],'original_process':row['process'],'cgroup':relative,'requests_allowed':1,'signals_sent':0,'timeout_window_seconds':15})
        dispatched=True;deadline=time.monotonic()+15
        ack=shutdown_once(client,deadline);save(operator.events/'shutdown-ack.json',ack)
        check('one_normal_mtls_shutdown_acknowledged',ack)
        while True:
            remaining=deadline-time.monotonic();require(remaining>0,'normal shutdown exceeded 15 second window; no fallback')
            now=prior.previous.validate_manager(row,original_inspect,operator.inspect(row['handle']['id'],timeout=min(2,remaining)),live=False)
            current=process_identity(row['process']['pid']);ended,group_fact=prior.previous.cgroup_observation(group);listener=prior.listener_fact(18555)
            state=now['State'];stopped=state.get('Running') is False and type(state.get('Pid')) is int and state['Pid']==0 and state.get('Status')=='exited'
            confirmed=stopped and prior.previous.inactive(current,row['process']) and ended and listener['listener_absent']
            attempts.append({'at':datetime.now(timezone.utc).isoformat(),'state':state,'original_process_now':current,'cgroup':group_fact,'listener':listener,'confirmed':confirmed})
            if confirmed:break
            time.sleep(.1)
        save(operator.events/'shutdown-observations.json',{'attempts':attempts,'physical_stop_confirmed':True,'signals_sent':0,'graceful_application_exit_proven':False})
        check('original_pid_and_hierarchical_cgroup_ended',{'original_process_now':current,'cgroup':group_fact})
        check('loopback_18555_listener_absent',listener)
        check('exact_control_exited_and_daemon_pid0',state)
        gate.observe('post-shutdown',baseline)
        check('old_database_original_files_and_partial_write_gate_unchanged',{'same_facts':True,'no_partial_files':True,'no_open_or_prepared_transactions':True})
        by_name=prior.previous.validate_manager(row,original_inspect,operator.inspect(row['handle']['name']),live=False)
        require(by_name['State']['Running'] is False and by_name['State']['Pid']==0 and raw(operator.handle_path(ROLE))==handle_raw,'retained container/handle changed')
        require(PENDING.exists(),'shutdown-only intent must be preserved')
        check('stopped_container_original_handle_and_pending_retained',{'handle':row['handle'],'original_handle_sha256':hashlib.sha256(handle_raw).hexdigest(),'pending':str(PENDING)})
        result={'schema':'d4-final-temporary-control-shutdown-only/v1','handle':row['handle'],'original_process':row['process'],
            'checks':checks,'check_count':len(checks),'stop_confirmed':True,'cleanup_confirmed':False,'management_state':'stopped; container, handle and pending retained',
            'shutdown_requests':1,'signals_sent':0,'remove_calls':0,'container_removed':False,'handle_archived':False,'pending_preserved':True,
            'normal_rc4_services_touched':False,'normal_rc4_database_touched':False,'source_database':'quality_d4_rc2','graceful_application_exit_proven':False}
        save(operator.events/'result.json',result)
        print(json.dumps({'stop_confirmed':True,'cleanup_confirmed':False,'events':str(operator.events),'check_count':len(checks),'signals_sent':0,'remove_calls':0,'pending_preserved':True}));return 0
    except Exception as error:
        save(operator.events/'shutdown-only-unconfirmed.json',{'error_type':type(error).__name__,'error':str(error),
            'checks':checks,'attempts':attempts,'shutdown_dispatched':dispatched,'cleanup_confirmed':False,'no_repeat_or_signal_fallback':True})
        print(json.dumps({'stop_confirmed':False,'events':str(operator.events),'error_type':type(error).__name__,'no_repeat_or_signal_fallback':True}));raise


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--execute',action='store_true');args=parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({'prepared_only':True,'task_reads':0,'task_writes':0,'shutdown_requests':0,'signals_sent':0,'remove_calls':0}));return 0
    return execute()


if __name__=='__main__':raise SystemExit(main())

