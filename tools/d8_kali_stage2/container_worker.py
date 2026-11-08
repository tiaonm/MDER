"""Trusted finite worker in one non-root, read-only, isolated D8 container."""
from worker_control import *
from common import disable_core_dumps
import socket
import platform
import resource

HERE=Path(__file__).resolve().parent

def isolation_probe(value):
    if set(value)!={'operation','sentinel_host','sentinel_port'} or value['operation']!='isolation_probe' or value['sentinel_host']!='192.168.199.130' or type(value['sentinel_port']) is not int or not 1<=value['sentinel_port']<=65535:
        raise ValueError('fixed_owned_sentinel_required')
    source=HERE/'container_worker.py';before=hashlib.sha256(source.read_bytes()).hexdigest();denied=False
    try:
        fd=os.open(source,os.O_WRONLY)
    except OSError as exc:
        denied=exc.errno in (13,30)
    else:os.close(fd)
    reachable=False
    try:
        connection=socket.create_connection((value['sentinel_host'],value['sentinel_port']),timeout=1);reachable=True;connection.close()
    except OSError:pass
    absent=not Path('/var/run/docker.sock').exists()
    result={'event':'isolation_observed','uid':os.geteuid(),'gid':os.getegid(),'source_write_denied':denied,
            'source_unchanged':before==hashlib.sha256(source.read_bytes()).hexdigest(),'source_sha256':before,
            'host_sentinel_reachable':reachable,'docker_socket_path_absent':absent,
            'credential_environment_refs_absent':not any(x in os.environ for x in ('D8_SSH_KEY','D8_KNOWN_HOSTS','SSH_AUTH_SOCK')),
            'core_dump_limit_zero':resource.getrlimit(resource.RLIMIT_CORE)==(0,0),
            'python_version':platform.python_version(),'sqlite_version':sqlite3.sqlite_version}
    stdout_event(**result)
    if not (result['uid']==result['gid']==65534 and all(result[k] for k in ('source_write_denied','source_unchanged','docker_socket_path_absent','credential_environment_refs_absent','core_dump_limit_zero')) and not reachable):raise RuntimeError('container_isolation_not_established')

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--role',choices=['target','collector','probe'],required=True);args=parser.parse_args()
    if os.name!='posix' or not disable_core_dumps():raise RuntimeError('linux_profile_required')
    control=Control();stdout_event('awaiting_isolation_probe')
    isolation_probe(control.next());bootstrap=control.next()
    if args.role=='target':
        import importlib.util
        target_name=bootstrap.pop('target_snapshot');source=HERE/'targets'/(target_name+'.py')
        if target_name not in {'v','n','f'}:raise ValueError('fixed_snapshot_required')
        spec=importlib.util.spec_from_file_location('controlled_target',source);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        expected={'state_dir':'/tmp/d8-private','public_dir':'/tmp/d8-withheld-session' if bootstrap.get('audit_delivery')=='withheld' else '/session','runfacts_dir':'/runfacts'}
        if any(bootstrap.get(k)!=v for k,v in expected.items()):raise ValueError('fixed_container_paths_required')
        runtime=module.Runtime(bootstrap);bootstrap.clear();server=module.LabHTTPServer(('0.0.0.0',8080),module.Handler);server.runtime=runtime;server.timeout=.2
        stdout_event('ready',instance_nonce=runtime.nonce,account_seed_sha256=runtime.account_hash,target_source_sha256=hashlib.sha256(source.read_bytes()).hexdigest())
        try:
            while not control.stop.is_set():server.handle_request()
            control.record(runtime.journal)
        finally:server.server_close();runtime.close()
        return 0
    if args.role=='collector':
        import collector as module
        if bootstrap.get('public_dir')!='/http' or bootstrap.get('runfacts_dir')!='/runfacts':raise ValueError('fixed_container_paths_required')
        actor=module.Collector(bootstrap);bootstrap.clear()
        def observe_stop():
            control.stop.wait();module.STOP_REQUESTS.append((0,time.time_ns()))
        threading.Thread(target=observe_stop,daemon=True).start();stdout_event('ready',instance_nonce=actor.nonce)
        try:
            if control.next()!={'operation':'run'}:raise ValueError('operator_run_gate_required')
            actor.collect();command=control.next(180)
            if set(command)!={'operation','files','private_files'} or command['operation']!='scan':raise ValueError('scan_required')
            private=scan_records(command['private_files'],[actor.password,actor.bad_password,*actor.tokens]);write_new(actor.runfacts/'runtime-scan.json',private)
            if not private['passed']:raise RuntimeError('private_runtime_scan_failed')
            actor.scan(command['files']);command.clear()
            if control.next()!={'operation':'finish'}:raise ValueError('operator_finish_required')
            control.latch('stdin_finish');control.record(actor.journal)
        finally:
            if control.reason and control.reason!='stdin_finish':control.record(actor.journal)
            actor.close()
        return 0 if actor.complete and actor.scan_passed else 2
    from secret_probe_contract import validate_canaries
    values=validate_canaries(bootstrap);bootstrap.clear();private=Path('/tmp/probe');private.mkdir(exist_ok=False)
    facts=Path('/runfacts');journal=JsonJournal(facts/'journal.jsonl');db=sqlite3.connect(private/'probe.db')
    db.execute('CREATE TABLE verifier (value TEXT)');db.execute('INSERT INTO verifier VALUES (?)',(hashlib.sha256(values[0].encode()).hexdigest(),));db.commit();db.close();stdout_event('ready')
    try:
        command=control.next(60)
        if set(command)!={'operation','files'} or command['operation']!='scan':raise ValueError('probe_scan_required')
        records=command['files']+file_records(private)+[
            {'path':'memory/argv.json','base64':base64.b64encode(json.dumps(sys.argv).encode()).decode()},
            {'path':'memory/environment.json','base64':base64.b64encode(json.dumps(dict(os.environ)).encode()).decode()}]
        result=scan_records(records,values);write_new(facts/'scan.json',result);command.clear();stdout_event('scanned',passed=result['passed'],files_scanned=result['files_scanned'])
        if control.next()!={'operation':'finish'}:raise ValueError('probe_finish_required')
        control.latch('stdin_finish');control.record(journal);return 0 if result['passed'] else 2
    finally:values.clear();journal.append({'event':'exit_intent','at':utc_now(),'secret_reference_slots_released':not values});journal.close()

if __name__=='__main__':
    try:raise SystemExit(main())
    except SystemExit:raise
    except BaseException as exc:stdout_event('failed',error_type=type(exc).__name__);raise SystemExit(2)
