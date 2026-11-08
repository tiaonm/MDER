"""Local owned target/collector/probe; private stdin, closed stdout events."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import queue
import signal
import sqlite3
import sys
import threading
import time
from common import JsonJournal,scan_records,strict_object,stdout_event,utc_now,write_new

class Control:
    def __init__(self):
        self.messages=queue.Queue();self.stop=threading.Event();self.reason=None;self.received=None
        self.reader=threading.Thread(target=self._read,daemon=True);self.reader.start()
        for number in (signal.SIGTERM,signal.SIGINT):signal.signal(number,lambda n,f:self.latch(signal.Signals(n).name))
    def latch(self,reason):
        if not self.stop.is_set():self.reason=reason;self.received=utc_now();self.stop.set()
    def _read(self):
        try:
            pending=bytearray()
            while True:
                raw=os.read(sys.stdin.fileno(),65536)
                if not raw:self.latch('controller_eof');return
                pending.extend(raw)
                if len(pending)>16*1024*1024:raise ValueError('private_input_limit')
                if b'\n' not in pending:continue
                line,remainder=pending.split(b'\n',1)
                if remainder:raise ValueError('pipelined_input_not_allowed')
                value=strict_object(line);pending.clear()
                if value=={'operation':'stop'}:self.latch('stdin_stop')
                self.messages.put(value)
                if value in ({'operation':'stop'},{'operation':'finish'}):return
        except BaseException:self.latch('invalid_controller_input')
    def next(self,seconds=30):
        deadline=time.monotonic()+seconds
        while time.monotonic()<deadline:
            if self.stop.is_set():raise RuntimeError('controller_stop')
            try:return self.messages.get(timeout=min(.2,max(.001,deadline-time.monotonic())))
            except queue.Empty:pass
        raise TimeoutError('private_input_deadline')
    def record(self,journal):
        if self.reason:journal.append({'event':'control_stop_received','mechanism':self.reason,'received_at':self.received,'at':utc_now()})

def file_records(root):
    rows=[]
    for p in sorted(root.rglob('*')):
        if p.is_symlink():raise RuntimeError('linked_runtime_material')
        if p.is_file():rows.append({'path':p.relative_to(root).as_posix(),'base64':base64.b64encode(p.read_bytes()).decode()})
    return rows

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--role',choices=['target','collector','probe'],required=True);parser.add_argument('--run-root',required=True);args=parser.parse_args()
    if os.name!='nt':raise RuntimeError('windows_profile_required')
    root=Path(args.run_root).resolve();control=Control();bootstrap=control.next()
    if args.role=='target':
        import importlib.util
        target_name=bootstrap.pop('target_snapshot')
        if target_name not in {'v','n','f'}:raise ValueError('fixed_target_snapshot_required')
        source=Path(__file__).resolve().parent/'targets'/(target_name+'.py')
        spec=importlib.util.spec_from_file_location('owned_target_snapshot',source)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        Runtime,LabHTTPServer,Handler=module.Runtime,module.LabHTTPServer,module.Handler
        expected={'state_dir':str(root/'private/state'),'public_dir':str(root/'private/session-audit'),'runfacts_dir':str(root/'private/target-facts')}
        if any(bootstrap.get(k)!=v for k,v in expected.items()):raise ValueError('fixed_local_paths_required')
        runtime=Runtime(bootstrap);bootstrap.clear()
        class Server(LabHTTPServer):
            allow_reuse_address=False
            def server_bind(self):
                import socket
                self.socket.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1);super().server_bind()
        server=Server(('127.0.0.1',18768),Handler);server.runtime=runtime;server.timeout=.2
        stdout_event('ready',instance_nonce=runtime.nonce,account_seed_sha256=runtime.account_hash,target_source_sha256=hashlib.sha256(source.read_bytes()).hexdigest())
        try:
            while not control.stop.is_set():server.handle_request()
            control.record(runtime.journal)
        finally:server.server_close();runtime.close()
        return 0
    if args.role=='collector':
        import collector as module
        expected={'binding':{'host':'127.0.0.1','port':18768},'public_dir':str(root/'case/original/http'),'runfacts_dir':str(root/'private/collector-facts')}
        if any(bootstrap.get(k)!=v for k,v in expected.items()):raise ValueError('fixed_local_paths_required')
        actor=module.Collector(bootstrap,local_profile=True);bootstrap.clear()
        # Thread only latches cancellation; SQLite and persistent writes remain on the main thread.
        def observe_stop():
            control.stop.wait();module.STOP_REQUESTS.append((0,time.time_ns()))
        threading.Thread(target=observe_stop,daemon=True).start()
        stdout_event('ready',instance_nonce=actor.nonce)
        try:
            if control.next()!={'operation':'run'}:raise ValueError('operator_run_gate_required')
            actor.collect();command=control.next(180)
            if set(command)!={'operation','files','private_files'} or command['operation']!='scan':raise ValueError('scan_required')
            # Scan private runtime/argv/environment in memory too; never persist their content.
            private=scan_records(command['private_files'],[actor.password,actor.bad_password,*actor.tokens])
            write_new(actor.runfacts/'runtime-scan.json',private)
            if not private['passed']:raise RuntimeError('private_runtime_scan_failed')
            actor.scan(command['files']);command.clear()
            if control.next()!={'operation':'finish'}:raise ValueError('operator_finish_required')
            control.latch('stdin_finish');control.record(actor.journal)
        finally:
            if control.reason and control.reason!='stdin_finish':control.record(actor.journal)
            actor.close()
        return 0 if actor.complete and actor.scan_passed else 2
    # The separate channel probe precedes all target activity and makes no HTTP request.
    from secret_probe_contract import validate_canaries
    values=validate_canaries(bootstrap);bootstrap.clear();private=root/'private/probe';private.mkdir(parents=True,exist_ok=False)
    journal=JsonJournal(private/'journal.jsonl');db=sqlite3.connect(private/'probe.db')
    db.execute('CREATE TABLE verifier (value TEXT)');db.execute('INSERT INTO verifier VALUES (?)',(hashlib.sha256(values[0].encode()).hexdigest(),));db.commit();db.close()
    stdout_event('ready')
    try:
        command=control.next(60)
        if set(command)!={'operation','files'} or command['operation']!='scan':raise ValueError('probe_scan_required')
        records=command['files']+file_records(private)+[
            {'path':'memory/argv.json','base64':base64.b64encode(json.dumps(sys.argv).encode()).decode()},
            {'path':'memory/environment.json','base64':base64.b64encode(json.dumps(dict(os.environ)).encode()).decode()}]
        result=scan_records(records,values);write_new(private/'scan.json',result);command.clear()
        stdout_event('scanned',passed=result['passed'],files_scanned=result['files_scanned'])
        if control.next()!={'operation':'finish'}:raise ValueError('probe_finish_required')
        control.latch('stdin_finish');control.record(journal)
        return 0 if result['passed'] else 2
    finally:values.clear();journal.append({'event':'exit_intent','at':utc_now(),'secret_reference_slots_released':not values});journal.close()

if __name__=='__main__':
    try:raise SystemExit(main())
    except SystemExit:raise
    except BaseException as exc:stdout_event('failed',error_type=type(exc).__name__);raise SystemExit(2)
