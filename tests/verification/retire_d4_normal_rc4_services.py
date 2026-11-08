"""Retire the two original normal RC4 services through one mTLS shutdown each.

Native host only, inert by default. This does not call Operator.stop, send a
signal, restart a service, repeat a shutdown, force remove, or mutate the DB.
The old stopped temporary Control is outside this exact two-handle profile.
"""
from __future__ import annotations
import argparse
import ctypes
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import sys
import time
from types import SimpleNamespace

ROOT = Path('/srv/quality-platform-d4-6a76cca0b89a')
RUN = 'a4cb226f-6fd3-4360-aa84-12cfee1edca3'
OP = '71417056-0b45-4911-96a0-e35dd8e46a38'
SOURCE = '9bd30e2f7e981ae06c33d2b789362f221705212b99743dfce9f07a5e42b6c390'
MANAGEMENT = '693d28f0584d76791b518d0632a72aadf33074328d8ae955a560140703054b1e'
AUDIT = ROOT/'stopped-resolution-audits/20261023T073308Z-after-2ac37610/result.json'
AUDIT_SHA = '5cc4f38efdbab89b65a662ff5727dd9973ee1bbfc68bb38b034c9c4239bc5e0e'
IMAGE = 'sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea'
GLOBAL = ROOT/'service-handles/normal-rc4-mtls-shutdown.pending.json'
PINS = {
    ROOT/'operator/runtime-rc4/setup_d4_linux.py':'b746dd8789ce9a4b8787889d71d82d6bb58799c704b8417dd9213034a66b083c',
    ROOT/'operator/runtime-rc4/prepare_d4_profile.py':'ea4d757a000b76eccd2c092e63767dd335fe120fa238049052bb8e077dfa188b',
    ROOT/'operator/runtime-rc4/retire_d4_approved_supervisor.py':'3d654e362f25cd996a197394af3e65abfa938ddbf3a8903492b0d3b2f8465d07',
    ROOT/'operator/runtime-rc4/retire_d4_temporary_managers.py':'afbb51e46cd7403801b04965f4e6e2405296edf07c7f9cba6943f8e1f525faa3',
    ROOT/'operator/sigint-followup-v3/followup_d4_temporary_sigint.py':'dc32bbb32632816ea617a2a996eb3e1abcd7300c0f3aea5b0d029c7f667db247',
    ROOT/'operator/sigint-followup-v3/d4_management_quiescence.py':'5aaf2e52becb52e1bd59e089d6458255b5564e3be2c03888cc24d1018f6c6c0f',
}
SERVICES = (
    {'role':'control','port':18553,'process':{'pid':295385,'starttime':2094735},
     'handle':{'id':'f81448e46516580576ec229dd7e0716e06ba54566b552b83024596d1e792d79c',
        'created':'2026-10-23T04:59:22.899146165Z','image':IMAGE,'name':'quality-d4-6a76cca0b89a-control','role':'control'},
     'settings':ROOT/'control-secrets/rc4/settings.ready-v1.json','settings_sha256':'7a05ee031225f094e6b8134b0030911988ae7a1b7343213baf759cdd6f4729df',
     'events':ROOT/'operator-events/20261023T045922Z-ba9918cb'},
    {'role':'supervisor-inventree','port':18554,'process':{'pid':295482,'starttime':2094789},
     'handle':{'id':'a521c022764887c88f69e38601a89213ca0159776042f78d0c70fd5f557011a8',
        'created':'2026-10-23T04:59:23.273993544Z','image':IMAGE,'name':'quality-d4-6a76cca0b89a-supervisor-inventree','role':'supervisor-inventree'},
     'settings':ROOT/'supervisor-secrets/rc4/inventree/settings.ready-v1.json','settings_sha256':'6ab144e3223193b16d7c45f888ad56d8e9a63b55c06a2fb042d7f6dbf08fc76a',
     'events':ROOT/'operator-events/20261023T045923Z-be3cbca0'},
)

def require(value, message):
    if not value:raise ValueError(message)

def validate_audit(value):
    require(value.get('schema')=='d4-stopped-resolution-audit/v1' and value.get('phase')=='after'
        and value.get('run_id')==RUN and value.get('operation_id')==OP
        and value.get('source_execution_platform_version')=='0.4.0rc4' and value.get('source_execution_baseline_sha256')==SOURCE
        and value.get('management_platform_version')=='0.4.0rc5' and value.get('management_baseline_sha256')==MANAGEMENT
        and value.get('exit_satisfied') is True and value.get('fatal_error') is None
        and value.get('summary')=={'passed':14,'failed':0} and len(value.get('checks',[]))==14
        and all(row.get('status')=='passed' for row in value['checks']), 'real closed-core after audit required')
    return value

def native_mount(first, second):
    # Same native mount-ID + renameat2 preflight used by the final temporary
    # Control retirement. st_dev alone does not detect two bind mounts.
    def identity(path):
        matches=[]
        for line in Path('/proc/self/mountinfo').read_text().splitlines():
            cells=line.split();require(len(cells)>=10,'actual mount table required')
            point=cells[4]
            for old,new in [('\\040',' '),('\\011','\t'),('\\012','\n'),('\\134','\\')]:point=point.replace(old,new)
            if path==Path(point) or path.is_relative_to(Path(point)):matches.append((len(Path(point).parts),cells[0],point))
        require(matches,'native mount missing');return max(matches)
    left,right=identity(first),identity(second)
    require(left[1]==right[1] and first.stat().st_dev==second.stat().st_dev and hasattr(ctypes.CDLL(None),'renameat2'),
        'native no-replace archive crosses mounts or is unavailable')
    return {'source_mount_id':left[1],'destination_mount_id':right[1],'native_host':True}

def shutdown_once(client, port, deadline):
    require(type(port) is int and port in {18553,18554} and client['url']=='https://127.0.0.1:'+str(port),'only the two fixed old listeners allowed')
    remaining=deadline-time.monotonic();require(remaining>0,'shutdown deadline expired before request')
    context=ssl.create_default_context(cafile=client['ca']);context.load_cert_chain(client['cert'],client['key'])
    connection=http.client.HTTPSConnection('127.0.0.1',port,context=context,timeout=min(5,remaining))
    try:
        connection.request('POST','/shutdown',body=b'{}',headers={'Content-Type':'application/json'})
        response=connection.getresponse();raw=response.read(256*1024+1)
        require(len(raw)<=256*1024 and response.status==200 and json.loads(raw)=={'ok':True},'shutdown not acknowledged; never repeat')
        return {'http_status':200,'response_sha256':hashlib.sha256(raw).hexdigest(),'ack_only':True}
    finally:connection.close()


class NormalGate:
    """Existing quiescence primitives, fixed to the original normal RC4 DB."""
    def __init__(self, events, q):self.events,self.q=events,q
    def tick(self):require(time.monotonic()<self.deadline,'bounded quiescence observation expired')
    def database(self):
        import psycopg
        from psycopg.rows import dict_row
        credential=self.q.strict_json(self.q.checked(ROOT/'preparation-secrets/rc4/db-admin.json').read_bytes())
        require(set(credential)=={'host','port','dbname','user','password'} and {k:credential[k] for k in ('host','port','dbname','user')}=={
            'host':'127.0.0.1','port':15442,'dbname':'quality_d4_rc4','user':'d4_admin'},'exact old RC4 admin reference required')
        def activity(db):
            db.execute('SELECT pg_stat_clear_snapshot()')
            row=db.execute("""SELECT count(*) FILTER (WHERE state='active') AS active,
                count(*) FILTER (WHERE state IN ('idle in transaction','idle in transaction (aborted)')) AS idle_in_transaction,
                count(*) FILTER (WHERE xact_start IS NOT NULL) AS open_transactions FROM pg_stat_activity
                WHERE datname='quality_d4_rc4' AND pid<>pg_backend_pid()""").fetchone()
            row|=db.execute("SELECT count(*) AS prepared FROM pg_prepared_xacts WHERE database='quality_d4_rc4'").fetchone()
            require(all(type(v) is int and v==0 for v in row.values()),'old RC4 DB has active/open/prepared transactions');return row
        try:
            with psycopg.connect(**credential,connect_timeout=3,row_factory=dict_row) as db:
                db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
                db.execute("SET LOCAL statement_timeout='3000ms'");db.execute("SET LOCAL lock_timeout='1000ms'")
                identity=db.execute("SELECT current_database() AS db,current_user AS role,current_setting('transaction_read_only') AS read_only,current_setting('transaction_isolation') AS isolation,inet_server_port() AS port").fetchone()
                require(identity=={'db':'quality_d4_rc4','role':'d4_admin','read_only':'on','isolation':'repeatable read','port':15442},'actual read-only DB identity differs')
                roles=db.execute("SELECT rolname FROM pg_roles WHERE rolname IN ('d2_control','d4_admin') ORDER BY rolname").fetchall()
                require({r['rolname'] for r in roles}=={'d2_control','d4_admin'},'actual old runtime roles missing')
                first=activity(db)
                names=db.execute("SELECT tablename FROM pg_tables WHERE schemaname='d2'").fetchall()
                require({r['tablename'] for r in names}==set(self.q.TABLES)|{'schema_migrations'},'exact old DB table set differs')
                facts={}
                for name in (*self.q.TABLES,'schema_migrations'):
                    self.tick();facts[name]=self.q.multiset_digest(row['row_json'] for row in db.execute('SELECT to_jsonb(t)::text AS row_json FROM d2.'+name+' AS t'))
                history=self.q.multiset_digest(row['row_json'] for row in db.execute('SELECT to_jsonb(t)::text AS row_json FROM public.d4_migration_history AS t'))
                unsettled=db.execute("""SELECT
                    (SELECT count(*) FROM d2.entities WHERE kind='Run' AND body->>'execution_state' NOT IN ('completed','error','cancelled')) AS nonterminal_runs,
                    (SELECT count(*) FROM d2.target_locks) AS target_locks,
                    (SELECT count(*) FROM d2.reservations WHERE NOT settled) AS unsettled_reservations,
                    (SELECT count(*) FROM d2.d4_unknowns u LEFT JOIN d2.d4_resolutions r USING(operation_id) WHERE r.operation_id IS NULL) AS unresolved_unknowns""").fetchone()
                require(all(type(v) is int and v==0 for v in unsettled.values()),'old RC4 unresolved responsibility remains')
                closed=db.execute("""SELECT count(*) AS n FROM d2.d4_resolutions r JOIN d2.observation_index i USING(run_id)
                    JOIN d2.entities e ON e.kind='Run' AND e.id=r.run_id WHERE r.run_id=%s AND r.operation_id=%s
                    AND e.body->>'execution_state'='cancelled' AND e.body->>'cleanup_state'='cleaned'""",(RUN,OP)).fetchone()
                require(closed=={'n':1},'original case not actually core-closed')
                last=activity(db);self.tick()
                return {'identity':identity,'actual_roles':['d2_control','d4_admin'],'own_backend_excluded':True,
                    'first_activity':first,'last_activity':last,'tables':facts,'public_migration_history':history,'liability':unsettled,'original_case_closed':True}
        finally:credential.clear()
    def filesystem(self):
        scope='c4d4bbf2-3854-475f-b146-a2bef2002e47'
        roots=[ROOT/'store/rc4/staging',ROOT/'store/rc4/evidence',ROOT/'supervisor/rc4/inventree',
            ROOT/'intake/rc4'/scope,ROOT/'runs/rc4/inventree',ROOT/'docker-config/rc4/inventree',
            ROOT/'management-recovery/stopped-removed-rc5-v1/control-proof',ROOT/'management-recovery/stopped-removed-rc5-v1/supervisor-proof']
        files={};total=0
        for root in roots:
            self.q.checked(root,directory=True)
            if root==ROOT/'store/rc4/staging':require(not any(root.iterdir()),'uncommitted evidence staging remains')
            workspace=root==ROOT/'runs/rc4/inventree'
            for path in sorted(root.rglob('*')):
                self.tick();self.q.checked(path,directory=path.is_dir());require(len(files)<4096,'write-tree entry limit')
                # Declared per-Run scratch is historical untrusted workspace,
                # not a partial platform JSON commit; retain its exact hash.
                require(workspace or not self.q.TEMP_NAME.search(path.name),'trusted partial/pending write remains')
                relative=path.relative_to(ROOT).as_posix()
                if path.is_dir():files[relative]={'kind':'directory'};continue
                info=path.stat();require(info.st_size<=32*1024*1024,'bounded write-tree file required')
                raw=path.read_bytes();total+=len(raw);require(total<=128*1024*1024 and len(raw)==info.st_size,'write-tree changed or exceeded bound')
                if not workspace and path.suffix.lower()=='.json':self.q.strict_json(raw)
                files[relative]={'kind':'file','size_bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
        return files
    def observe(self, name, expected=None):
        self.deadline=time.monotonic()+15
        first={'database':self.database(),'files':self.filesystem()};last={'database':self.database(),'files':self.filesystem()}
        require(first==last and (expected is None or expected==last),'DB/files changed across retirement boundary')
        self.q.save(self.events/('quiescence-'+name+'.json'),{'schema':'d4-normal-rc4-quiescence/v1','passed':True,'facts':last,
            'original_workspace_scratch_hashed_without_reinterpreting_as_platform_json':True,'graceful_application_exit_proven':False})
        return last


def execute():
    require(sys.platform=='linux' and sys.dont_write_bytecode,'native Linux -B required')
    require(not GLOBAL.exists() and not GLOBAL.is_symlink(),'prior normal shutdown intent exists; no automatic repeat')
    for path,expected in PINS.items():
        require(path.is_file() and not any(p.is_symlink() for p in (path,*path.parents)) and hashlib.sha256(path.read_bytes()).hexdigest()==expected,'reused helper bytes changed')
    sys.path[:0]=[str(ROOT/'operator/sigint-followup-v3'),str(ROOT/'operator/runtime-rc4')]
    import d4_management_quiescence as q
    import followup_d4_temporary_sigint as previous
    from retire_d4_approved_supervisor import service_cgroup
    from setup_d4_linux import Operator,save,read,process_identity,require_stopped,absent_owned_inspect,atomic_archive_noreplace
    audit_raw=q.checked(AUDIT).read_bytes();require(hashlib.sha256(audit_raw).hexdigest()==AUDIT_SHA,'after audit original bytes changed')
    audit=validate_audit(q.strict_json(audit_raw))
    settings={row['role']:read(q.checked(row['settings'])) for row in SERVICES}
    for row in SERVICES:require(hashlib.sha256(row['settings'].read_bytes()).hexdigest()==row['settings_sha256'],'original ready settings changed')
    control=settings['control'];client=read(q.checked(ROOT/'client-secrets/rc4/inventree/verifier.json'))
    require(client['url']=='https://127.0.0.1:18553' and client['project_ref']=='inventree' and client['scope_id']=='c4d4bbf2-3854-475f-b146-a2bef2002e47','original operator profile changed')
    clients={'control':client,'supervisor-inventree':{'url':'https://127.0.0.1:18554',**{k:control[k] for k in ('cert','key','ca')}}}
    for role,caller in clients.items():
        expected=ROOT/'client-secrets/rc4/inventree' if role=='control' else ROOT/'control-secrets/rc4'
        for key,name in {'cert':'service.pem','key':'service.key.pem','ca':'ca.pem'}.items():require(Path(caller[key])==expected/name and q.checked(caller[key]).is_file(),'exact old mTLS identity path required')
    args=SimpleNamespace(root=str(ROOT),role='control')
    class BoundOperator(Operator):
        def docker(self,arguments,timeout=10,*,allowed_failure=False):
            row=next(x for x in SERVICES if x['role']==self.args.role)
            require(arguments in (['inspect',row['handle']['id']],['inspect',row['handle']['name']],['rm',row['handle']['id']]),'only exact own inspect/nonforce remove permitted')
            save(self.events/('daemon-intent-'+str(self.sequence+1)+'.json'),{'argv':['/usr/bin/docker','--host','unix:///var/run/docker.sock',*arguments],'dispatches':1})
            result=super().docker(arguments,timeout=min(timeout,10),allowed_failure=allowed_failure)
            if arguments==['rm',row['handle']['id']]:self.removed=True
            if getattr(self,'removed',False) and arguments==['inspect',row['handle']['id']] and allowed_failure:
                absent_owned_inspect(result,row['handle']['id'])
                named=super().docker(['inspect',row['handle']['name']],timeout=10,allowed_failure=True);absent_owned_inspect(named,row['handle']['name'])
                save(self.events/'id-name-absence-before-archive.json',{'id_absent':True,'name_absent':True,'handle':row['handle']})
            return result
    operator=BoundOperator(args);gate=NormalGate(operator.events,q);rows={};baseline=None
    def listener(port):
        matches=[]
        for name in ('tcp','tcp6'):
            with Path('/proc/1/net',name).open(encoding='ascii') as stream:text=stream.read(2*1024*1024+1)
            require(len(text)<=2*1024*1024,'listener table exceeds bound');matches.extend(previous.listener_rows(text,port))
        return {'port':port,'listener_absent':not matches,'matching_listeners':matches}
    try:
        for row in SERVICES:
            args.role=row['role'];handle=operator.handle_path(row['role'])
            q.checked(handle)
            require(read(handle)==row['handle'] and not operator.retirement_path(row['role']).exists() and not operator.retirement_path(row['role']).is_symlink(),'original service handle differs or retirement unresolved')
            original,source=previous.recorded_inspect(row['events'],row)
            live=previous.previous.validate_manager(row,original,operator.inspect(row['handle']['id']),live=True)
            named=previous.previous.validate_manager(row,original,operator.inspect(row['handle']['name']),live=True)
            require(previous.previous.static_spec(live)==previous.previous.static_spec(named) and live['State']==named['State'],'ID/name full original specs differ')
            current=process_identity(row['process']['pid']);require(current and current['starttime']==row['process']['starttime'] and current['state'] not in {'Z','X'},'original service PID differs')
            relative=service_cgroup(Path('/proc',str(current['pid']),'cgroup').read_text(),row['handle']['id']);group=Path('/sys/fs/cgroup')/Path(relative).relative_to('/')
            ended,fact=previous.previous.cgroup_observation(group);require(not ended and not listener(row['port'])['listener_absent'],'original live cgroup/listener missing')
            native_mount(handle.parent,operator.events)
            rows[row['role']]={'original':original,'source':source,'group':group,'handle_raw':handle.read_bytes()}
        baseline=gate.observe('preflight')
        save(GLOBAL,{'schema':'d4-normal-rc4-shutdown-intent/v1','events':str(operator.events),'audit_sha256':AUDIT_SHA,
            'handles':[row['handle'] for row in SERVICES],'method':'mtls_shutdown_only','signals_allowed':False})
        completed=[]
        for row in SERVICES:
            args.role=row['role'];operator.removed=False;record=rows[row['role']]
            gate.observe(row['role']+'-before-shutdown',baseline)
            previous.previous.validate_manager(row,record['original'],operator.inspect(row['handle']['id']),live=True)
            save(operator.events/(row['role']+'-shutdown-dispatch.json'),{'url':clients[row['role']]['url'],'path':'/shutdown','body':{},'requests_allowed':1,'signals_sent':0})
            deadline=time.monotonic()+15;ack=shutdown_once(clients[row['role']],row['port'],deadline);save(operator.events/(row['role']+'-shutdown-ack.json'),ack);attempts=[]
            while True:
                left=deadline-time.monotonic();require(left>0,'normal mTLS shutdown exceeded 15s; no fallback')
                live=previous.previous.validate_manager(row,record['original'],operator.inspect(row['handle']['id'],timeout=min(2,left)),live=False)
                current=process_identity(row['process']['pid']);ended,cgroup=previous.previous.cgroup_observation(record['group']);port=listener(row['port'])
                state=live['State'];confirmed=state['Running'] is False and state['Pid']==0 and state['Status']=='exited' and previous.previous.inactive(current,row['process']) and ended and port['listener_absent']
                attempts.append({'state':state,'original_process_now':current,'cgroup':cgroup,'listener':port,'confirmed':confirmed})
                if confirmed:break
                time.sleep(.1)
            save(operator.events/(row['role']+'-physical-stop.json'),{'attempts':attempts,'confirmed':True,'signals_sent':0,'graceful_application_exit_proven':False})
            gate.observe(row['role']+'-post-shutdown',baseline)
            require_stopped(previous.previous.validate_manager(row,record['original'],operator.inspect(row['handle']['name']),live=False))
            require(operator.handle_path(row['role']).read_bytes()==record['handle_raw'],'original handle changed before retirement')
            native_mount(operator.handle_path(row['role']).parent,operator.events)
            # Existing ordinary retirement performs exact noforce rm, ID/name
            # absence (BoundOperator), then native no-replace handle archive.
            # Its fixed generic filenames are isolated by each role directory.
            base=operator.events;role_events=base/row['role'];role_events.mkdir(mode=0o700);operator.events=role_events
            try:Operator.retire(operator)
            finally:operator.events=base
            require(not operator.handle_path(row['role']).exists() and not operator.retirement_path(row['role']).exists(),'native retirement remains unresolved')
            gate.observe(row['role']+'-retired',baseline);completed.append(row['role'])
        gate.observe('final',baseline)
        save(operator.events/'result.json',{'schema':'d4-normal-rc4-services-retirement/v1','cleanup_confirmed':True,'completed':completed,
            'shutdown_requests':2,'signals_sent':0,'force':False,'audit_sha256':AUDIT_SHA,'graceful_application_exit_proven':False})
        atomic_archive_noreplace(GLOBAL,operator.events/'completed-shutdown-intent.json')
        print(json.dumps({'events':str(operator.events),'cleanup_confirmed':True,'shutdown_requests':2,'signals_sent':0}));return 0
    except Exception as error:
        save(operator.events/'unconfirmed.json',{'error_type':type(error).__name__,'cleanup_confirmed':False,'no_repeat_or_signal_fallback':True})
        print(json.dumps({'events':str(operator.events),'cleanup_confirmed':False,'error_type':type(error).__name__}));raise

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--execute',action='store_true');args=parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({'prepared_only':True,'task_reads':0,'task_writes':0,'shutdown_requests':0,'signals_sent':0}));return 0
    return execute()

if __name__=='__main__':raise SystemExit(main())
