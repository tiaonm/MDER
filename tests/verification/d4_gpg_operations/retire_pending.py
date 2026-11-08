"""Retire only the just-preflighted RC7 gpg-v1 pending pair by one mTLS shutdown each.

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
RUN = None  # No business Run is admitted in this pending phase.
OP = None
SOURCE = '8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
MANAGEMENT = '8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
AUDIT = ROOT/'operator-jobs/normal-rc7-gpg-v1-publish-ready-20261024T113516Z-30f1edd0/result.json'
AUDIT_SHA = 'fec39491b40253369c2915731e8de837211ce94b22e9c7fc66572b643ad544f7'
PREFLIGHT = ROOT/'control-preflight/rc7-gpg-v1/20261024T112956Z-2031bd0c/result.json'
PREFLIGHT_SHA = '5244e4df2ee3df66bd6fd4c270e3a32448c4be40bb2745b889bbe246e8a53b9e'
ENVIRONMENT = ROOT/'environment-preparations/rc7-gpg-v1/20261024T113451Z-6ed7b66c/manifest.json'
ENVIRONMENT_SHA = 'c9ea6276df3a7fc0f72061be4020950efa273f9fd031daf0a81564dbe6769203'
IMAGE = 'sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea'
GLOBAL = ROOT/'service-handles/normal-rc7-gpg-v1-pending-mtls-shutdown.pending.json'
PINS = {
    ROOT/'operator/runtime-rc4/setup_d4_linux.py':'b746dd8789ce9a4b8787889d71d82d6bb58799c704b8417dd9213034a66b083c',
    ROOT/'operator/runtime-rc4/prepare_d4_profile.py':'ea4d757a000b76eccd2c092e63767dd335fe120fa238049052bb8e077dfa188b',
    ROOT/'operator/runtime-rc4/retire_d4_approved_supervisor.py':'3d654e362f25cd996a197394af3e65abfa938ddbf3a8903492b0d3b2f8465d07',
    ROOT/'operator/runtime-rc4/retire_d4_temporary_managers.py':'afbb51e46cd7403801b04965f4e6e2405296edf07c7f9cba6943f8e1f525faa3',
    ROOT/'operator/sigint-followup-v3/followup_d4_temporary_sigint.py':'dc32bbb32632816ea617a2a996eb3e1abcd7300c0f3aea5b0d029c7f667db247',
    ROOT/'operator/sigint-followup-v3/d4_management_quiescence.py':'5aaf2e52becb52e1bd59e089d6458255b5564e3be2c03888cc24d1018f6c6c0f',
}
HELPER_DIRECTORIES = (ROOT/'operator/sigint-followup-v3',ROOT/'operator/runtime-rc4')
SERVICES = tuple({**row,'settings':Path(row['settings']),'events':Path(row['events'])} for row in [{'role': 'control', 'port': 18553, 'process': {'pid': 716560, 'starttime': 4984292}, 'handle': {'created': '2026-10-24T11:29:54.111323758Z', 'id': '2c67bd51ff3c94cf7940f8d3cb8e92e1105c9f84e0d2dbed289c890ce1e8dd72', 'image': 'sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea', 'name': 'quality-d4-6a76cca0b89a-control', 'role': 'control'}, 'settings': '/srv/quality-platform-d4-6a76cca0b89a/control-secrets/rc7-gpg-v1/settings.json', 'settings_sha256': '711c5048660b5d4ff4ff71004da6f40b1328ded3933a22522e66ab9493fc0fa6', 'started_sha256': 'd324b078d17d6dead980b700f1e139537c3cb4d15e02a6aa6caeb8356a3ec176', 'events': '/srv/quality-platform-d4-6a76cca0b89a/operator-jobs/normal-rc7-gpg-v1-start-pending-20261024T112955Z-d7c23efc/setup-events/20261024T112954Z-fa370e45'}, {'role': 'supervisor-inventree', 'port': 18554, 'process': {'pid': 716664, 'starttime': 4984352}, 'handle': {'created': '2026-10-24T11:29:54.579561468Z', 'id': 'ddab70baedf098eb717107a71a13e814feffe32ee8aebaa2d578cf43f0e787d8', 'image': 'sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea', 'name': 'quality-d4-6a76cca0b89a-supervisor-inventree', 'role': 'supervisor-inventree'}, 'settings': '/srv/quality-platform-d4-6a76cca0b89a/supervisor-secrets/rc7-gpg-v1/inventree/settings.json', 'settings_sha256': '2457d0a9f75060039a28302f49844d97f1e197b0390a60320518f6f8a2900bdd', 'started_sha256': 'd6158fee9e3af1b17c1a213d134b692ee305becd09a41121704f66ac885de2ff', 'events': '/srv/quality-platform-d4-6a76cca0b89a/operator-jobs/normal-rc7-gpg-v1-start-pending-20261024T112955Z-d7c23efc/setup-events/20261024T112954Z-74d29561'}])

def require(value, message):
    if not value:raise ValueError(message)

def validate_bindings():
    # Complete fixed public facts must exist before any filesystem/DB/TLS IO.
    digests=(SOURCE,MANAGEMENT,AUDIT_SHA,PREFLIGHT_SHA,ENVIRONMENT_SHA,*PINS.values(),
        *(row[key] for row in SERVICES for key in ('settings_sha256','started_sha256')))
    require(all(type(item) is str and re.fullmatch(r'[0-9a-f]{64}',item) for item in digests),
        'complete frozen public SHA bindings required; no task I/O')
    require(SOURCE==MANAGEMENT and len(SERVICES)==2
        and [(row['role'],row['port']) for row in SERVICES]==[('control',18553),('supervisor-inventree',18554)]
        and all(re.fullmatch(r'[0-9a-f]{64}',row['handle']['id'])
            and row['handle']['image']==IMAGE and row['handle']['role']==row['role']
            and all(type(row['process'][key]) is int and row['process'][key]>0 for key in ('pid','starttime')) for row in SERVICES),
        'exact two complete pending service identities required; no task I/O')


def validate_audit(value):
    require(value.get('phase')=='publish-ready' and value.get('successful') is True
        and value.get('binding')=={'platform_version':'0.4.0rc7','baseline_sha256':SOURCE,'platform_files':46}
        and value.get('cleanup',{}).get('confirmed') is True and value.get('services_started') is False
        and value.get('project_executions')==0 and value.get('metadata',{}).get('original_settings_changed') is False,
        'actual completed ready publication required before pending retirement')
    rows=value['metadata'].get('publication',[])
    require(len(rows)==3 and {row['target'] for row in rows}=={str(ROOT/'control-secrets/rc7-gpg-v1/settings.ready-v1.json'),
        str(ROOT/'supervisor-secrets/rc7-gpg-v1/inventree/settings.ready-v1.json'),str(ROOT/'supervisor-secrets/rc7-gpg-v1/paperless/settings.ready-v1.json')},
        'exact three ready settings publication required')
    return value

def validate_preflight(value, settings_sha):
    require(value.get('schema')=='d4-control-preflight/v1' and value.get('platform_version')=='0.4.0rc7'
        and value.get('execution_baseline_sha256')==SOURCE and value.get('settings_sha256')==settings_sha
        and value.get('control_preflight_passed') is True and value.get('all_listed_checks_executed') is True
        and value.get('fatal_error') is None and len(value.get('checks',[]))==30
        and all(row.get('status')=='passed' for row in value['checks']), 'actual thirty pending preflight checks required')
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
    """Existing quiescence primitives, fixed to the original normal RC7 gpg-v1 DB."""
    def __init__(self, events, q):self.events,self.q=events,q
    def tick(self):require(time.monotonic()<self.deadline,'bounded quiescence observation expired')
    def database(self):
        import psycopg
        from psycopg.rows import dict_row
        credential=self.q.strict_json(self.q.checked(ROOT/'preparation-secrets/rc7-gpg-v1/db-admin.json').read_bytes())
        require(set(credential)=={'host','port','dbname','user','password'} and {k:credential[k] for k in ('host','port','dbname','user')}=={
            'host':'127.0.0.1','port':15442,'dbname':'quality_d4_rc7_gpg_v1','user':'d4_admin'},'exact old RC7 gpg-v1 admin reference required')
        def activity(db):
            db.execute('SELECT pg_stat_clear_snapshot()')
            row=db.execute("""SELECT count(*) FILTER (WHERE state='active') AS active,
                count(*) FILTER (WHERE state IN ('idle in transaction','idle in transaction (aborted)')) AS idle_in_transaction,
                count(*) FILTER (WHERE xact_start IS NOT NULL) AS open_transactions FROM pg_stat_activity
                WHERE datname='quality_d4_rc7_gpg_v1' AND pid<>pg_backend_pid()""").fetchone()
            row|=db.execute("SELECT count(*) AS prepared FROM pg_prepared_xacts WHERE database='quality_d4_rc7_gpg_v1'").fetchone()
            require(all(type(v) is int and v==0 for v in row.values()),'old RC7 gpg-v1 DB has active/open/prepared transactions');return row
        try:
            with psycopg.connect(**credential,connect_timeout=3,row_factory=dict_row) as db:
                db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
                db.execute("SET LOCAL statement_timeout='3000ms'");db.execute("SET LOCAL lock_timeout='1000ms'")
                identity=db.execute("SELECT current_database() AS db,current_user AS role,current_setting('transaction_read_only') AS read_only,current_setting('transaction_isolation') AS isolation,inet_server_port() AS port").fetchone()
                require(identity=={'db':'quality_d4_rc7_gpg_v1','role':'d4_admin','read_only':'on','isolation':'repeatable read','port':15442},'actual read-only DB identity differs')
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
                require(all(type(v) is int and v==0 for v in unsettled.values()),'old RC7 gpg-v1 unresolved responsibility remains')
                empty_tables=('runs','operations','actions','d4_actions','receipts','d4_unknowns','d4_resolutions','observation_index','intakes','d3_progress','d3_cancellations','outbox','target_locks','reservations')
                require(all(facts[name]['count']==0 for name in empty_tables),'pending profile has admitted business activity')
                business=db.execute("SELECT count(*) AS n FROM d2.entities WHERE kind IN ('Run','Task','Attempt','ExecutionOperation','Observation','Artifact')").fetchone()
                require(business=={'n':0},'pending profile business entities exist')
                last=activity(db);self.tick()
                return {'identity':identity,'actual_roles':['d2_control','d4_admin'],'own_backend_excluded':True,
                    'first_activity':first,'last_activity':last,'tables':facts,'public_migration_history':history,'liability':unsettled,'business_runs':0,'business_entities':0}
        finally:credential.clear()
    def filesystem(self):
        scope=self.scope
        roots=[ROOT/'store/rc7-gpg-v1/staging',ROOT/'store/rc7-gpg-v1/evidence',ROOT/'supervisor/rc7-gpg-v1/inventree',
            ROOT/'intake/rc7-gpg-v1'/scope,ROOT/'runs/rc7-gpg-v1/inventree',ROOT/'docker-config/rc7-gpg-v1/inventree']
        files={};total=0
        for root in roots:
            self.q.checked(root,directory=True)
            if root==ROOT/'store/rc7-gpg-v1/staging':require(not any(root.iterdir()),'uncommitted evidence staging remains')
            workspace=root==ROOT/'runs/rc7-gpg-v1/inventree'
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
        self.q.save(self.events/('quiescence-'+name+'.json'),{'schema':'d4-normal-rc7-gpg-v1-quiescence/v1','passed':True,'facts':last,
            'original_workspace_scratch_hashed_without_reinterpreting_as_platform_json':True,'graceful_application_exit_proven':False})
        return last


def execute():
    validate_bindings()
    require(sys.platform=='linux' and sys.dont_write_bytecode,'native Linux -B required')
    require(not GLOBAL.exists() and not GLOBAL.is_symlink(),'prior normal shutdown intent exists; no automatic repeat')
    for path,expected in PINS.items():
        require(path.is_file() and not any(p.is_symlink() for p in (path,*path.parents)) and hashlib.sha256(path.read_bytes()).hexdigest()==expected,'reused helper bytes changed')
    # PINS above authenticate these original helper bytes. The ordinary retire
    # method has no profile-version branch; do not mix a newer setup module
    # with its older transitive imports from another operator directory.
    sys.path[:0]=[str(path) for path in HELPER_DIRECTORIES]
    import d4_management_quiescence as q
    import followup_d4_temporary_sigint as previous
    from retire_d4_approved_supervisor import service_cgroup
    from setup_d4_linux import Operator,save,read,process_identity,require_stopped,absent_owned_inspect,atomic_archive_noreplace
    audit_raw=q.checked(AUDIT).read_bytes();require(hashlib.sha256(audit_raw).hexdigest()==AUDIT_SHA,'after audit original bytes changed')
    audit=validate_audit(q.strict_json(audit_raw))
    release=ROOT/'releases/platform-0.4.0rc7';baseline=ROOT/'baselines/platform-0.4.0rc7.json'
    baseline_raw=q.checked(baseline).read_bytes();require(hashlib.sha256(baseline_raw).hexdigest()==SOURCE,'final RC7 gpg-v1 baseline bytes changed')
    entries=q.strict_json(baseline_raw)['files']
    actual={p.relative_to(release).as_posix():hashlib.sha256(q.checked(p).read_bytes()).hexdigest() for p in q.checked(release,directory=True).rglob('*') if p.is_file()}
    require(len(entries)==46 and actual==entries,'full frozen RC7 gpg-v1 map changed')
    environment_raw=q.checked(ENVIRONMENT).read_bytes();require(hashlib.sha256(environment_raw).hexdigest()==ENVIRONMENT_SHA,'ready environment manifest changed')
    environment=q.strict_json(environment_raw)
    require(environment['platform_binding']=={'execution_platform_version':'0.4.0rc7','execution_baseline_sha256':SOURCE},'ready platform binding differs')
    settings={row['role']:read(q.checked(row['settings'])) for row in SERVICES}
    for row in SERVICES:require(hashlib.sha256(row['settings'].read_bytes()).hexdigest()==row['settings_sha256'],'original ready settings changed')
    preflight_raw=q.checked(PREFLIGHT).read_bytes();require(hashlib.sha256(preflight_raw).hexdigest()==PREFLIGHT_SHA,'preflight raw changed')
    validate_preflight(q.strict_json(preflight_raw),SERVICES[0]['settings_sha256'])
    outputs={entry['path']:entry['sha256'] for entry in environment['outputs']}
    for entry in audit['metadata']['publication']:require(hashlib.sha256(q.checked(entry['target']).read_bytes()).hexdigest()==entry['sha256']==outputs[entry['target']],'ready publication bytes changed')
    control=settings['control'];client=read(q.checked(ROOT/'client-secrets/rc7-gpg-v1/inventree/verifier.json'))
    require(client['url']=='https://127.0.0.1:18553' and client['project_ref']=='inventree' and client['scope_id']==settings['supervisor-inventree']['scope_id'],'original operator profile changed')
    clients={'control':client,'supervisor-inventree':{'url':'https://127.0.0.1:18554',**{k:control[k] for k in ('cert','key','ca')}}}
    for role,caller in clients.items():
        expected=ROOT/'client-secrets/rc7-gpg-v1/inventree' if role=='control' else ROOT/'control-secrets/rc7-gpg-v1'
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
    operator=BoundOperator(args);gate=NormalGate(operator.events,q);gate.scope=client['scope_id'];rows={};baseline=None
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
            started_raw=q.checked(row['events']/(row['role']+'-started.json')).read_bytes()
            require(hashlib.sha256(started_raw).hexdigest()==row['started_sha256'],'original pending started fact changed')
            started=q.strict_json(started_raw);require(started['handle']==row['handle'] and all(started['initial_process'][k]==v for k,v in row['process'].items()),'original pending process identity changed')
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
        save(GLOBAL,{'schema':'d4-normal-rc7-gpg-v1-shutdown-intent/v1','events':str(operator.events),'audit_sha256':AUDIT_SHA,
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
        save(operator.events/'result.json',{'schema':'d4-normal-rc7-gpg-v1-pending-services-retirement/v1','cleanup_confirmed':True,'completed':completed,
            'shutdown_requests':2,'signals_sent':0,'force':False,'audit_sha256':AUDIT_SHA,
            'operator_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'graceful_application_exit_proven':False})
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
