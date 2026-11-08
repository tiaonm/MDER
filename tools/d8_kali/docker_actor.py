"""Finite owned-container transport for the approved, pinned Kali laboratory.

No credential is accepted in argv/environment and no stdin or raw worker output
is journaled. Failed/uncertain actions retain their ownership journal.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import subprocess
import threading
import time

IMAGE = 'sha256:3c4d812a6efe003770aafbdba65f9c1960ba8234ab23a133934205a70bdcda77'
ENV_KEYS = {'PATH', 'LANG', 'GPG_KEY', 'PYTHON_VERSION', 'PYTHON_SHA256',
            'PYTHONDONTWRITEBYTECODE', 'PYTHONUNBUFFERED', 'D8_INSTANCE_NONCE',
            'D8_VARIANT', 'session_evidence_delivery'}
EVENT_FIELDS = {
    'awaiting_isolation_probe': set(),
    'isolation_observed': {'uid','gid','source_write_denied','source_unchanged','source_sha256',
        'host_sentinel_reachable','docker_socket_path_absent','credential_environment_refs_absent',
        'core_dump_limit_zero','python_version','sqlite_version'},
    'ready': None,
    'collected': {'formal_requests_started','completed'},
    'scan_complete': {'passed','files_scanned'},
    'scanned': {'passed','files_scanned'},
    'failed': {'error_type'},
}


def now():
    return datetime.now(timezone.utc).isoformat()


def need(value, reason):
    if not value:
        raise RuntimeError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, 'duplicate_docker_json_field')
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite_json')))


def absent_container(result, ref):
    """The pinned Docker CLI's observed missing-container response, not any error."""
    try:
        return (result.returncode==1 and _json(result.stdout)==[]
                and result.stderr==('Error response from daemon: No such container: '+ref+'\n').encode('utf-8'))
    except (ValueError,UnicodeError):
        return False


def process(pid):
    need(type(pid) is int and pid > 1, 'invalid_owned_pid')
    root = Path('/proc') / str(pid)
    stat = (root/'stat').read_text()
    start = stat.rsplit(') ', 1)[1].split()[19]
    status = dict(line.split(':',1) for line in (root/'status').read_text().splitlines() if ':' in line)
    cgroups = (root/'cgroup').read_text().splitlines()
    need(len(cgroups)==1 and cgroups[0].startswith('0::/'), 'cgroup_v2_required')
    group = (Path('/sys/fs/cgroup') / cgroups[0][3:].lstrip('/')).resolve()
    need(group.is_relative_to('/sys/fs/cgroup') and group != Path('/sys/fs/cgroup'), 'private_cgroup_required')
    return {'pid':pid, 'start_token':start, 'executable_sha256':sha((root/'exe').read_bytes()),
            'cgroup':str(group), 'namespace':{key:os.readlink(root/'ns'/key) for key in ('net','pid','mnt','cgroup')},
            'uids':[int(x) for x in status['Uid'].split()],
            'gids':[int(x) for x in status['Gid'].split()],
            'no_new_privileges':int(status['NoNewPrivs']), 'seccomp':int(status['Seccomp']),
            'capabilities':{key:status[key].strip() for key in ('CapEff','CapPrm','CapBnd')},
            'command':[(x.decode('utf-8')) for x in (root/'cmdline').read_bytes().split(b'\0') if x]}


def after_process(original):
    path = Path('/proc')/str(original['pid'])
    try:
        current = (path/'stat').read_text().rsplit(') ',1)[1].split()[19]
    except FileNotFoundError:
        current = None
    group = Path(original['cgroup'])
    try:
        populated = int(dict(line.split() for line in (group/'cgroup.events').read_text().splitlines())['populated'])
    except FileNotFoundError:
        populated = None
        need(not group.exists(), 'cgroup_event_unreadable')
    return {'pid':original['pid'], 'start_token':original['start_token'],
            'current_start_token':current, 'original_process_gone':current != original['start_token'],
            'cgroup_absent':not group.exists(), 'cgroup_populated':populated,
            'no_active_cgroup':not group.exists() or populated==0}


class Actor:
    def __init__(self, root, release, role, name, network, nonce,
                 variant='V', delivery='enabled', deadline=None):
        need(os.name=='posix' and os.geteuid()==0, 'approved_kali_manager_required')
        need(role in {'target','collector','probe'} and variant in {'V','N','F','I'}, 'actor_role')
        need(delivery in {'enabled','withheld'}, 'delivery_mode')
        need(re.fullmatch(r'd8-[a-z0-9-]{1,110}', name) is not None, 'owned_name_required')
        need(re.fullmatch(r'[0-9a-f]{32}(?:[0-9a-f]{32})?', nonce) is not None, 'nonce_required')
        self.root=Path(root).resolve(); self.release=Path(release).resolve()
        need(str(self.root).startswith('/srv/quality-platform-d8-') and self.root.is_dir(), 'owned_root_required')
        need(str(self.release).startswith('/srv/quality-platform-d8-') and self.release.is_dir()
             and '/releases/' in str(self.release), 'frozen_source_required')
        self.role=role; self.name=name; self.network=network; self.nonce=nonce
        self.deadline=deadline; self.attempts=[]; self.term_sent=False; self.removed=False
        self.stop_started=False; self.stop_result=None; self._private_cache=None
        self.cid=None; self.proc=None; self.identity=None; self.observation=None
        self.stdout=bytearray(); self.stderr=bytearray(); self.events=queue.Queue(); self.reader_error=None
        self.runfacts=self.root/'runfacts'/role
        self.runfacts.mkdir(parents=True,exist_ok=False); self.runfacts.chmod(0o777)
        self.journal=self.root/(role+'-commands.jsonl')
        self.labels={'d8.nonce':nonce,'d8.role':role,'d8.name':name}
        self.environment={'PYTHONDONTWRITEBYTECODE':'1','PYTHONUNBUFFERED':'1',
                          'D8_INSTANCE_NONCE':nonce,'D8_VARIANT':variant,
                          'session_evidence_delivery':delivery}
        self.mounts=[(str(self.release),'/app',False),(str(self.runfacts),'/runfacts',True)]
        if role in {'target','collector'}:
            source=self.root/'public'/('session' if role=='target' else 'http')
            source.mkdir(parents=True,exist_ok=False); source.chmod(0o777)
            if role!='target' or delivery=='enabled':
                self.mounts.append((str(source),'/session' if role=='target' else '/http',True))
        args=['docker','create','--name',name,'--user','65534:65534','--cap-drop=ALL',
              '--security-opt','no-new-privileges','--read-only','--init','--cpus=1',
              '--memory=256m','--memory-swap=256m','--pids-limit=32','--cgroupns=private',
              '--ulimit','core=0','--tmpfs','/tmp:rw,noexec,nosuid,nodev,size=16m,uid=65534,gid=65534',
              '--log-driver=json-file','--log-opt','max-size=256k','--log-opt','max-file=1',
              '--network',network,'--interactive']
        for key,value in sorted(self.labels.items()):args+=['--label',key+'='+value]
        for key,value in sorted(self.environment.items()):args+=['--env',key+'='+value]
        for source,dest,rw in self.mounts:
            args+=['--mount','type=bind,src='+source+',dst='+dest+('' if rw else ',readonly')]
        args += [IMAGE,'python','-X','utf8','-B','/app/container_worker.py','--role',role]
        raw=self.command(args)
        cid=raw.decode('ascii').strip();need(re.fullmatch(r'[0-9a-f]{64}',cid) is not None,'complete_container_id_required')
        self.cid=cid; self._append({'event':'container_created','cid':cid,'at':now()})
        self._append({'event':'attach_dispatched','cid':cid,'at':now()})
        self.proc=subprocess.Popen(['docker','start','--attach','--interactive',cid],
                                   stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
        self.out_thread=threading.Thread(target=self._read_stdout,daemon=True)
        self.err_thread=threading.Thread(target=self._read_stderr,daemon=True)
        self.out_thread.start(); self.err_thread.start()
        self.event('awaiting_isolation_probe',30)
        inspected=self.inspect();self._assert_spec(inspected)
        self._append({'event':'initial_docker_spec_validated','cid':self.cid,
                      'init_pid':inspected['State']['Pid'],'created':inspected['Created'],
                      'image':inspected['Image'],'at':now()})
        self.observation=self._observe(inspected)
        self._append({'event':'initial_kernel_validated','observation':self.observation,'at':now()})
        worker=self.observation['worker']
        self.identity={'role':role,'resource_ref':'docker:'+cid,'pid':worker['pid'],
                       'start_token':worker['start_token'],'executable_sha256':worker['executable_sha256']}
        ip=inspected['NetworkSettings']['Networks'][network].get('IPAddress','') if network!='none' else ''
        self.binding={'host':ip,'port':8080}

    def _append(self, value):
        raw=(json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode()
        need(not self.journal.exists() or self.journal.stat().st_size+len(raw)<=2*1024*1024,'manager_journal_limit')
        with self.journal.open('ab') as handle:handle.write(raw);handle.flush();os.fsync(handle.fileno())

    def _seconds(self,maximum=10):
        left=maximum if self.deadline is None else min(maximum,self.deadline-time.monotonic())
        need(left>0,'actor_deadline_reached')
        return left

    def command(self,args,check=True):
        # argv contains only frozen CLI switches and public resource identities.
        self._append({'event':'command_intent','argv':args,'at':now()})
        result=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=self._seconds(),check=False)
        need(len(result.stdout)+len(result.stderr)<=2*1024*1024,'docker_output_limit')
        self._append({'event':'command_returned','returncode':result.returncode,
                      'stdout_sha256':sha(result.stdout),'stderr_sha256':sha(result.stderr),'at':now()})
        if check:need(result.returncode==0,'docker_command_failed')
        return result.stdout if check else result

    def inspect(self):
        rows=_json(self.command(['docker','inspect','--type=container',self.cid]))
        need(type(rows) is list and len(rows)==1 and rows[0]['Id']==self.cid,'inspect_identity')
        return rows[0]

    def _assert_spec(self,row):
        h=row['HostConfig'];c=row['Config']
        need(row['Id']==self.cid and row['Name']=='/'+self.name and row['Image']==IMAGE,'container_identity_conflict')
        need(c['User']=='65534:65534' and c['Cmd']==['python','-X','utf8','-B','/app/container_worker.py','--role',self.role], 'worker_command_conflict')
        need(c.get('Entrypoint') in (None,[]) and c.get('Tty') is False and c.get('OpenStdin') is True,'private_stdin_required')
        need(c.get('Labels')==self.labels,'container_labels_conflict')
        env={x.split('=',1)[0]:x.split('=',1)[1] for x in c['Env']}
        need(len(env)==len(c['Env']) and set(env)<=ENV_KEYS and all(env.get(k)==v for k,v in self.environment.items()),'unexpected_container_environment')
        need(h['ReadonlyRootfs'] is True and h['Init'] is True and h['Privileged'] is False,'container_security_flags')
        need(set(h.get('CapDrop') or [])=={'ALL'} and not h.get('CapAdd'),'container_capabilities')
        need(h['Memory']==h['MemorySwap']==268435456 and h['PidsLimit']==32 and h['NanoCpus']==1000000000,'container_budget')
        need(h['CgroupnsMode']=='private' and h.get('PidMode') in ('','private') and h.get('IpcMode')=='private','private_domains_required')
        need(h.get('NetworkMode')==self.network and not h.get('PortBindings') and not c.get('ExposedPorts'),'no_published_ports_required')
        need(set(h.get('SecurityOpt') or [])=={'no-new-privileges'},'security_options')
        need(h.get('Ulimits')==[{'Name':'core','Hard':0,'Soft':0}],'core_dump_profile')
        need(h.get('Tmpfs')=={'/tmp':'rw,noexec,nosuid,nodev,size=16m,uid=65534,gid=65534'},'private_tmpfs_profile')
        need(h.get('LogConfig')=={'Type':'json-file','Config':{'max-size':'256k','max-file':'1'}},'bounded_log_profile')
        binds=[(m['Source'],m['Destination'],m['RW']) for m in row['Mounts'] if m['Type']=='bind']
        need(sorted(binds)==sorted(self.mounts) and len(binds)==len(self.mounts),'complete_bind_mount_conflict')
        need(all(m['Type'] in {'bind','tmpfs'} for m in row['Mounts']),'unexpected_mount_type')
        for mount in (m for m in row['Mounts'] if m['Type']=='bind'):
            need(set(mount)=={'Type','Source','Destination','Mode','RW','Propagation'}
                 and mount['Propagation']=='rprivate'
                 and mount['Mode'] in ({'','rw'} if mount['RW'] else {'','ro'}),'complete_bind_mount_profile')
        need(not h.get('Devices') and not h.get('DeviceRequests') and not h.get('VolumesFrom')
             and not h.get('Links') and not h.get('ExtraHosts') and not h.get('GroupAdd'), 'unexpected_host_attachment')
        need(set(row['NetworkSettings']['Networks'])=={self.network},'unexpected_network')
        if self.observation is not None:
            initial=self.observation['docker']
            need(row['Created']==initial['Created'] and sorted(row['Mounts'],key=lambda m:m['Destination'])==initial['Mounts'],
                 'immutable_container_identity_changed')
            need({key:c[key] for key in initial['Config']}==initial['Config']
                 and {key:h[key] for key in initial['HostConfig']}==initial['HostConfig'], 'immutable_container_spec_changed')

    def _observe(self,row):
        init=process(row['State']['Pid'])
        self._append({'event':'initial_init_identity_observed','identity':init,'at':now()})
        children=[int(x) for x in (Path('/proc')/str(init['pid'])/'task'/str(init['pid'])/'children').read_text().split()]
        need(len(children)==1,'exact_init_worker_pair_required')
        worker=process(children[0]);group=Path(worker['cgroup'])
        members=sorted(int(x) for x in (group/'cgroup.procs').read_text().split())
        limits={name:(group/name).read_text().strip() for name in ('memory.max','memory.swap.max','pids.max','cpu.max')}
        need(members==sorted([init['pid'],worker['pid']]),'untracked_cgroup_member')
        need(init['cgroup']==worker['cgroup'] and init['namespace']==worker['namespace'],'init_worker_domain_conflict')
        for item in (init,worker):
            need(item['uids']==item['gids']==[65534]*4 and item['no_new_privileges']==1 and item['seccomp']==2,'kernel_identity_security')
            need(all(int(x,16)==0 for x in item['capabilities'].values()),'kernel_capabilities_nonzero')
            need(all(item['namespace'][key]!=os.readlink(Path('/proc/self/ns')/key) for key in item['namespace']),'shared_host_namespace')
        need(worker['command']==['python','-X','utf8','-B','/app/container_worker.py','--role',self.role],'kernel_worker_command_conflict')
        quota,period=map(int,limits['cpu.max'].split())
        need(limits['memory.max']=='268435456' and limits['memory.swap.max']=='0' and limits['pids.max']=='32' and quota==period,'kernel_resource_limit_conflict')
        selection={key:row[key] for key in ('Id','Name','Created','Image')}
        selection['Config']={key:row['Config'][key] for key in ('User','Cmd','Entrypoint','Env','Labels','Tty','OpenStdin')}
        selection['HostConfig']={key:row['HostConfig'][key] for key in ('ReadonlyRootfs','Init','Privileged','CapDrop','CapAdd','Memory','MemorySwap','PidsLimit','NanoCpus','CgroupnsMode','PidMode','IpcMode','NetworkMode','PortBindings','SecurityOpt','Ulimits','Tmpfs','LogConfig')}
        selection['Mounts']=sorted(row['Mounts'],key=lambda m:m['Destination'])
        selection['Networks']={key:{k:value.get(k) for k in ('NetworkID','EndpointID','IPAddress','Gateway','MacAddress')} for key,value in row['NetworkSettings']['Networks'].items()}
        return {'docker':selection,'init':init,'worker':worker,'cgroup_members':members,'limits':limits,'observed_at':now()}

    def _read_stdout(self):
        try:
            while True:
                line=self.proc.stdout.readline(65537)
                if not line:return
                need(len(line)<=65536 and line.endswith(b'\n'),'worker_event_limit')
                self.stdout.extend(line);need(len(self.stdout)<=256*1024,'worker_stdout_limit')
                value=_json(line);need(type(value) is dict and value.get('event') in EVENT_FIELDS,'unknown_worker_event')
                fields=EVENT_FIELDS[value['event']]
                if value['event']=='ready':
                    fields=set() if self.role=='probe' else {'instance_nonce','account_seed_sha256','target_source_sha256'} if self.role=='target' else {'instance_nonce'}
                need(set(value)==fields|{'event'},'unknown_worker_event_field')
                self.events.put(value)
        except BaseException as exc:
            self.reader_error=type(exc).__name__;self.events.put({'event':'transport_error'})

    def _read_stderr(self):
        while True:
            raw=self.proc.stderr.read(4096)
            if not raw:return
            self.stderr.extend(raw)
            if len(self.stderr)>256*1024:self.reader_error='stderr_limit';return

    def send(self,value):
        need(type(value) is dict and self.proc and self.proc.poll() is None,'private_channel_unavailable')
        raw=(json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
        need(len(raw)<=16*1024*1024,'private_channel_input_limit')
        view=memoryview(raw)
        while view:
            written=self.proc.stdin.write(view);need(written and written>0,'private_channel_write_failed');view=view[written:]
        self.proc.stdin.flush()

    def event(self,name,seconds=30):
        end=time.monotonic()+self._seconds(seconds)
        while time.monotonic()<end:
            need(self.reader_error is None,'worker_stream_invalid')
            try:value=self.events.get(timeout=min(.2,max(.001,end-time.monotonic())))
            except queue.Empty:
                need(self.proc.poll() is None,'worker_exited_before_event');continue
            need(value['event'] not in {'failed','transport_error'},'worker_failed')
            need(value['event']==name,'unexpected_worker_event_order')
            return value
        raise TimeoutError('worker_event_deadline')

    def private_records(self):
        # Retained only in the manager's memory; caller supplies to the holder.
        if self._private_cache is not None:
            return [dict(record) for record in self._private_cache]
        records=[{'path':self.role+'/stdout','base64':base64.b64encode(self.stdout).decode()},
                 {'path':self.role+'/stderr','base64':base64.b64encode(self.stderr).decode()}]
        if not self.removed:
            logs=self.command(['docker','logs',self.cid],check=False)
            need(logs.returncode==0,'docker_logs_unreadable')
            for label,raw in (('logs_stdout',logs.stdout),('logs_stderr',logs.stderr),('inspect',json.dumps(self.inspect(),sort_keys=True).encode())):
                records.append({'path':self.role+'/'+label,'base64':base64.b64encode(raw).decode()})
        return records

    def stop(self,term=True):
        if self.removed and self.stop_result is not None:
            return self.stop_result
        need(not self.stop_started,'uncertain_stop_cannot_be_retried')
        need(self.identity is not None and not self.removed,'owned_running_identity_required')
        self.stop_started=True
        row=self.inspect();self._assert_spec(row)
        if row['State']['Running']:
            need(row['State']['Pid']==self.observation['init']['pid'],'stop_init_pid_conflict')
            if term:
                for original in (self.observation['init'],self.observation['worker']):
                    current=process(original['pid']);need(current==original,'stop_process_identity_conflict')
                need(not self.term_sent,'single_term_only');self.term_sent=True
                self.attempts.append({'role':self.role,'action':'term','resource_ref':'docker:'+self.cid,'at':now(),'outcome':'unknown'})
                self.command(['docker','kill','--signal=TERM',self.cid])
        end=time.monotonic()+self._seconds(15)
        while row['State']['Running'] or row['State']['Pid']!=0:
            need(time.monotonic()<end,'actual_container_stop_unknown')
            time.sleep(.1);row=self.inspect();self._assert_spec(row)
        self.proc.wait(timeout=self._seconds(5));self.out_thread.join(2);self.err_thread.join(2)
        need(not self.out_thread.is_alive() and not self.err_thread.is_alive() and self.reader_error is None,'worker_capture_not_closed')
        facts=[after_process(x) for x in (self.observation['init'],self.observation['worker'])]
        endpoint=all(not x.get('EndpointID') and not x.get('IPAddress') for x in row['NetworkSettings']['Networks'].values())
        need(all(x['original_process_gone'] and x['no_active_cgroup'] for x in facts) and endpoint,'physical_stop_unknown')
        self.attempts.append({'role':self.role,'action':'observe','resource_ref':'docker:'+self.cid,'at':now(),'outcome':'confirmed'})
        self._private_cache=self.private_records()
        self.command(['docker','rm',self.cid])
        absent=[]
        for ref in (self.cid,self.name):
            probe=self.command(['docker','inspect','--type=container',ref],check=False)
            need(absent_container(probe,ref),'container_removal_unknown');absent.append(ref)
        self.removed=True
        self.attempts.append({'role':self.role,'action':'remove','resource_ref':'docker:'+self.cid,'at':now(),'outcome':'confirmed'})
        stop={'role':self.role,'resource_ref':'docker:'+self.cid,'pid':self.identity['pid'],
              'start_token':self.identity['start_token'],'exited':True,'exit_code':row['State']['ExitCode'],
              'original_process_gone':all(x['original_process_gone'] for x in facts),
              'endpoint_absent':endpoint,'domain_released':all(x['no_active_cgroup'] for x in facts),'resource_removed':True}
        detail={'initial_observation':self.observation,
                'stopped_state':{key:row['State'][key] for key in ('Running','Pid','ExitCode','StartedAt','FinishedAt','OOMKilled','Dead')},
                'kernel_after':facts,'endpoint_absent':endpoint,'removed_id_and_name':absent,'finished_at':now()}
        self.stop_result={'stop':stop,'detail':detail}
        return self.stop_result
