"""Only the explicitly authorized normal regression, running cancel, restart.

No unit suites, new targets, dependency install, image pull or database prepare.
Run --execute only with the current human authorization for these three classes.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import uuid

ROOT=Path(__file__).resolve().parents[1]
PY="ss-b844c3a01af25dd99a4519ab35f753fd"
NODE="ss-6cc7dd5e85b952358c6890e4be87da6f"
OLD_NODE="ss-1d67a7ee6043573ca565a23f91374271"
BASELINES={PY:"st-fd7600ee258b5f1996979fefc7b5ac28",NODE:"st-4bfb193ba5815f249922a552b48327ae"}
TERMINAL={"completed","failed","cancelled","timed_out"}
PROFILE="security-semgrep-linux/v2"
ARTIFACTS={"request.json","invocation.json","source-manifest.json","rulepack-manifest.json",
 "stdout.json","stderr.log","result.json","container-receipt.json","management-index.json",
 "reconciliation.json","process-receipt.json","input-compatibility.json"}


def now(): return datetime.now(timezone.utc).isoformat()
def sha(raw): return hashlib.sha256(raw).hexdigest()
def require(value,code):
    if not value: raise RuntimeError(code)


class Acceptance:
    def __init__(self):
        self.folder=ROOT/"runtime/d26/acceptance"/("environment-rc4-"+uuid.uuid4().hex)
        self.folder.mkdir(parents=True,exist_ok=False)
        self.cookie=self.csrf=None;self.created=[];self.was_running=None;self.lifecycle=None
        self.report={"schema":"d26-environment-authorized-acceptance/v1","started_at":now(),
            "authorization":"用户明确授权仅本次正常回归、运行中取消、重启回读及必要构建启停",
            "cases":{},"created_tasks":self.created,"engineering_suites_executed":False,
            "other_engines_or_targets_executed":False,"image_pull_or_install":False}

    def save(self,name,value):
        path=self.folder/name;path.parent.mkdir(parents=True,exist_ok=True)
        raw=value if isinstance(value,bytes) else json.dumps(value,ensure_ascii=False,sort_keys=True,indent=2).encode('utf-8')
        with path.open('xb') as stream:
            stream.write(raw);stream.flush();os.fsync(stream.fileno())

    def handshake(self,lifecycle):
        identity,self.cookie,self.csrf=lifecycle.handshake()
        return identity

    def api(self,method,suffix,body=None,key=None):
        require(suffix and '..' not in suffix and not suffix.startswith('/'),"API_SUFFIX_SCOPE")
        path='/api/security/v1/'+suffix
        headers={"Accept":"application/json","Cookie":self.cookie};raw=None
        if body is not None:
            raw=json.dumps(body,ensure_ascii=False).encode('utf-8')
            headers.update({"Content-Type":"application/json","Origin":"http://127.0.0.1:18769",
                "X-Console-CSRF":self.csrf,"Idempotency-Key":key or "d26-approved-"+uuid.uuid4().hex})
        client=http.client.HTTPConnection('127.0.0.1',18769,timeout=30)
        try:
            client.request(method,path,body=raw,headers=headers);response=client.getresponse();data=response.read(64*1024*1024+1)
            require(len(data)<=64*1024*1024,"RESPONSE_LIMIT")
            trace={"at":now(),"method":method,"path":path,"status":response.status,"bytes":len(data),"sha256":sha(data)}
            with (self.folder/'api-trace.jsonl').open('ab') as stream:stream.write((json.dumps(trace)+'\n').encode())
            if response.status not in {200,202}:
                self.save('http-failure-'+uuid.uuid4().hex+'.json',data)
                value=json.loads(data).get('error',{})
                raise RuntimeError('API_'+str(response.status)+':'+str(value.get('code'))+':'+str(value.get('message')))
            return data
        finally: client.close()

    def get(self,suffix):
        raw=self.api('GET',suffix);return json.loads(raw),raw

    def post(self,suffix,body,key=None):
        raw=self.api('POST',suffix,body,key);return json.loads(raw),raw

    def original_files(self,ids):
        result={}
        for tid in ids:
            directory=ROOT/'runtime/security/v1/tasks'/tid
            for parent,dirs,files in os.walk(directory,followlinks=False):
                for name in dirs+files:
                    path=Path(parent)/name
                    require(not path.is_symlink() and not(getattr(path.lstat(),'st_file_attributes',0)&0x400),'OLD_LINK_NOT_READ')
                for name in files:
                    path=Path(parent)/name
                    hasher=hashlib.sha256()
                    with path.open('rb') as stream:
                        for block in iter(lambda:stream.read(1024*1024),b''):hasher.update(block)
                    result[path.relative_to(ROOT).as_posix()]={"bytes":path.stat().st_size,"sha256":hasher.hexdigest()}
        return result

    def start(self,sid,label):
        ready,raw=self.get('projects/'+sid+'/semgrep-readiness');self.save(label+'/readiness.json',raw)
        require(ready['ready'] and ready['snapshot_id']==sid and ready['execution_profile']==PROFILE,'SEMGREP_NOT_READY_OR_WRONG_PROFILE')
        key='d26-approved-'+uuid.uuid4().hex
        tid='st-'+uuid.uuid5(uuid.NAMESPACE_URL,self.workspace+':semgrep:'+key).hex
        self.created.append(tid)
        self.save(label+'/request-intent.json',{"task_id":tid,"snapshot_id":sid,"idempotency_key":key})
        state,raw=self.post('tasks',{"schema":"security-run-request/v3","snapshot_id":sid,
            "expected_plan_sha256":ready['expected_plan_sha256'],"expected_image_id":ready['tool']['image_id'],
            "expected_rule_pack_sha256":ready['rule_pack']['sha256'],"engines":["semgrep-ce"],"local_confirmed":True},key)
        self.save(label+'/admission.json',raw);require(state['id']==tid,'TASK_ID_BINDING')
        return state

    def wait(self,tid,label):
        end=time.monotonic()+420
        while time.monotonic()<end:
            state,raw=self.get('tasks/'+tid)
            if state['status'] in TERMINAL:
                self.save(label+'/final-state.json',raw);return state
            require(state['observed_status']!='execution_unknown','RESPONSIBILITY_UNKNOWN:'+tid)
            time.sleep(.2)
        raise RuntimeError('WAIT_WINDOW_EXCEEDED:'+tid)

    def artifacts(self,state,label):
        result={}
        for name,reference in state['artifacts'].items():
            require(name in ARTIFACTS,'ARTIFACT_OUTSIDE_SCOPE')
            raw=self.api('GET','tasks/'+state['id']+'/artifacts/'+name)
            require(len(raw)==reference['bytes'] and sha(raw)==reference['sha256'],'ARTIFACT_CHANGED:'+name)
            self.save(label+'/'+name,raw);result[name]=raw
        return result

    def released(self,state,artifacts):
        require(state['exit_confirmed'] is True and state['cleanup_state']=='released_evidence_retained','RELEASE_NOT_CONFIRMED')
        receipt=json.loads(artifacts['container-receipt.json'])
        require(receipt['task_id']==state['id'] and receipt['request_sha256']==state['request_sha256']
            and receipt['container']==state['container'] and receipt['container_exit_observed'] is True
            and receipt['container_removed'] is True and receipt['helpers_exit_confirmed'] is True
            and receipt['capture_complete'] is True and receipt['exit_confirmed'] is True,'CONTAINER_RELEASE_NOT_BOUND')
        management=json.loads(artifacts['management-index.json'])
        require(not management['unknown_helper'] and all(item['helper_exit_confirmed'] and item['job_active_processes']==0
            and item['capture_complete'] and not item['output_truncated'] and not item['error'] for item in management['commands']),
            'MANAGEMENT_OR_CAPTURE_NOT_ENDED')
        return receipt

    def regression(self,sid,label,baseline):
        state=self.start(sid,label);state=self.wait(state['id'],label)
        artifacts=self.artifacts(state,label+'/artifacts');self.released(state,artifacts)
        require(state['status']=='completed','NORMAL_REGRESSION_FAILED:'+sid)
        result=json.loads(artifacts['result.json']);request=json.loads(artifacts['request.json'])
        invocation=json.loads(artifacts['invocation.json'])
        require(request['platform_version']=='0.17.0rc4' and request['specification']['container_profile']==PROFILE,'EXECUTION_VERSION_BINDING')
        require(invocation['profile']==PROFILE and invocation['environment']['HOME']=='/tmp','HOME_PROFILE_NOT_FIXED')
        require(not any(key.casefold().endswith('_proxy') for key in invocation['environment']),'PROXY_STILL_INJECTED')
        require(request['snapshot']['id']==sid and result['snapshot_id']==sid,'REGRESSION_SOURCE_BINDING')
        require(result['rule_pack_sha256']==baseline['rule_pack_sha256'] and result['engine_version']==baseline['engine_version'],'TOOL_OR_RULES_CHANGED')
        require((result['selected_file_count'],result['scanned_file_count'])==(baseline['selected_file_count'],baseline['scanned_file_count']),'SOURCE_COVERAGE_CHANGED')
        candidates=lambda value:sorted(item['fingerprint'] for item in value['observations'])
        require(candidates(result)==candidates(baseline),'CANDIDATE_IDENTITIES_CHANGED')
        require(result['analysis_state']==baseline['analysis_state'],'ANALYSIS_SCOPE_CHANGED')
        log=artifacts['stderr.log'].decode('utf-8',errors='replace')
        require('could not lock config file /tmp/home/.gitconfig' not in log and
                'Semgrep failed to set the safe.directory Git config' not in log,'HOME_WARNING_REMAINS')
        require(not any(term in log for term in ('HTTP_PROXY is set to an empty value','HTTPS_PROXY is set to an empty value','ALL_PROXY is set to an empty value')),'EMPTY_PROXY_WARNING_REMAINS')
        if sid==NODE:
            require(any(item.get('path')=='app/assets/vendor/jquery.min.js' for item in result['tool_errors']), 'JQUERY_GAP_DISAPPEARED')
        value={"task_id":state['id'],"snapshot_id":sid,"selected_file_count":result['selected_file_count'],
            "scanned_file_count":result['scanned_file_count'],"observation_count":result['observation_count'],
            "analysis_state":result['analysis_state'],"home_and_proxy_warnings_absent":True,
            "same_candidate_identities":True,"exit_and_container_removal_confirmed":True}
        self.save(label+'/comparison.json',value)
        return state,value

    def run(self):
        sys.path.insert(0,str(ROOT))
        from product_console import __version__
        from product_console.__main__ import ConsoleLifecycle
        require(__version__=='0.17.0rc4','RC4_SOURCE_REQUIRED')
        old_ids=sorted(p.name for p in (ROOT/'runtime/security/v1/tasks').iterdir() if p.is_dir() and re.fullmatch(r'st-[0-9a-f]{32}',p.name))
        old_files=self.original_files(old_ids);self.save('old-files-before.json',old_files)
        baselines={sid:json.loads((ROOT/'runtime/security/v1/tasks'/tid/'result.json').read_bytes()) for sid,tid in BASELINES.items()}
        self.save('fixed-regression-baselines.json',baselines)
        owner_path=ROOT/'runtime/d9/http-owner.json'
        owner=json.loads(owner_path.read_bytes()) if owner_path.is_file() else {}
        expected=owner.get('version','0.17.0rc3')
        require(expected in {'0.17.0rc3','0.17.0rc4'},'UNEXPECTED_PLATFORM_VERSION')
        old=ConsoleLifecycle(ROOT,expected_version=expected)
        status=old.status();self.was_running=status['http']['state']=='running';self.save('platform-before.json',status)
        sources={}
        if self.was_running:
            self.save('http-identity-before-upgrade.json',self.handshake(old))
            listing,raw=self.get('tasks');self.save('tasks-before-upgrade.json',raw)
            require(all(s['status'] in TERMINAL and s['cleanup_state']=='released_evidence_retained' for s in listing['items']),'OLD_TASK_RESPONSIBILITY_REMAINS')
            require({s['id'] for s in listing['items']}==set(old_ids),'INITIAL_TASK_SET_INCONSISTENT')
            for sid in (PY,NODE,OLD_NODE):
                _,raw=self.get('projects/'+sid);sources[sid]=raw;self.save('sources-before-upgrade/'+sid+'.json',raw)
        stopped=old.stop();self.save('stop-before-build.json',stopped);require(stopped['ok'] is True,'OLD_PLATFORM_STOP_NOT_CONFIRMED')
        node=Path(os.environ['USERPROFILE'])/'.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe'
        require(node.is_file(),'EXISTING_NODE_REQUIRED_NO_INSTALL')
        build=subprocess.run([str(node),str(ROOT/'frontend/build.mjs')],cwd=ROOT,stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        self.save('build.stdout.log',build.stdout);self.save('build.stderr.log',build.stderr)
        self.save('build.json',{"exit_code":build.returncode,"purpose":"named acceptance prerequisite"})
        require(build.returncode==0,'FRONTEND_BUILD_FAILED')
        lifecycle=self.lifecycle=ConsoleLifecycle(ROOT);self.workspace=lifecycle.workspace
        started=lifecycle.start();self.save('start-before-cases.json',started);require(started['ok'] is True,'PLATFORM_START_UNCONFIRMED')
        identity=self.handshake(lifecycle);self.save('http-identity-before-restart.json',identity)
        for sid in (PY,NODE,OLD_NODE):
            _,raw=self.get('projects/'+sid);self.save('sources-before-cases/'+sid+'.json',raw)
            if sid in sources:require(raw==sources[sid],'SOURCE_OR_PLAN_CHANGED_DURING_UPGRADE')
            else:sources[sid]=raw
        normal=[]
        for sid,label in ((PY,'pygoat-regression'),(NODE,'nodegoat-regression')):
            state,comparison=self.regression(sid,label,baselines[sid]);normal.append(state)
            self.report['cases'].setdefault('normal_regression',{"passed":False,"items":[]})['items'].append(comparison)
        self.report['cases']['normal_regression']['passed']=True
        state=self.start(PY,'running-cancellation');end=time.monotonic()+30
        while state['status']!='running' and time.monotonic()<end:
            require(state['status'] not in TERMINAL,'TASK_ENDED_BEFORE_RUNNING_OBSERVATION')
            time.sleep(.05);state,_=self.get('tasks/'+state['id'])
        require(state['status']=='running','RUNNING_NOT_OBSERVED')
        self.save('running-cancellation/running-observed.json',{"at":now(),"task":state})
        response,raw=self.post('tasks/'+state['id']+'/stop',{"schema":"security-task-control/v1"})
        self.save('running-cancellation/stop-response.json',raw);require(response.get('stop_requested') is True,'STOP_ARRIVED_AFTER_END')
        state=self.wait(state['id'],'running-cancellation');artifacts=self.artifacts(state,'running-cancellation/artifacts')
        receipt=self.released(state,artifacts)
        require(state['status']=='cancelled' and state['cancel_requested'] is True and receipt['stop_reason']=='cancelled','RUNNING_CANCEL_NOT_PROVEN')
        require(state['result'] is None and 'result.json' not in artifacts,'CANCEL_GENERATED_SUCCESS_ANALYSIS')
        self.report['cases']['running_cancellation']={"passed":True,"task_id":state['id'],"running_observed":True,
            "status":"cancelled","exit_and_container_removal_confirmed":True,"fake_result_generated":False}
        listing,raw=self.get('tasks');self.save('restart/tasks-before.json',raw)
        require(all(s['status'] in TERMINAL and s['cleanup_state']=='released_evidence_retained' for s in listing['items']),'RESPONSIBILITY_REMAINS_BEFORE_RESTART')
        before_ids={s['id'] for s in listing['items']}
        require(before_ids==set(old_ids)|set(self.created),'UNEXPECTED_OTHER_TASK_CREATED')
        stable={}
        for tid in sorted(before_ids):
            _,raw=self.get('tasks/'+tid);stable[tid]=raw;self.save('restart/states-before/'+tid+'.json',raw)
        stopped=lifecycle.stop();self.save('restart/stop.json',stopped);require(stopped['ok'] is True,'STOP_NOT_CONFIRMED')
        started=lifecycle.start();self.save('restart/start.json',started);require(started['ok'] is True,'RESTART_NOT_CONFIRMED')
        after_identity=self.handshake(lifecycle);self.save('http-identity-after-restart.json',after_identity)
        require(identity['instance_id']!=after_identity['instance_id'],'RESTART_INSTANCE_UNCHANGED')
        for sid,before in sources.items():
            _,raw=self.get('projects/'+sid);self.save('sources-after-restart/'+sid+'.json',raw)
            require(raw==before,'SOURCE_OR_PLAN_CHANGED_AFTER_RESTART')
        for tid,before in stable.items():
            value,raw=self.get('tasks/'+tid);self.save('restart/states-after/'+tid+'.json',raw)
            require(raw==before,'TASK_STATE_CHANGED_AFTER_RESTART:'+tid)
            self.artifacts(value,'restart/artifacts-after/'+tid)
        listing,raw=self.get('tasks');self.save('restart/tasks-after.json',raw)
        require({s['id'] for s in listing['items']}==before_ids,'RESTART_CREATED_OR_LOST_TASK')
        after_files=self.original_files(old_ids);self.save('old-files-after.json',after_files)
        require(old_files==after_files,'OLD_TASK_FILES_CHANGED')
        self.report['cases']['restart_readback']={"passed":True,"new_http_instance":True,
            "source_and_plan_bytes_unchanged":True,"all_task_states_and_artifacts_unchanged":True,
            "old_task_file_count":len(old_files),"old_task_files_unchanged":True,"auto_rerun":False}
        if not self.was_running:
            value=lifecycle.stop();self.save('restore-initial-stopped-state.json',value);require(value['ok'] is True,'INITIAL_STATE_NOT_RESTORED')
        self.report['final_platform_state']=lifecycle.status()
        self.report.update(all_three_passed=True,platform_version=__version__,profile=PROFILE)

    def failure_cleanup(self):
        observations=[]
        if self.cookie:
            for tid in self.created:
                try:
                    state,_=self.get('tasks/'+tid)
                    if state['status'] not in TERMINAL and state['observed_status']!='execution_unknown':
                        self.post('tasks/'+tid+'/stop',{"schema":"security-task-control/v1"})
                        state=self.wait(tid,'failure-cleanup/'+tid)
                    observations.append({"id":tid,"status":state['status'],"cleanup_state":state['cleanup_state']})
                except Exception as exc:observations.append({"id":tid,"unconfirmed":type(exc).__name__})
        self.report['failure_cleanup']=observations
        if self.lifecycle:
            try:self.report['final_platform_state']=self.lifecycle.status()
            except Exception as exc:self.report['final_platform_state_unconfirmed']=type(exc).__name__


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--execute',action='store_true');args=parser.parse_args()
    if not args.execute:
        print(json.dumps({"executed":False,"scope":["normal regression","running cancellation","restart readback"]}));return 0
    job=Acceptance()
    try:job.run();code=0
    except Exception as exc:
        job.report.update(all_three_passed=False,error=type(exc).__name__+':'+str(exc)[:1000]);job.failure_cleanup();code=1
    job.report['finished_at']=now();job.save('result.json',job.report)
    print(json.dumps({"all_three_passed":job.report.get('all_three_passed',False),"error":job.report.get('error'),
                      "receipt":str(job.folder/'result.json'),"cases":job.report['cases']},ensure_ascii=False))
    return code


if __name__=='__main__':raise SystemExit(main())
