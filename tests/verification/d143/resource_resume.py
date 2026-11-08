"""资源门恢复后的最薄接续；只准原20中尚未派发的四项进入原执行器。"""
import argparse
from copy import deepcopy
from contextlib import contextmanager
import hashlib
import importlib.util
from pathlib import Path
import re
import sys
import time
import uuid
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[3]
for part in ('','src','tests','tests/verification'):
    sys.path.insert(0,str(ROOT/part))
ENTRY={'path':'tests/verification/d143/replay_revision1.py','bytes':5437,
       'sha256':'a9f61bfbf5ba877eaf79ad4dfced2e0fd70070c6abc0a0d4b51510fa3c3c3a03'}
PARENT={'path':'runtime/d143/r2/actual-binding.json','bytes':277042,
        'sha256':'e1de58251322a8528589761f4149b6837468d74acab0280d18d51f1ff3845c5f'}
FAILURE={'path':'runtime/d143/r2/run-20261107-154913-57af8a/result.json','bytes':7617,
         'sha256':'d52ecb759074d12f5b178cbfd123d38e77084315635b8a26c06f1dc3b980e1d7'}
WALLS=[{'path':'runtime/d143/r2/run-20261107-154818-4a28b1/wall-accounting.json','bytes':669,
        'sha256':'49edd28ce89a9b2ed17cba9d083dbcfb03942093c770e76ef66d17694c4d489c'},
       {'path':'runtime/d143/r2/run-20261107-154913-57af8a/wall-accounting.json','bytes':207,
        'sha256':'89b1cbd7735537cf749e7a8a43e7176e92198497525e8c48c405c96940d37661'}]
MODELS_EXECUTION={'path':'runtime/d143/r2/phase-state/'+PARENT['sha256']+'/models/execution.json','bytes':89867,
                  'sha256':'f36f0136b23e8ab92c530788aac7a76f59a9d365119777f8e97fe2baa9f69001'}
PENDING=('js-conditional-branch-retains-bound-source','js-logical-right-source',
         'js-else-and-return-comment','js-return-comment-through-wrapper')


def require(value,code):
    if not value:
        raise ValueError('D143_RESOURCE_RESUME_'+code)


def load_entry(root=ROOT):
    path=Path(root)/ENTRY['path'];raw=path.read_bytes()
    require(len(raw)==ENTRY['bytes'] and hashlib.sha256(raw).hexdigest()==ENTRY['sha256'],'FROZEN_ENTRY_CHANGED')
    spec=importlib.util.spec_from_file_location('_d143_resource_resume_parent',path)
    module=importlib.util.module_from_spec(spec)
    exec(compile(raw,str(path),'exec'),module.__dict__)
    return module


def references(value):
    if type(value) is dict:
        if set(value)=={'path','bytes','sha256'}:
            yield value
        else:
            for child in value.values():
                yield from references(child)
    elif type(value) is list:
        for child in value:
            yield from references(child)


def read_plan(r,home):
    plan=r.document((home/'resource-resume-plan.json').read_bytes())
    require(plan.get('schema')=='d143-resource-resume-plan/1' and plan.get('parent_binding_ref')==PARENT
            and plan.get('prior_failure_ref')==FAILURE and plan.get('prior_wall_refs')==WALLS
            and plan.get('pending_case_ids')==list(PENDING),'PLAN_IDENTITY')
    for identity in references(plan):
        r.read_ref(identity)
    parent=r.document(r.read_ref(PARENT))
    for identity in parent['files']+parent['inputs']:
        r.read_ref(identity)
    original=r.document((r.HOME/'phase-plan.json').read_bytes())
    require(plan['case_isolation_ref']==original['case_isolation_ref']
            and plan['models_scope_ref']==original['scopes']['models'],'ORIGINAL_SCOPE_CHANGED')
    scope=r.document(r.read_ref(plan['models_scope_ref']))
    require(plan['method_ref']==scope['method_ref'],'ORIGINAL_METHOD_CHANGED')
    failure=r.document(r.read_ref(FAILURE))
    require(failure.get('Docker_commands_D142_cumulative')==530 and failure.get('resources_released') is True
            and failure.get('evidence_saved') is True,'PRIOR_FAILURE_FACTS')
    compat=next(row for row in failure['stages'] if row['identity']['phase']=='compatibility')
    require(compat.get('passed') is True and plan['retained_execution_refs']=={
        'compatibility':compat['execution_ref'],'models':MODELS_EXECUTION},'RETAINED_EXECUTION_SET')
    models=r.document(r.read_ref(MODELS_EXECUTION))
    require(models.get('error')=='D142_CASE_RESOURCE_GATE' and models.get('resources_released') is True
            and len(models['projects'])==16 and all(row.get('passed') is True for row in models['projects']),
            'RESOURCE_STOP_NOT_SEMANTIC_RETRY')
    return plan


def extra_wall(r):
    total=0.0
    for identity in WALLS:
        value=r.document(r.read_ref(identity));seconds=value.get('seconds')
        require(type(seconds) in (int,float) and seconds>=0,'WALL_VALUE')
        total+=seconds
    return total


def bounded_memory(sample,minimum,*,clock=time.monotonic,sleep=time.sleep,seconds=60,interval=2):
    """只复采真实对象，最多等60秒；不合成内存值、不降低4GiB，等待计入原墙钟。"""
    value=sample();until=clock()+seconds
    while value.available<minimum:
        remaining=until-clock()
        if remaining<=0:
            break
        sleep(min(interval,remaining));value=sample()
    return value


@contextmanager
def host_sampling(psutil,minimum):
    sample=psutil.virtual_memory
    with patch.object(psutil,'virtual_memory',lambda:bounded_memory(sample,minimum)):
        yield


class NativeGuard:
    """只核调用边界，不替代原gate/监督/ABI/输出验收，也不放宽任何deadline。"""
    def __init__(self,r,plan,execute):
        self.r,self.plan,self.execute,self.seen=r,plan,execute,set()
        isolation=r.document(r.read_ref(plan['case_isolation_ref']))
        self.cases={row['case_id']:row for row in isolation['worlds']['models'] if row['case_id'] in PENDING}
        require(set(self.cases)==set(PENDING),'PENDING_CASES')
        self.install=r.document(r.read_ref(plan['method_ref']))
        require(self.install.get('revision')=='e0015-i3-compat13'
                and self.install.get('rule_pack')=='e-development-mechanisms/0.2.1-rc1','COMPAT13_METHOD')
        retained=r.document(r.read_ref(MODELS_EXECUTION))['projects'][0]
        self.template_request=r.document(r.read_ref(retained['evidence_refs']['request.json']))
        self.template_job=r.document(r.read_ref(retained['evidence_refs']['job/job.json']))
        spec=self.template_request['specification']
        for key in ('composition_path','composition_sha256','rule_pack_sha256','model_pack_sha256','image_id',
                    'docker_sha256','worker_path','adapter_version','rule_pack'):
            require(spec[key]==self.install[key],'TEMPLATE_METHOD_CHANGED')
        require(spec['engine_revision']==self.install['revision'],'TEMPLATE_REVISION')

    def __call__(self,root,directory,composition,request,*args,**kwargs):
        r=self.r;directory=r.ordinary(Path(directory)).resolve()
        require(Path(root).resolve()==r.ROOT.resolve(),'ROOT_BOUNDARY')
        intent=r.document((directory/'launch-intent.json').read_bytes());case=intent.get('case_id')
        require(case in self.cases and case not in self.seen,'ONLY_PENDING_FOUR')
        definition=self.cases[case];project=definition['project']
        scope_path=r.location(definition['scope_ref']['path']);r.read_ref(definition['scope_ref'])
        require(directory.name==project['name'] and directory.parent.name=='projects'
                and directory.parent.parent.parent==scope_path.parent.resolve()
                and re.fullmatch('run-native-models-[0-9a-f]{8}',directory.parent.parent.name),'CASE_DIRECTORY')
        require(Path(composition).resolve()==r.location(self.install['composition_path']).resolve(),'COMPOSITION_BOUNDARY')
        rows=[{key:entry[key] for key in ('path','bytes','sha256','language')}
              for entry in sorted(project['files'],key=lambda row:row['path'])]
        inventory=[{key:row[key] for key in ('path','bytes','sha256')} for row in rows]
        source_sha=hashlib.sha256(r.encoded(inventory)).hexdigest()
        workspace=self.template_request['workspace']
        project_id=str(uuid.uuid5(uuid.NAMESPACE_URL,workspace+':'+project['name']+':'+source_sha))
        snapshot='d134-source-'+source_sha[:32]
        require(type(request.get('id')) is str and re.fullmatch('st-[0-9a-f]{32}',request['id']),'TASK_ID')
        expected=deepcopy(self.template_request)
        expected.update(id=request['id'],snapshot={'id':snapshot,'project_id':project_id},
                        plan_sha256=definition['scope_ref']['sha256'],scope_sha256=definition['scope_ref']['sha256'])
        expected['specification'].update(project_id=project_id,inputs=rows,project_inventory=inventory,
                                         project_source_sha256=source_sha)
        require(r.encoded(request)==r.encoded(expected),'COMPLETE_REQUEST_CHANGED')
        require(intent.get('task_id')==request['id'] and intent.get('scope_sha256')==request['scope_sha256']
                and intent.get('request_ref')==r.ref(directory/'request.json')
                and (directory/'request.json').read_bytes()==r.encoded(request),'LAUNCH_BINDING')
        job=deepcopy(self.template_job)
        job.update(task_id=request['id'],snapshot_id=snapshot,project_id=project_id,files=rows)
        require((directory/'job/job.json').read_bytes()==r.encoded(job),'COMPLETE_JOB_CHANGED')
        for entry in project['files']:
            path=r.ordinary(directory/'job/source'/entry['path']).resolve()
            require(path.is_relative_to((directory/'job/source').resolve())
                    and path.read_bytes()==r.read_ref(entry['source_ref']),'SOURCE_COPY_CHANGED')
        # 标记在实际调用前，失败也不能在同一进程原样再派该case。
        self.seen.add(case)
        return self.execute(root,directory,composition,request,*args,**kwargs)


def runtime(root=ROOT):
    root,parent=Path(root).resolve(),load_entry(root)
    r,a=parent.runtime(root)
    home=root/'runtime/d143/r2/resource-resume1';a.HOME=home
    old_wall,old_run,old_retained=a.wall_spent,a.run,a.strict_retained

    def verify(sha):
        binding=parent.verify_binding(parent.load_entry(root),r,home,sha)
        plan=read_plan(r,home)
        identities=binding['files']+binding['inputs']
        require(r.ref(home/'resource-resume-plan.json') in identities
                and all(identity in identities for identity in references(plan))
                and any(row['path']=='tests/verification/d143/resource_resume.py' for row in binding['files']),
                'RESUME_AUTHORITY_NOT_BOUND')
        return binding

    from product_console.security import native_container
    execute=native_container.execute;guard=[]
    def guarded(*args,**kwargs):
        if not guard:
            guard.append(NativeGuard(r,read_plan(r,home),execute))
        return guard[0](*args,**kwargs)
    def wrapped(call,wait,*args,**kwargs):
        with patch.object(native_container,'execute',guarded):
            if wait:
                import psutil
                with host_sampling(psutil,r.BUDGET['host_minimum_bytes']):
                    return call(*args,**kwargs)
            return call(*args,**kwargs)
    a.verify_binding=verify
    a.wall_spent=lambda current:old_wall(current)+extra_wall(r)
    a.run=lambda *args,**kwargs:wrapped(old_run,True,*args,**kwargs)
    a.strict_retained=lambda *args,**kwargs:wrapped(old_retained,False,*args,**kwargs)
    return r,a


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--binding-sha256',required=True)
    parser.add_argument('--agent',action='store_true');args=parser.parse_args()
    _,a=runtime();return a.run('all',args.binding_sha256)


if __name__=='__main__':
    raise SystemExit(main())
