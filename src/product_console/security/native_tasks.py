# 原生规则任务的生产适配：复用公共安全任务账本／互斥域，选择规则、准入、实际执行和显式核清分开。
"""Native rule tasks on the same durable task ledger and global admission lock."""
from copy import deepcopy
from pathlib import Path
import json
import threading
import uuid
from psycopg.types.json import Jsonb
from .. import __version__
from ..local_projects import ordinary, save_new, read_json
from ..store import timestamp, StoreError
from . import contracts as c, task_records as records
from .projects import SecurityProjects
from . import native_tool as tool, native_container as container
from .native_adapter import NativeAdapter, selection
from .docker_cli import DockerCommands


class NativeTasks:
    # 复用总协调器的工作区、锁、线程和事件，不另建一套活动责任视图。
    def __init__(self, owner):
        self.owner, self.root, self.store, self.server = owner, owner.root, owner.store, owner.server
        self.adapter = NativeAdapter()

    # 只准备选择并核工具、工作区准入及表存在；execution_enabled=false明确此读取不派发任务。
    def readiness(self, snapshot_id, selected=None, engine_revision=None):
        detail = SecurityProjects(self.root, self.store).detail(snapshot_id)
        present = False
        with self.store.connect() as db:
            present = bool(db.execute("SELECT to_regclass('d9_product.security_jobs') AS ref").fetchone()['ref'])
        installed = tool.inspect(self.root, engine_revision)
        spec, plan, sha, error = None, None, None, None
        try: spec, plan, sha = selection(self.root, detail, selected, engine_revision=engine_revision)
        except (OSError, ValueError, KeyError, TypeError, StoreError) as exc:
            error = exc.message if isinstance(exc, StoreError) else '固定包或本次支持的来源未就绪。'
        from .native_candidate import PROFILES
        revisions = []
        # 扩展点是M批准的profile目录与服务端登记；不把HTTP文本当任意脚本入口。
        for candidate_profile in PROFILES:
            candidate = tool.inspect(self.root, candidate_profile.revision)
            revisions.append({'revision':candidate_profile.revision,'label':candidate_profile.label,
                'ready':bool(candidate['ready'] and tool.admitted(candidate,self.store.workspace)),
                'admission':candidate.get('admission','unavailable'),
                'notice':'显式工程候选，未替换旧安装；只对登记工作区开放，不继承旧成绩。'})
        return {'schema':'security-native-readiness/v1','snapshot_id':snapshot_id,'tool':installed,'revisions':revisions,
            'ready':bool(spec and present and installed['ready'] and tool.admitted(installed,self.store.workspace)),'task_schema_ready':present,
            'selection':plan,'expected_selection_sha256':sha,'expected_plan_sha256':detail['plan']['sha256'],
            'gaps':spec['gaps'] if spec else [error], 'execution_enabled':False,
            'notice':'读取与选择不运行；须明确确认本次源码、规则/函数模型及固定原生环境。'}

    # 显式确认本轮源码／规则选择及组合制品摘要，来源或选择变化就拒绝，不自动换包求启动。
    def admit(self, payload, key):
        fields = {'schema','snapshot_id','expected_plan_sha256','expected_selection_sha256',
            'expected_composition_sha256','selected_rules','local_confirmed','engines'}
        revision = None
        if payload.get('schema') == 'security-native-run-request/v2':
            c.fields(payload, fields | {'engine_revision'})
            revision = payload['engine_revision']
            from .native_candidate import profile
            try: profile(revision)
            except ValueError: c.fail('NATIVE_REVISION','需要显式登记的工程候选。',409)
        else:
            c.fields(payload, fields); c.schema(payload['schema'], 'security-native-run-request/v1')
        if payload['local_confirmed'] is not True or payload['engines'] != ['native-sast']: c.fail('NATIVE_CONFIRMATION','需要本次原生源码检查的显式确认。')
        detail = SecurityProjects(self.root, self.store).detail(payload['snapshot_id'])
        if revision is None:
            installed = tool.installation(self.root)[0]
        else:
            from .native_candidate import load
            try: installed = load(self.root,revision)[0]
            except (OSError,ValueError,KeyError,TypeError):
                c.fail('NATIVE_CANDIDATE_NOT_READY','显式候选缺失或身份变化，未派发；旧安装不回退。',409)
        if not tool.admitted(installed,self.store.workspace): c.fail('NATIVE_NOT_ADMITTED','当前包仍在具名工程验收，未默认开放此工作区。',409)
        try: spec, plan, sha = selection(self.root, detail, payload['selected_rules'], engine_revision=revision)
        except (OSError,ValueError,KeyError,TypeError):
            if revision is not None:
                c.fail('NATIVE_CANDIDATE_NOT_READY','显式候选缺失或身份变化，未派发；旧安装不回退。',409)
            raise
        if payload['expected_plan_sha256'] != detail['plan']['sha256'] or payload['expected_selection_sha256'] != sha or payload['expected_composition_sha256'] != spec['composition_sha256']: c.fail('NATIVE_SELECTION_CHANGED','来源、规则或执行制品已变化，请刷新后确认，不自动换版。',409)
        # 全安全执行域锁内核残留责任及50任务上限，稳定幂等ID只能创建新目录；请求／选择／事件先落盘再提交索引。
        def operation(db):
            self.owner.require_schema(db)
            db.execute("SELECT pg_advisory_xact_lock(hashtextextended('security.single-execution',0))")
            if records.has_retained_responsibility(self.root): c.fail('TASK_ACTIVE','已有任务活动或收尾责任待核。',409)
            if db.execute('SELECT count(*) AS count FROM security_jobs WHERE workspace=%s',(self.store.workspace,)).fetchone()['count'] >= 50: c.fail('TASK_LIMIT','任务达到50份，不删除历史。',409)
            tid = 'st-' + uuid.uuid5(uuid.NAMESPACE_URL, self.store.workspace + ':native:' + key).hex
            request = {'schema':'security-native-task-request/v1','id':tid,'workspace':self.store.workspace,
                'snapshot':{k:detail['snapshot'][k] for k in ('id','project_id','name','version_label','upload_id','source_sha256','selection_sha256')},
                'specification':spec,'selection_plan':plan,'selection_sha256':sha,
                'plan_sha256':detail['plan']['sha256'],'created_at':timestamp(),'platform_version':__version__}
            directory = records.folder(self.root, tid)
            if directory.exists(): c.fail('TASK_REQUEST_RETAINED','同请求原件已存在，不覆盖或重启。',409)
            directory.mkdir(parents=True, exist_ok=False)
            save_new(directory/'request.json',c.encoded(request)); save_new(directory/'selection.json',c.encoded(plan))
            state = {'schema':'security-task-state/v3','engine':'native-sast','id':tid,'workspace':self.store.workspace,
                'snapshot_id':payload['snapshot_id'],'project_name':detail['snapshot']['name'],'created_at':request['created_at'],
                'request_sha256':c.digest(c.encoded(request)),'controller':dict(self.server.process_identity),
                'job_name':None,'process':None,'status':'queued','cleanup_state':'pending','cancel_requested':False,
                'launch_intent':False,'container':None,'exit_confirmed':False,'analysis_state':'not_executed',
                'result':None,'error':None,'artifacts':{},'release_receipt':'container-receipt.json'}
            records.append(directory,state)
            db.execute('INSERT INTO security_jobs(workspace,id,request,request_sha256,created_at) VALUES (%s,%s,%s,%s,%s)',
                (self.store.workspace,tid,Jsonb(request),state['request_sha256'],request['created_at']))
            return {'id':tid,'snapshot_id':payload['snapshot_id']}
        answer = self.store.command(key,'security.native.create',payload,operation)
        with self.owner.lock:
            tid = answer['id']; state = self.owner.detail(tid)
            if state['controller']['instance_id'] == self.server.instance_id and state['status'] == 'queued' and tid not in self.owner.threads:
                flag = threading.Event(); self.owner.cancel_flags[tid] = flag
                if state['cancel_requested']: flag.set()
                thread = threading.Thread(target=self.run,args=(tid,),name=tid,daemon=True)
                self.owner.threads[tid] = thread; thread.start()
        return self.owner.detail(tid)

    # 运行前逐份核组合manifest及成员原字节，把所选项目源复制为本次只读分析输入，项目源码不执行。
    # 只有正常退出、未停止／取消且解析结果可用时发布分析摘要；退出责任不明就保留execution_unknown。
    def run(self, tid):
        directory = records.folder(self.root,tid)
        result, receipt, error, request = None, None, None, None
        try:
            request = self.owner.indexed(tid)
            if (directory/'request.json').read_bytes() != c.encoded(request): raise ValueError('NATIVE_REQUEST_CHANGED')
            spec = request['specification']
            composition = ordinary(self.root / c.relative_path(spec['composition_path']))
            manifest_raw = ordinary(composition/'composition-manifest.json').read_bytes()
            if c.digest(manifest_raw) != spec['composition_sha256']: raise ValueError('NATIVE_COMPOSITION_CHANGED')
            for row in json.loads(manifest_raw)['files']:
                raw = ordinary(composition/c.relative_path(row['path'])).read_bytes()
                if len(raw) != row['bytes'] or c.digest(raw) != row['sha256']: raise ValueError('NATIVE_MEMBER_CHANGED')
            self.owner.change(tid,status='preparing')
            (directory/'job/source').mkdir(parents=True,exist_ok=False); (directory/'control').mkdir()
            reader = SecurityProjects(self.root,self.store).sources
            for entry in spec['inputs']:
                save_new(directory/'job/source'/c.relative_path(entry['path']),reader.read(request['snapshot']['upload_id'],entry))
            job = {'schema':'se.rule_job/1','task_id':tid,'workspace':self.store.workspace,'snapshot_id':request['snapshot']['id'],'project_id':request['snapshot']['project_id'],
                'source_execution':False,'files':spec['inputs'],'selected_rules':spec['selected_rules'],
                **{k:spec[k] for k in ('composition_sha256','rule_pack_sha256','model_pack_sha256')}}
            save_new(directory/'job/job.json',c.encoded(job)); save_new(directory/'source-manifest.json',c.encoded(job))
            # 具名项目级规则版本单独封存原项目inventory，不能用运行输出倒造输入范围。
            if tool.project_format(spec['rule_pack']):
                save_new(directory/'job/inventory.json',c.encoded({'schema':'se.project_inventory/1','workspace':self.store.workspace,
                    'snapshot_id':request['snapshot']['id'],'project_id':request['snapshot']['project_id'],
                    'source_sha256':spec['project_source_sha256'],'files':spec['project_inventory']}))
            save_new(directory/'composition-manifest.json',manifest_raw)
            for name, filename in (('rulepack-manifest.json','rules.json'),('modelpack-manifest.json','models.json')):
                tool.pack_version(spec['rule_pack'])
                save_new(directory/name,(composition/'rules'/spec['rule_pack']/filename).read_bytes())
            save_new(directory/'invocation.json',c.encoded({'profile':tool.PROFILE,'arguments':container.arguments(request,directory,composition),'source_execution':False,'started_at':timestamp()}))
            receipt = container.execute(self.root,directory,composition,request,cancel=self.owner.cancel_flags[tid],
                progress=lambda **changes:self.owner.change(tid,**changes))
            error = receipt['error']
            if not error and not receipt['stop_reason'] and receipt['exit_confirmed'] and not self.owner.cancel_flags[tid].is_set():
                self.owner.change(tid,status='collecting')
                # 解析前重读本次源副本，组合制品与请求也再次核字节，防止中途变化沿旧身份给结果。
                for entry in spec['inputs']:
                    raw=ordinary(directory/'job/source'/c.relative_path(entry['path'])).read_bytes()
                    if len(raw)!=entry['bytes'] or c.digest(raw)!=entry['sha256']:raise ValueError('NATIVE_SOURCE_CHANGED_AFTER_RUN')
                if (directory/'request.json').read_bytes()!=c.encoded(request):raise ValueError('NATIVE_REQUEST_CHANGED_AFTER_RUN')
                for row in json.loads(manifest_raw)['files']:
                    raw=ordinary(composition/c.relative_path(row['path'])).read_bytes()
                    if len(raw)!=row['bytes']or c.digest(raw)!=row['sha256']:raise ValueError('NATIVE_COMPOSITION_CHANGED_AFTER_RUN')
                result = self.adapter.parse({'stdout':(directory/'stdout.json').read_bytes(),'request':request,
                    'reader':lambda e:ordinary(directory/'job/source'/c.relative_path(e['path'])).read_bytes()})
                result['execution_interval'] = [request['created_at'],timestamp()]
                save_new(directory/'result.json',c.encoded(result))
        except Exception as exc:
            error = exc.message if isinstance(exc,StoreError) else type(exc).__name__ + ':' + str(exc)[:220]
        finally:
            try:
                state,_,_ = records.load(directory)
                if receipt is None:
                    # 没有容器回执时，仅未记创建意图可落无创建责任；有意图不能因回包丢失当没启动。
                    released = not state['launch_intent']
                    receipt = {'schema':'security-native-container-receipt/v1','task_id':tid,'request_sha256':state['request_sha256'],
                        'container':state['container'],'create_intent':state['launch_intent'],'container_exit_observed':False,
                        'container_removed':False,'helpers_exit_confirmed':True,'exit_confirmed':released,
                        'cleanup_state':'released_evidence_retained' if released else 'unknown',
                        'exit_code':None,'stop_reason':None,'error':error,'evidence_deleted':False}
                    save_new(directory/'container-receipt.json',c.encoded(receipt))
                released = receipt['exit_confirmed']
                artifacts = {name:{'bytes':(directory/name).stat().st_size,'sha256':c.digest((directory/name).read_bytes())}
                    for name in tool.ARTIFACTS if (directory/name).is_file()}
                stop = receipt['stop_reason'] or ('cancelled' if self.owner.cancel_flags[tid].is_set() else None)
                good = result is not None and not error and not stop and released
                status = stop if stop in ('cancelled','timed_out') else 'failed' if error or stop else 'completed'
                # 发布分析前再核取消锁存，取消晚到仍不输出good摘要；原结果原件保留不改。
                with self.owner.lock:
                    if self.owner.cancel_flags[tid].is_set():
                        stop='cancelled';good=False;status='cancelled'
                    self.owner.change(tid,status=status if released else 'execution_unknown',exit_confirmed=released,
                        cleanup_state=receipt['cleanup_state'],container=receipt['container'],finished_at=timestamp(),
                        error=error,exit_code=receipt['exit_code'],stop_reason=stop,artifacts=artifacts,
                        analysis_state=result['analysis_state'] if good else 'unavailable',
                        result={k:result[k] for k in ('selected_file_count','scanned_file_count','observation_count','conclusion')} if good else None)
            except Exception:
                # 最后事件写入失败不补完成，原非终态事件继续阻止责任被误释放。
                # Nonterminal chain remains a live responsibility if sealing fails.
                pass

    # 原控制器须确认缺席，逐个管理helper世代及Job核空；只核清旧资源，不重新运行分析。
    def reconcile(self,tid,payload,key):
        from .tasks import absent as process_absent
        from .windows_job import WindowsJob
        c.fields(payload,{'schema'}); c.schema(payload['schema'],'security-task-control/v1')
        request = self.owner.indexed(tid)
        # 有创建意图却缺完整容器身份时拒绝核清；已停容器才普通rm并复核缺席，最终只追加失败核清且result=None。
        def operation(db):
            state = self.owner.detail(tid); directory = records.folder(self.root,tid)
            if records.released(directory,state): return {'id':tid,'already_ended':True}
            if not process_absent(state['controller']): c.fail('NATIVE_CONTROLLER_PRESENT','原控制器仍在，不能另行抹除未知责任。',409)
            for path in (directory/'management').glob('*.intent.json'):
                intent = read_json(path); process_path = path.with_name(path.name.replace('.intent.json','.process.json'))
                if not process_path.is_file() or not process_absent(read_json(process_path)): c.fail('NATIVE_HELPER_UNKNOWN','原helper世代尚未核实退出。',409)
                job = WindowsJob(intent['job_name'],existing=True)
                try:
                    if job.active() != 0: c.fail('NATIVE_HELPER_ACTIVE','原管理Job尚有进程。',409)
                finally: job.close()
            cli = DockerCommands(self.root,directory,request['specification']['docker_sha256'])
            identity = state['container']; removed,ended = False,False
            if state['launch_intent']:
                if not identity: c.fail('NATIVE_IDENTITY_UNKNOWN','有创建意图但无完整容器身份，保留责任。',409)
                if not container.absent(cli,identity['id']):
                    composition = ordinary(self.root/c.relative_path(request['specification']['composition_path']))
                    item = container.inspect_container(cli,identity['id'],request,directory,composition)
                    if item['State']['Running']: c.fail('NATIVE_CONTAINER_ACTIVE','原容器仍活动；本核对不接管或重跑。',409)
                    ended=True; cli.require(cli.command(['container','rm',identity['id']]))
                removed=container.absent(cli,identity['id'])
                if not removed or cli.unknown: c.fail('NATIVE_RELEASE_UNKNOWN','原容器移除未核清。',409)
            receipt={'schema':'security-native-container-reconciliation/v1','task_id':tid,'request_sha256':state['request_sha256'],
                'container':identity,'create_intent':state['launch_intent'],'container_exit_observed':ended,'container_removed':removed,
                'helpers_exit_confirmed':True,'exit_confirmed':True,'cleanup_state':'released_evidence_retained',
                'result_recreated':False,'commands':cli.index,'finished_at':timestamp()}
            raw=c.encoded(receipt); save_new(directory/'reconciliation.json',raw)
            self.owner.change(tid,status='failed',release_receipt='reconciliation.json',exit_confirmed=True,
                cleanup_state='released_evidence_retained',analysis_state='unavailable',result=None,
                artifacts={**state['artifacts'],'reconciliation.json':{'bytes':len(raw),'sha256':c.digest(raw)}},
                error='原控制器中断后显式核对退出，未补造分析或重跑。',finished_at=timestamp())
            return {'id':tid,'reconciled':True}
        return self.store.command(key,'security.native.reconcile',payload,operation)
