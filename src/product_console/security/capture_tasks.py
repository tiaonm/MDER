# 自有临时部署、一次普通响应采集、投影与清理的协调器；读取不自动部署／恢复。
"""Owned, ephemeral local deployment -> one response -> projection; reads never run."""
from copy import deepcopy
from pathlib import Path
import re
import threading
import time
import uuid
from ..local_projects import ordinary,save_new,read_json
from ..store import timestamp
from . import contracts as c,http_store as hs,http_tool
from . import capture_profile as profile,capture_store as cs,http_collector as collector
from .docker_cli import DockerCommands
from .adapters.osv import strict_json
from .semgrep_container import absent
from .osv_tool import file_sha
from . import capture_revisions as revisions

ARTIFACTS={'request.json','profile.json','target-image.json','runtime-versions.json','running-container.json',
    'readiness.json','input.har','collection.json','source-link.json','application.stdout.log','application.stderr.log',
    'cleanup.json','management-index.json','configuration-before.json','configuration-after.json'}
RECONCILE=re.compile(r'^reconciliation-[0-9a-f]{32}\.json$')


# 只查已准备身份及配置修订，不能据ready推出本次目标可起或方法已验。
def readiness(root):
    tool=http_tool.inspect(root)
    result={'ready':False,'profile':profile.policy(root),'tool_receipt_sha256':None,'target_image_id':None,
            'reason':'尚无当前固定工具/目标准备回执；只读入口不调用Docker。'}
    if tool['ready']:
        value=read_json(http_tool.receipt(root))
        result.update(ready=True,tool_receipt_sha256=tool['receipt_sha256'],target_image_id=value['target_image_id'],
            reason='具备准备身份；只有明确提交才部署，采集/取消后清理，不保留在线目标。')
    result['target_revisions']=[revisions.inspect(root)]
    return result


class CaptureTasks:
    def __init__(self,server):
        self.server,self.root=server,Path(server.root);self.store=cs.CaptureStore(self.root,server.store.workspace)
        self.flags,self.threads={},{}
    def change(self,identifier,**values):
        with hs.LOCK:
            _,state=self.store.task(identifier);state.update(values);hs.append_state(self.store.directory(identifier),state)
            return state
    # 保存状态和当前观察分列，原控制器／线程不在且未释放时标未知，不自行接管。
    def detail(self,identifier):
        request,state=self.store.task(identifier);value=deepcopy(state);directory=self.store.directory(identifier)
        value['request']=request
        if cs.released(directory,state):value['observed_status']=state['status']
        elif state.get('controller_instance')!=self.server.instance_id or identifier not in self.threads or not self.threads[identifier].is_alive():
            value['observed_status']='execution_unknown';value['note']='控制器不在，仅回读原记录；不自动重部署、补采或释放。'
        else:value['observed_status']=state['status']
        return value
    def items(self):return [self.detail(i) for i in self.store.ids()]
    # 明确确认单次固定GET和清理，核当前profile／工具／修订及既有责任；先保存意图再启动线程。
    def admit(self,payload,key):
        version=payload.get('schema') if type(payload) is dict else None
        if version not in {'security-http-capture-run/v1','security-http-capture-run/v2'}:c.fail('SCHEMA','未知采集契约版本。')
        extra={'target_revision_id','revision_receipt_sha256'} if version.endswith('/v2') else set()
        c.fields(payload,{'schema','profile_sha256','tool_receipt_sha256','confirm_local_get_only'}|extra)
        if extra and payload['target_revision_id']!=revisions.ID:c.fail('HTTP_REVISION_ID','只能选择已冻结的配置修订，不接收任意镜像/URL。')
        if payload['confirm_local_get_only'] is not True:c.fail('CAPTURE_CONFIRM','须确认固定本地应用、单次GET /及自动停止清理。')
        identifier=hs.stable_id(self.store.workspace,'ct',key);sha=c.digest(c.encoded(payload))
        with hs.LOCK:
            directory=self.store.directory(identifier)
            if directory.exists():
                request,_=self.store.task(identifier)
                if request['payload_sha256']!=sha:c.fail('CAPTURE_REPLAY','相同标识对应不同采集请求。',409)
                return self.detail(identifier)
            from .task_records import has_retained_responsibility
            from ..project_tests import has_retained_responsibility as quality
            from ..imported_tests import has_retained_responsibility as imported
            if has_retained_responsibility(self.root) or quality(self.root) or imported(self.root):
                c.fail('CAPTURE_ACTIVE','现有任务活动或责任未释放，不部署新的目标。',409)
            if len(self.store.ids())>=50:c.fail('CAPTURE_LIMIT','首版最多50次采集，不删除旧证据腾空。',409)
            with self.server.store.connect() as db:
                if db.execute("SELECT to_regclass('d12_core.locks') AS ref").fetchone()['ref'] and db.execute('SELECT 1 FROM d12_core.locks LIMIT 1').fetchone():
                    c.fail('CAPTURE_NATIVE_ACTIVE','原生任务占用未释放。',409)
            ready=readiness(self.root)
            if (not ready['ready'] or payload['profile_sha256']!=ready['profile']['sha256']
                    or payload['tool_receipt_sha256']!=ready['tool_receipt_sha256']):
                c.fail('CAPTURE_NOT_READY','采集配方或固定镜像回执未就绪/已改变；不自动拉取或替换。',409)
            if not collector.port_free():c.fail('CAPTURE_PORT_BUSY','127.0.0.1:13080已占用；不停止未知进程。',409)
            request={'schema':'security-http-capture-request/v1','id':identifier,'workspace':self.store.workspace,
                'payload_sha256':sha,'profile':profile.PROFILE,'profile_sha256':ready['profile']['sha256'],
                'tool_receipt_sha256':ready['tool_receipt_sha256'],'target_image_id':ready['target_image_id'],
                'application_version':profile.APP_VERSION,'node_version':profile.NODE_VERSION,
                'origin':'http://127.0.0.1:13080','method':'GET','path':'/','get_budget':1,
                'network_namespace':'owned_target_container','host_port_published':False,
                'actor':self.server.store.actor,'created_at':timestamp()}
            if extra:
                selected=ready['target_revisions'][0]
                if not selected['ready'] or selected['receipt_sha256']!=payload['revision_receipt_sha256']:
                    c.fail('HTTP_REVISION_NOT_READY','指定配置修订准备回执未具备或已改变。',409)
                request.update(target_image_id=selected['image_id'],target_revision=revisions.binding(selected))
            save_new(directory/'request.json',c.encoded(request));save_new(directory/'profile.json',c.encoded(ready['profile']))
            state={'schema':'security-http-task-state/v1','kind':'ordinary_http_capture','id':identifier,'workspace':self.store.workspace,
                'request_sha256':c.digest(c.encoded(request)),'status':'queued','controller_instance':self.server.instance_id,
                'network_intent':False,'network':None,'create_intent':False,'container':None,'exit_confirmed':False,
                'cancel_requested':False,'get_attempts':0,'source_id':None,'artifacts':{},'release_receipt':None}
            hs.append_state(directory,state);flag=threading.Event();self.flags[identifier]=flag
            thread=threading.Thread(target=self.run,args=(identifier,flag),daemon=True,name='http-capture-'+identifier)
            self.threads[identifier]=thread;thread.start();return self.detail(identifier)
    # 完整ID或本任务标签只能定位唯一自有网络，空结果与查询失败分开。
    def network(self,cli,request,identity=None):
        if identity:
            ids=cli.require(cli.command(['network','ls','--no-trunc','--filter','id='+identity['id'],'--format','{{.ID}}'],timeout=10))['out'].decode('ascii').splitlines()
        else:
            ids=cli.require(cli.command(['network','ls','--no-trunc','--filter','label=security.capture.task='+request['id'],'--format','{{.ID}}'],timeout=10))['out'].decode('ascii').splitlines()
        if any(not re.fullmatch('[0-9a-f]{64}',x) for x in ids) or len(ids)>1:raise ValueError('CAPTURE_NETWORK_LOOKUP_AMBIGUOUS')
        if not ids:return None
        rows=strict_json(cli.require(cli.command(['network','inspect',ids[0]],timeout=10))['out'])
        if len(rows)!=1:raise ValueError('CAPTURE_NETWORK_RESPONSE')
        return profile.validate_network(rows[0],request,identity)
    # 先核原CID当前缺席，再按固定profile核容器；不凭名称挑选未知资源。
    def container(self,cli,request,network,identity=None):
        if identity:
            if absent(cli,identity['id']):return None
            cid=identity['id']
        else:
            ids=cli.require(cli.command(['container','ls','--all','--no-trunc','--filter',
                'label=security.capture.task='+request['id'],'--format','{{.ID}}'],timeout=10))['out'].decode('ascii').splitlines()
            if any(not re.fullmatch('[0-9a-f]{64}',x) for x in ids) or len(ids)>1:raise ValueError('CAPTURE_CONTAINER_LOOKUP_AMBIGUOUS')
            if not ids:return None
            cid=ids[0]
        rows=strict_json(cli.require(cli.command(['container','inspect',cid],timeout=10))['out'])
        if len(rows)!=1:raise ValueError('CAPTURE_CONTAINER_RESPONSE')
        return profile.validate_container(rows[0],request,network,identity)
    # 仅停止已核原资源，有界等待后非强制移除；从未启动、实际退出与当前缺席各记事实。
    # 网络必须空才移除，并复查网络和固定端口；helper未知不会因已删容器而自动释放。
    def cleanup(self,cli,request,state,*,allow_stop=True):
        n=self.network(cli,request,state.get('network')) if state['network_intent'] else None
        network=state.get('network') or ({'id':n['Id'],'created':n['Created']} if n else None)
        if state['create_intent'] and network is None:raise ValueError('CAPTURE_CONTAINER_WITHOUT_NETWORK_IDENTITY')
        item=self.container(cli,request,network,state.get('container')) if state['create_intent'] else None
        container=state.get('container') or ({'id':item['Id'],'created':item['Created']} if item else None)
        result={'container':container,'network':network,'create_intent':state['create_intent'],
            'container_exit_observed':False,'container_removed':False,'creation_absence_confirmed':item is None,
            'network_absence_confirmed':n is None,'port_closed_observed':False,'exit_confirmed':False}
        if item:
            if item['State']['Running']:
                if not allow_stop:c.fail('CAPTURE_STILL_RUNNING','原目标仍在活动；核对不自动停止，请明确请求取消。',409)
                cli.require(cli.command(['kill','--signal=TERM',container['id']],timeout=10))
                limit=time.monotonic()+30
                while item['State']['Running'] and time.monotonic()<limit:
                    time.sleep(.25);item=self.container(cli,request,network,container)
                    if item is None:raise ValueError('CAPTURE_CONTAINER_DISAPPEARED_DURING_STOP')
            state_of=item['State'];ever=bool(state_of.get('StartedAt')) and not state_of['StartedAt'].startswith('0001-')
            never=state_of.get('Status')=='created' and not ever
            ended=not state_of['Running'] and (never or bool(state_of.get('FinishedAt')) and not state_of['FinishedAt'].startswith('0001-'))
            result['container_exit_observed']=ended and ever;result['created_without_start_observed']=never
            if not ended:return result
            cli.require(cli.command(['container','rm',container['id']],timeout=15));result['container_removed']=absent(cli,container['id'])
            if not result['container_removed']:return result
        elif container:result['resource_absence_confirmed']=True
        if n:
            n=self.network(cli,request,network)
            if n and n.get('Containers'):raise ValueError('CAPTURE_OWNED_NETWORK_NOT_EMPTY')
            if n:cli.require(cli.command(['network','rm',network['id']],timeout=15))
            result['network_absence_confirmed']=self.network(cli,request,network) is None
        limit=time.monotonic()+5
        while time.monotonic()<limit:
            if collector.port_free():result['port_closed_observed']=True;break
            time.sleep(.2)
        result['exit_confirmed']=result['network_absence_confirmed'] and result['port_closed_observed'] and not cli.unknown
        return result
    # 部署前后反复核profile／回执和自有镜像，网络／容器创建意图分别耐久记录。
    # 运行版本、就绪TCP、一次GET意图和采集完成分开留存；配置修订在采集前后核原字节。
    # 无论方法成功与否都走收尾；清理失败标execution_unknown，最后写状态失败不补空成功。
    def run(self,identifier,flag):
        directory=self.store.directory(identifier);cli=None;error=None;reason=None;start=time.monotonic()
        def guard():
            if flag.is_set():raise collector.CaptureCancelled('CAPTURE_CANCELLED')
            if time.monotonic()-start>profile.DEADLINE:raise TimeoutError('CAPTURE_DEADLINE')
        try:
            request,_=self.store.task(identifier);guard()
            if (profile.policy(self.root)['sha256']!=request['profile_sha256']
                or file_sha(http_tool.receipt(self.root))!=request['tool_receipt_sha256']):raise ValueError('CAPTURE_PROFILE_OR_RECEIPT_CHANGED')
            revision=request.get('target_revision')
            if revision and revisions.binding(revisions.inspect(self.root))!=revision:raise ValueError('CAPTURE_REVISION_RECEIPT_CHANGED')
            if not collector.port_free():raise ValueError('CAPTURE_PORT_CHANGED_BEFORE_DEPLOYMENT')
            cli=DockerCommands(self.root,directory)
            image=cli.require(cli.command(['image','inspect',request['target_image_id']],timeout=10))['out']
            item=strict_json(image)[0];cfg=item.get('Config') or {}
            if (item.get('Id')!=request['target_image_id'] or item.get('Os')!='linux' or item.get('Architecture')!='amd64'
                    or cfg.get('User')!='65532:65532' or cfg.get('WorkingDir')!='/app'
                    or cfg.get('Entrypoint')!=['node','build/app.js'] or cfg.get('Volumes')):raise ValueError('CAPTURE_TARGET_IMAGE_CHANGED')
            if revision and (cfg.get('Labels') or {}).get('security.http.revision')!=revision['manifest_sha256']:
                raise ValueError('CAPTURE_REVISION_IMAGE_LABEL_CHANGED')
            save_new(directory/'target-image.json',image);guard();self.change(identifier,status='starting',network_intent=True)
            nid=cli.require(cli.command(profile.network_args(request),timeout=15))['out'].decode('ascii').strip()
            if not re.fullmatch('[0-9a-f]{64}',nid):raise ValueError('CAPTURE_NETWORK_CREATE_RESPONSE')
            n=self.network(cli,request);network={'id':n['Id'],'created':n['Created']}
            if nid!=network['id']:raise ValueError('CAPTURE_NETWORK_ID_MISMATCH')
            self.change(identifier,network=network);guard();self.change(identifier,create_intent=True)
            cid=cli.require(cli.command(profile.container_args(request,network),timeout=15))['out'].decode('ascii').strip()
            if not re.fullmatch('[0-9a-f]{64}',cid):raise ValueError('CAPTURE_CREATE_RESPONSE')
            item=self.container(cli,request,network);container={'id':item['Id'],'created':item['Created']}
            if cid!=container['id']:raise ValueError('CAPTURE_CONTAINER_ID_MISMATCH')
            self.change(identifier,container=container);guard()
            cli.require(cli.command(['start',cid],timeout=15));item=self.container(cli,request,network,container)
            if not item['State']['Running']:raise ValueError('CAPTURE_TARGET_NOT_RUNNING')
            save_new(directory/'running-container.json',c.encoded(item))
            self.change(identifier,status='running',started_at=item['State']['StartedAt'],running_observed_at=timestamp());guard()
            versions=strict_json(cli.require(cli.command(['exec',cid,'node','-e',profile.VERSION_SCRIPT],timeout=15))['out'])
            if versions!={'node':profile.NODE_VERSION,'application':profile.APP_VERSION,'uid':65532}:raise ValueError('CAPTURE_RUNTIME_VERSION_MISMATCH')
            save_new(directory/'runtime-versions.json',c.encoded(versions));guard()
            if revision:
                proof=strict_json(cli.require(cli.command(['exec',cid,'node','-e',revisions.PROOF_SCRIPT],timeout=10))['out'])
                save_new(directory/'configuration-before.json',c.encoded(revisions.verify_proof(proof,revision)));guard()
            def observe():
                guard();running=self.container(cli,request,network,container)
                if running is None or not running['State']['Running']:raise ValueError('CAPTURE_TARGET_EXITED_DURING_STARTUP')
                ready=cli.require(cli.command(['exec',cid,'node','-e',profile.READY_SCRIPT],timeout=5))['out']
                if ready not in (b'true',b'false'):raise ValueError('CAPTURE_TCP_READY_RESPONSE')
                return ready==b'true'
            attempts=0;until=min(start+profile.DEADLINE,time.monotonic()+120)
            while time.monotonic()<until and attempts<240:
                attempts+=1;guard()
                if observe():break
                flag.wait(.5)
            else:raise ValueError('CAPTURE_STARTUP_TIMEOUT')
            ready={'tcp_attempts':attempts,'http_requests':0,'port':13080,'network_namespace':'owned_target_container'}
            save_new(directory/'readiness.json',c.encoded(ready));guard()
            self.change(identifier,status='collecting',get_intent=True,get_attempts=1,get_requested_at=timestamp())
            raw,collection=collector.collect_managed(cli,cid,flag,self.root);guard()
            if profile.policy(self.root)['sha256']!=request['profile_sha256']:raise ValueError('CAPTURE_PROFILE_CHANGED_DURING_EXECUTION')
            collection.update(capture_id=identifier,workspace=request['workspace'],capture_request_sha256=c.digest(c.encoded(request)),
                profile_sha256=request['profile_sha256'],target_image_id=request['target_image_id'],
                container=container,network=network,runtime_versions=versions)
            if revision:
                proof=strict_json(cli.require(cli.command(['exec',cid,'node','-e',revisions.PROOF_SCRIPT],timeout=10))['out'])
                save_new(directory/'configuration-after.json',c.encoded(revisions.verify_proof(proof,revision)))
                collection['target_revision']=revision
            save_new(directory/'input.har',raw);collection_raw=c.encoded(collection);save_new(directory/'collection.json',collection_raw)
            from .http_tasks import manager_for as http_manager
            source=http_manager(self.server).create_platform_source(raw,collection,c.digest(collection_raw))
            save_new(directory/'source-link.json',c.encoded(source))
            self.change(identifier,source_id=source['source']['id'],source_sha256=source['source']['har_sha256'],
                        plan_sha256=source['plan']['sha256'],response_completed=True)
        except collector.CaptureCancelled:reason='cancelled'
        except TimeoutError as exc:reason='timed_out';error=str(exc)
        except Exception as exc:error=getattr(exc,'message',type(exc).__name__+':'+str(exc)[:180])
        finally:
            try:
                request,state=self.store.task(identifier)
                if flag.is_set():reason='cancelled'
                if cli and state.get('container'):
                    logs=cli.command(['logs','--tail=1000','--timestamps',state['container']['id']],timeout=10,stdout_limit=512*1024,stderr_limit=512*1024)
                    save_new(directory/'application.stdout.log',logs['out']);save_new(directory/'application.stderr.log',logs['err'])
                    if logs.get('exit_code')!=0 or not logs.get('helper_exit_confirmed') or not logs.get('capture_complete') or logs.get('output_truncated'):error=error or 'CAPTURE_LOGS_INCOMPLETE'
                proof={'container':state.get('container'),'network':state.get('network'),'create_intent':state['create_intent'],
                    'exit_confirmed':False,'network_absence_confirmed':False,'port_closed_observed':False}
                if cli:
                    try:proof=self.cleanup(cli,request,state)
                    except Exception as exc:proof['error']=type(exc).__name__+':'+str(exc)[:160];error=error or proof['error']
                elif not state['network_intent'] and not state['create_intent']:
                    proof.update(exit_confirmed=collector.port_free(),network_absence_confirmed=True,port_closed_observed=collector.port_free(),creation_absence_confirmed=True)
                proof.update(schema='security-http-capture-cleanup/v1',task_id=identifier,
                    request_sha256=c.digest(c.encoded(request)),helpers_exit_confirmed=cli is None or not cli.unknown,
                    finished_at=timestamp(),evidence_deleted=False)
                if cli:save_new(directory/'management-index.json',c.encoded(cli.index))
                save_new(directory/'cleanup.json',c.encoded(proof))
                final=reason or ('failed' if error else 'completed')
                self.change(identifier,status=final if proof['exit_confirmed'] else 'execution_unknown',
                    container=proof['container'],network=proof['network'],exit_confirmed=proof['exit_confirmed'],
                    finished_at=timestamp(),error=error,release_receipt='cleanup.json',artifacts=self.artifacts(directory))
            except Exception:
                pass  # original request/events retain responsibility; never publish an empty success
    def artifacts(self,directory):
        names=ARTIFACTS|{p.name for p in directory.glob('reconciliation-*.json') if RECONCILE.fullmatch(p.name)}
        return {name:{'bytes':(directory/name).stat().st_size,'sha256':file_sha(directory/name)} for name in sorted(names) if ordinary(directory/name).is_file()}
    # 仅登记原件有界下载并重核字节／摘要，不公开未封存的任意工作文件。
    def download(self,identifier,name):
        if name not in ARTIFACTS and not RECONCILE.fullmatch(name):c.fail('CAPTURE_ARTIFACT','没有此采集原件。',404)
        state=self.detail(identifier);meta=state['artifacts'].get(name)
        if not meta:c.fail('CAPTURE_ARTIFACT_NOT_READY','采集原件尚未封存。',409)
        if meta['bytes']>6*1024*1024:c.fail('CAPTURE_ARTIFACT_SIZE','采集原件超过读取上限。',409)
        path=ordinary(self.store.directory(identifier)/name);raw=path.read_bytes()
        if len(raw)!=meta['bytes'] or c.digest(raw)!=meta['sha256']:c.fail('CAPTURE_ARTIFACT_CHANGED','采集原件摘要不一致。',409)
        return raw
    # 分析投影摘要回到对应采集原件，正文和原头值仍声明未保存。
    def location(self,identifier,source_sha):
        value=strict_json(self.download(identifier,'collection.json'))
        if value['projection_sha256']!=source_sha:c.fail('CAPTURE_SOURCE_BINDING','采集证据与分析投影不一致。',409)
        return {'capture_id':identifier,'artifact':'collection.json','artifact_sha256':c.digest(self.download(identifier,'collection.json')),
                'projection_sha256':source_sha,'request':value['request'],'captured_at':value['captured_at'],
                'container':value['container'],'target_image_id':value['target_image_id'],'runtime_versions':value['runtime_versions'],
                'network_namespace':value.get('network_namespace'),'host_port_published':value.get('host_port_published'),
                'target_revision':value.get('target_revision'),
                'body_bytes_observed':value['body_bytes_observed'],'body_persisted':False,'original_values_persisted':False}
    # 活线程先锁存取消后置flag；旧helper须已有退出回执，显式核清不自动停止仍活资源。
    def control(self,identifier,payload,key,reconcile=False):
        c.fields(payload,{'schema'});c.schema(payload['schema'],'security-http-control/v1');hs.stable_id(self.store.workspace,'ct',key)
        request,state=self.store.task(identifier);directory=self.store.directory(identifier)
        if cs.released(directory,state):return self.detail(identifier)
        thread=self.threads.get(identifier)
        if thread is not None and thread.is_alive():
            if reconcile:c.fail('CAPTURE_SUPERVISOR_ACTIVE','监督线程仍在；核对不并行清理。',409)
            self.change(identifier,status='stopping',cancel_requested=True,cancel_requested_at=timestamp());self.flags[identifier].set()
            return self.detail(identifier)
        for intent in directory.glob('management/*.intent.json'):
            outcome=intent.with_name(intent.name.replace('.intent.json','.json'))
            if not outcome.is_file() or read_json(outcome).get('helper_exit_confirmed') is not True:
                c.fail('CAPTURE_HELPER_UNKNOWN','旧管理helper退出未确认；不自动释放或强制清理。',409)
        cli=DockerCommands(self.root,directory);proof=self.cleanup(cli,request,state,allow_stop=not reconcile)
        proof.update(schema='security-http-capture-reconciliation/v1',task_id=identifier,request_sha256=c.digest(c.encoded(request)),
            helpers_exit_confirmed=not cli.unknown,finished_at=timestamp(),evidence_deleted=False)
        name='reconciliation-'+uuid.uuid4().hex+'.json';save_new(directory/name,c.encoded(proof))
        self.change(identifier,status='cancelled' if proof['exit_confirmed'] else 'execution_unknown',
            container=proof['container'],network=proof['network'],exit_confirmed=proof['exit_confirmed'],
            cancel_requested=state['cancel_requested'] or not reconcile,finished_at=timestamp(),release_receipt=name,artifacts=self.artifacts(directory))
        return self.detail(identifier)


def manager_for(server):
    with server.security_task_manager_lock:
        manager=getattr(server,'http_capture_manager',None)
        if manager is None:manager=CaptureTasks(server);server.http_capture_manager=manager
        return manager
