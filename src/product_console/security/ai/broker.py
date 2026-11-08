# AI协调层将明确提交、原件、追加事件、自有worker和收尾责任绑定；不自动重跑历史任务。
# 模型输出经引用校验后仍只是有来源候选，不能提升为规则事实或正式安全判定。
"""Explicit finite AI jobs, append-only state, original bytes, durable cleanup."""
from copy import deepcopy
from pathlib import Path
import json
import re
import threading
import uuid
from ...local_projects import ordinary,save_new
from ...store import timestamp,StoreError
from .. import contracts as c
from ..projects import SecurityProjects
from ..tasks import manager_for
from ..windows_job import WindowsJob,AI_PROFILE
from .repository import Repository
from .settings import Settings
from .context import ContextBuilder,evidence_tool
from .contracts import TERMINAL,PROVIDERS,verify_response,strict,response_schema,ProviderPolicyBlocked
from .codex import CodexProvider
from . import VERSION
from .contracts import PROMPT_VERSION
from .providers import PROVIDERS as ADAPTERS

PUBLIC_ARTIFACTS={'context.json','provider.json','provider-error.json','result.json','response-schema.json','process-receipt.json','isolation.json','evidence-verification.json','manifest.json'}
JOB_ID=re.compile(r'^aij-[0-9a-f]{32}$')

# 对AI目录直接包含的Python文件清单/摘要求身份，防止准入后改实现仍派发旧任务。
def implementation_identity():
    rows=[{'path':p.name,'sha256':c.digest(p.read_bytes()),'bytes':p.stat().st_size}for p in sorted(Path(__file__).parent.glob('*.py'))]
    return c.digest(c.encoded(rows))

# 每个服务实例管理本工作区有限AI任务；进程内worker表与持久事件共同决定责任。
class Broker:
    # 建立仓储/本机设置与worker锁，不在构造时调用供应商；实例ID用于禁止跨重启重放派发。
    def __init__(self,server):
        self.server,self.root,self.store=server,Path(server.root),server.store
        self.repo=Repository(self.store);self.settings=Settings(self.root,self.store)
        self.lock=threading.RLock();self.workers={}
        self.instance_id=getattr(server,'instance_id',None)or uuid.uuid4().hex
    # 任务目录只由闭合aij标识和当前工作区拼接，并经过ordinary路径约束。
    def directory(self,identity):
        if type(identity)is not str or not JOB_ID.fullmatch(identity):c.fail('AI_JOB_ID','AI任务标识无效。')
        return ordinary(self.root/'runtime/security/ai/v1'/self.store.workspace/identity)
    # 按当前服务的安全任务管理器与项目仓储构造材料读取器，不使用客户端自报目录。
    def builder(self):return ContextBuilder(manager_for(self.server),SecurityProjects(self.root,self.store))
    # 按seq重排并要求从0连续且job_id一致；缺事件不补造成功或重新运行。
    def events(self,identity,db=None):
        rows=self.repo.list('event',identity,db);rows.sort(key=lambda e:e['seq'])
        for i,row in enumerate(rows):
            if row['seq']!=i or row['job_id']!=identity:c.fail('AI_EVENT_SEQUENCE','AI事件序列不完整；没有重跑或补成功。',409)
        return rows
    # 锁内只追加状态；已有终态不能覆盖。曾取消的任务不能再写completed并带成功manifest。
    def event(self,identity,state,**extra):
        with self.store.connect()as db:
            self.repo.lock(db,identity);rows=self.events(identity,db)
            if rows and rows[-1]['state']in TERMINAL:c.fail('AI_TERMINAL','AI任务已终止，旧结果不可覆盖。',409)
            cancel=any(r.get('cancel_requested')for r in rows)
            if state=='completed'and cancel:state='cancelled';extra.pop('manifest',None)
            row={'schema':'security-ai-event/1','id':identity+':'+str(len(rows)),'job_id':identity,'workspace':self.store.workspace,
                'seq':len(rows),'created_at':timestamp(),'state':state,'cancel_requested':cancel,**extra}
            self.repo.insert(db,'event',identity,row);return row
    # 生成本地上下文并取回仍有效的经验提示；读取和预览本身不发模型请求。
    def preview(self,snapshot,payload):
        c.fields(payload,{'analysis_task_id','mode','context_ids'})
        context=self.builder().build(snapshot,payload['analysis_task_id'],payload['mode'],payload['context_ids'])
        from .experience import Experiences
        retrieved=Experiences(self).retrieve(context)
        if retrieved:context=self.builder().build(snapshot,payload['analysis_task_id'],payload['mode'],payload['context_ids'],retrieved)
        return context
    # 必须明确通道和本次外发确认；同派发锁内核配置revision、上下文摘要、活动任务与100条上限。
    # 先在幂等事务中固化请求/queued事件，再仅允许本服务实例对首次queued起一个worker。
    # 幂等重放和服务重启不能成为再次付费派发许可，不静默替换模型。
    def submit(self,snapshot,payload,key):
        c.fields(payload,{'analysis_task_id','mode','context_ids','provider','context_sha256','confirm_external','expected_settings_revision'})
        if type(payload['provider'])is not str or payload['provider']not in PROVIDERS or payload['confirm_external']is not True:c.fail('AI_EXTERNAL_CONFIRM','请明确选择一个通道并确认本次获准材料外发。')
        c.sha(payload['context_sha256'])
        with self.server.execution_admission_lock:
            def op(db):
                self.repo.lock(db,'admission')
                active=[j for j in self.repo.list('job',db=db)if self.events(j['id'],db)[-1]['state']not in TERMINAL]
                if active:c.fail('AI_BUSY','当前工作区已有AI任务，默认串行；请等候或取消，不自动双跑。',409)
                if len(self.repo.list('job',db=db))>=100:c.fail('AI_JOB_LIMIT','AI任务登记达100；保留历史，不自动扩容/删除。',409)
                settings=self.settings.current(payload['provider'])
                if not settings or not settings['enabled']:c.fail('AI_PROVIDER_DISABLED','所选通道未启用；没有改用其他模型。',409)
                if type(payload['expected_settings_revision'])is not int or payload['expected_settings_revision']!=settings['revision']:
                    c.fail('AI_SETTING_CONFLICT','外发前模型配置已变化，请刷新；未静默更换模型。',409)
                context=self.preview(snapshot,{k:payload[k]for k in ('analysis_task_id','mode','context_ids')})
                if c.digest(c.encoded(context))!=payload['context_sha256']:c.fail('AI_CONTEXT_CHANGED','材料/经验已变化，请重新预览后确认，未外发。',409)
                identity='aij-'+uuid.uuid5(uuid.NAMESPACE_URL,self.store.workspace+':ai:'+key).hex
                row={'schema':'security-ai-job/1','id':identity,'workspace':self.store.workspace,'created_at':timestamp(),
                    'snapshot_id':snapshot,'analysis_task_id':payload['analysis_task_id'],'mode':payload['mode'],'context_ids':payload['context_ids'],
                    'provider':payload['provider'],'model':settings['model'],'settings':settings,
                    'context_sha256':payload['context_sha256'],'context_id':context['id'],'basis':context['basis'],
                    'budget':context['budget'],'target_execution':False,'application_retries':0,
                    'adapter_version':VERSION,'prompt_version':PROMPT_VERSION,'implementation_sha256':implementation_identity(),
                    'controller_instance_id':self.instance_id,
                    'transport_retries':'official_cli_managed_unknown'if payload['provider']=='codex_pro'else 0}
                folder=self.directory(identity);folder.mkdir(parents=True,exist_ok=False)
                save_new(folder/'context.json',c.encoded(context));save_new(folder/'request.json',c.encoded(row))
                self.repo.insert(db,'job',snapshot,row)
                event={'schema':'security-ai-event/1','id':identity+':0','workspace':self.store.workspace,'job_id':identity,
                    'seq':0,'created_at':timestamp(),'state':'queued','cancel_requested':False}
                self.repo.insert(db,'event',identity,event);return {'id':identity,'state':'queued','provider':row['provider'],'model':row['model']}
            result=self.store.command(key,'ai.submit:'+snapshot,payload,op)
            # A replay may read history, never redispatch even if an earlier service died.
            with self.lock:
                rows=self.events(result['id'])
                job=self.repo.get('job',result['id'])
                if job.get('controller_instance_id')==self.instance_id and len(rows)==1 and rows[-1]['state']=='queued'and result['id']not in self.workers:
                    cancel=threading.Event();thread=threading.Thread(target=self.run,args=(result['id'],cancel),name='ai-review-'+result['id'],daemon=True)
                    self.workers[result['id']]=(cancel,thread);thread.start()
            return result
    # 读取已冻结context并按权威项目原件重建核对；历史prompt/预算保持原值以复核旧证据。
    # 此历史重建不是同意新的派发，也不把旧批准改按当前模型预算重新解释。
    def context(self,job):
        raw=ordinary(self.directory(job['id'])/'context.json').read_bytes()
        if c.digest(raw)!=job['context_sha256']:c.fail('AI_CONTEXT_INTEGRITY','AI输入原件摘要不符。',409)
        value=strict(raw)
        if value.get('schema')!='security-ai-context/1'or value.get('id')!=job['context_id']:
            c.fail('AI_CONTEXT_VERSION','AI输入版本或身份不符。',409)
        rebuilt=self.builder().build(job['snapshot_id'],job['analysis_task_id'],job['mode'],job['context_ids'],value.get('experiences',[]))
        # Historical approval is not reinterpreted under a later prompt/usage
        # estimate. Recheck actual source facts; keep the frozen old method and
        # budget as evidence, never as permission for a new dispatch.
        rebuilt.pop('id',None);rebuilt['prompt_version']=value['prompt_version'];rebuilt['budget']=value['budget']
        rebuilt['id']='aic-'+c.digest(c.encoded(rebuilt))
        if rebuilt!=value:c.fail('AI_SOURCE_BINDING','AI输入与项目原件/版本无法闭合，未采用缓存结论。',409)
        return value
    # 派发前再核实现摘要；供应商只取注册适配器，取消前后均有锁存检查。
    # 响应结构和引用通过、原件落盘且本地退出确认后，才提交completed及manifest。
    # 失败/拒绝/超时与退出未知分别记状态；未收到用量写未知，不补0，也不切换供应商重试。
    def run(self,identity,cancel):
        folder=self.directory(identity);error=None;provider=None
        try:
            job=self.repo.get('job',identity);context=self.context(job)
            if job['implementation_sha256']!=implementation_identity():c.fail('AI_IMPLEMENTATION_CHANGED','派发前实现摘要变化；未继续或换用新版本。',409)
            save_new(folder/'response-schema.json',c.encoded(response_schema()))
            self.event(identity,'dispatching')
            if cancel.is_set():raise InterruptedError('AI_CANCELLED')
            def spawned(owner):self.event(identity,'running',owner=owner,local_exit_confirmed=False)
            provider=ADAPTERS[job['provider']]().run(context,{**job['settings'],'root':str(self.root)},folder,cancel,spawned)
            if not(folder/'provider.json').exists():save_new(folder/'provider.json',c.encoded(provider))
            if cancel.is_set():raise InterruptedError('AI_CANCELLED')
            value=verify_response(strict(provider['text']),context)
            save_new(folder/'evidence-verification.json',c.encoded({'passed':True,'semantic_truth':'not_proven','context_sha256':job['context_sha256'],
                'finding_count':len(value['findings']),'model_self_confidence_used':False}))
            save_new(folder/'result.json',c.encoded(value))
            receipt=strict((folder/'process-receipt.json').read_bytes())
            if receipt.get('local_exit_confirmed')is not True:raise RuntimeError('AI_CLEANUP_UNKNOWN')
            manifest=self.manifest(folder)
            self.event(identity,'completed',manifest=manifest,local_exit_confirmed=True,
                provider_remote_cancel_confirmed=False,usage=provider.get('usage'),cost_state=provider.get('cost_state'),monetary_cost=provider.get('monetary_cost'))
        except BaseException as exc:
            error=exc.code if isinstance(exc,StoreError)else(str(exc)if isinstance(exc,(RuntimeError,TimeoutError,InterruptedError))and str(exc).startswith('AI_')else type(exc).__name__)
            receipt=None
            try:receipt=strict((folder/'process-receipt.json').read_bytes())
            except (OSError,ValueError,StoreError):pass
            rows=self.events(identity);dispatched=any(e['state']in {'dispatching','running'}for e in rows)
            exited=bool(receipt and receipt.get('local_exit_confirmed'))or not dispatched
            state='cancelled'if isinstance(exc,InterruptedError)or cancel.is_set()else'provider_blocked'if isinstance(exc,ProviderPolicyBlocked)else'timed_out'if isinstance(exc,TimeoutError)else'failed'
            if not exited:state='execution_unknown'
            save_new(folder/('failure-'+uuid.uuid4().hex+'.json'),c.encoded({'error':error,'created_at':timestamp(),'state':state,
                'provider_result_received':provider is not None,'usage_unknown':provider is None}))
            try:self.event(identity,state,error=error,manifest=self.manifest(folder),local_exit_confirmed=exited,
                provider_remote_cancel_confirmed=False,usage=provider.get('usage')if provider else None,
                cost_state='unknown_not_zero'if provider is None else provider.get('cost_state'),monetary_cost=None)
            except (StoreError,OSError):pass
        finally:
            with self.lock:self.workers.pop(identity,None)
    # 仅收公开工件白名单；首次独占保存，之后必须与实际成员/字节完全一致，不能重写清单。
    def manifest(self,folder):
        rows={}
        for p in folder.iterdir():
            if p.is_file()and p.name in PUBLIC_ARTIFACTS-{'manifest.json'}:
                raw=p.read_bytes();rows[p.name]={'sha256':c.digest(raw),'bytes':len(raw)}
        path=folder/'manifest.json'
        if not path.exists():save_new(path,c.encoded(rows))
        else:
            if strict(path.read_bytes())!=rows:c.fail('AI_MANIFEST_CHANGED','已有AI工件清单不能重写。',409)
        return {'sha256':c.digest(path.read_bytes()),'bytes':path.stat().st_size,'artifacts':rows}
    # 先核终态事件引用的manifest，再逐项核白名单成员摘要/大小，拒绝未提交或变化的材料。
    def checked_artifacts(self,job,event):
        manifest=event.get('manifest')
        if not manifest:c.fail('AI_NOT_COMMITTED','该任务没有已核实的终态工件，未补出零候选。',409)
        path=self.directory(job['id'])/'manifest.json';raw=ordinary(path).read_bytes()
        if c.digest(raw)!=manifest['sha256']or len(raw)!=manifest['bytes']or strict(raw)!=manifest['artifacts']:c.fail('AI_MANIFEST_CHANGED','AI工件清单与提交事件不符。',409)
        for name,row in manifest['artifacts'].items():
            if name not in PUBLIC_ARTIFACTS:c.fail('AI_ARTIFACT_SCOPE','工件不在公开清单中。',409)
            raw=ordinary(self.directory(job['id'])/name).read_bytes()
            if len(raw)!=row['bytes']or c.digest(raw)!=row['sha256']:c.fail('AI_ARTIFACT_CHANGED','AI工件字节与提交不一致。',409)
        return manifest
    # 完成态回看重新核工件、上下文与供应商原文求值；未完成态不补出空候选作为安全结果。
    # 返回投影剔除完整settings与原provider text，原件仍按显式下载白名单提供。
    def detail(self,identity,validate=True):
        job=self.repo.get('job',identity);events=self.events(identity);last=events[-1]
        result=None;context=None;provider=None
        if last['state']=='completed':
            self.checked_artifacts(job,last)
            context=self.context(job)if validate else strict((self.directory(identity)/'context.json').read_bytes())
            provider=strict((self.directory(identity)/'provider.json').read_bytes());result=strict((self.directory(identity)/'result.json').read_bytes())
            if verify_response(strict(provider['text']),context)!=result:c.fail('AI_RESULT_CHANGED','AI规范化结果不能回放。',409)
        return {'schema':'security-ai-job-view/1','job':{k:deepcopy(v)for k,v in job.items()if k!='settings'},'events':events,'state':last,
            'result':result,'context':context,'provider_receipt':{k:v for k,v in(provider or{}).items()if k not in {'text'}},
            'notice':'AI有来源候选，与规则结果分列；引用核实不等于语义确认。失败、取消或旧工件不补成安全。'}
    # 先核快照归属，再列本快照的任务和最后事件；不因列历史创建AI记录表。
    def list(self,snapshot):
        SecurityProjects(self.root,self.store).detail(snapshot,verify_sources=False)
        if not self.repo.ready():return {'items':[],'schema_ready':False}
        return {'items':[{'id':j['id'],'snapshot_id':snapshot,'model':j['model'],'provider':j['provider'],'mode':j['mode'],
            'created_at':j['created_at'],'state':self.events(j['id'])[-1]}for j in reversed(self.repo.list('job',snapshot))],'schema_ready':True}
    # 先幂等追加cancel_requested，再通知当前进程内worker；回执明确exit_confirmed=False。
    def cancel(self,identity,key):
        def op(db):
            self.repo.get('job',identity,db);self.repo.lock(db,identity);rows=self.events(identity,db);last=rows[-1]
            if last['state']in TERMINAL:return {'id':identity,'state':last['state'],'already_terminal':True}
            row={'schema':'security-ai-event/1','id':identity+':'+str(len(rows)),'workspace':self.store.workspace,'job_id':identity,
                'seq':len(rows),'created_at':timestamp(),'state':last['state'],'cancel_requested':True}
            self.repo.insert(db,'event',identity,row);return {'id':identity,'state':'cancel_requested','exit_confirmed':False}
        value=self.store.command(key,'ai.cancel:'+identity,{},op)
        with self.lock:
            if identity in self.workers:self.workers[identity][0].set()
        return value
    # execution_unknown即使属于终态集合也继续占责任；进程内尚存worker同样阻止新任务。
    def has_active(self):
        if not self.repo.ready():return False
        return any(self.events(j['id'])[-1]['state']not in TERMINAL-{'execution_unknown'}for j in self.repo.list('job'))or bool(self.workers)
    # 重启只按持久owner核本Job退出/回收；纯queued可记未启动中断，其余不能确认则unknown。
    # 始终记录NO_AUTORUN，供应商远端取消/费用仍未知，不自动重发旧任务。
    def recover(self):
        if not self.repo.ready():return []
        recovered=[]
        for job in self.repo.list('job'):
            rows=self.events(job['id']);last=rows[-1]
            if last['state']in TERMINAL:continue
            owner=next((r['owner']for r in reversed(rows)if r.get('owner')),None);exited=False
            if owner:
                try:
                    if not re.fullmatch(r'Local\\SecurityAI-[0-9a-f]{32}',owner['job_name']):raise RuntimeError('AI_OWNER_SCOPE')
                    owned=WindowsJob(owner['job_name'],existing=True,profile=AI_PROFILE)
                    try:
                        if owned.active():owned.terminate()
                        exited=owned.active()==0
                    finally:owned.close()
                except Exception:exited=False
            elif all(r['state']=='queued'for r in rows):exited=True
            state='interrupted'if exited else'execution_unknown'
            self.event(job['id'],state,error='AI_PLATFORM_RESTART_NO_AUTORUN',local_exit_confirmed=exited,
                provider_remote_cancel_confirmed=False,usage=None,cost_state='unknown_not_zero',monetary_cost=None)
            recovered.append({'id':job['id'],'state':state})
        return recovered
    # 先对全部本实例worker锁存取消，再各有界join；返回线程是否都退出，不假定远端请求已取消。
    def close(self):
        with self.lock:workers=list(self.workers.values())
        for cancel,_ in workers:cancel.set()
        for _,thread in workers:thread.join(timeout=20)
        return all(not thread.is_alive()for _,thread in workers)
    # 只下载公开白名单且已被终态manifest核过的成员，配置和密钥不进入下载清单。
    def artifact(self,identity,name):
        if name not in PUBLIC_ARTIFACTS:c.fail('AI_ARTIFACT_SCOPE','该材料不在下载清单中，配置与密钥不导出。',404)
        job=self.repo.get('job',identity);event=self.events(identity)[-1];manifest=self.checked_artifacts(job,event)
        if name!='manifest.json'and name not in manifest['artifacts']:c.fail('AI_ARTIFACT_NOT_FOUND','本次没有该材料。',404)
        return ordinary(self.directory(identity)/name).read_bytes()
    # 从原任务已核context提供有限取材；不是用户任意文件/网络工具的转发入口。
    def tool(self,identity,name,args):
        job=self.repo.get('job',identity);return evidence_tool(self.context(job),name,args)
