# 本任务自有stdio App Server适配器；本机CLI自己使用既有登录，不从本代码读取auth.json或转发令牌。
# 启动参数、无环境线程回执和有限动态取材分别核验；注释不宣称这些设置替代供应商安全审查。
"""Owned stdio App Server; cached ChatGPT auth stays inside the official CLI.

No shared daemon/chat, auth.json reads, raw-token forwarding or global edits.
Environment tools, apps, plugins, MCP, hooks and memories are disabled. The
only client tools are the three bounded evidence functions. Require the server
to echo an ephemeral thread with zero environments before any inference.
"""
import json
import hashlib
import os
from pathlib import Path
import queue
import shutil
import subprocess
import threading
import time
import tomllib
import uuid
import psutil
from ...local_projects import ordinary,save_new
from ...store import timestamp
from ..contracts import encoded,digest,fail
from ..windows_job import WindowsJob,AI_PROFILE
from .contracts import SYSTEM,response_schema,strict,ProviderPolicyBlocked
from .context import TOOLS,evidence_tool

DISABLED=('apps','plugins','remote_plugin','plugin_sharing','plugin_discovery_prefetch','hooks','shell_tool','unified_exec',
    'shell_snapshot','code_mode','code_mode_host','browser_use','browser_use_external','browser_use_full_cdp_access',
    'in_app_browser','computer_use','multi_agent','multi_agent_v2','goals','view_image','image_generation','memories',
    'workspace_dependencies','skill_search','skill_mcp_dependency_install','tool_suggest','sleep_tool','daemon_auto_start',
    'unbounded_connection_retries')

# 从PATH取.exe入口并核普通路径/字节摘要，供派发前二次绑定；单凭后缀不代表已验证发行签名。
def cli_identity():
    value=shutil.which('codex')
    if value is None:fail('AI_CODEX_MISSING','未找到已登录的本机Codex CLI。',503)
    p=ordinary(Path(value).resolve())
    if p.suffix.lower()!='.exe':fail('AI_CODEX_EXECUTABLE','本版只接受本机官方exe入口，不运行任意脚本包装器。',503)
    hasher=hashlib.sha256()
    with p.open('rb')as stream:
        for block in iter(lambda:stream.read(1024*1024),b''):hasher.update(block)
    return {'path':str(p),'sha256':hasher.hexdigest()}

# 构造本次进程的配置覆盖，禁用环境工具/插件等入口；读取全局TOML仅消费需关闭的MCP名称。
# 不改全局配置、不复制MCP环境/认证头，输入名称不满足固定字符规则就拒绝。
def arguments(executable,system_file):
    values={'model_instructions_file':str(system_file),'instructions':'','developer_instructions':'',
        'notify':[],'project_doc_max_bytes':0,'include_apps_instructions':False,'include_environment_context':False,
        'skills.include_instructions':False,'skills.bundled.enabled':False,'memories.use_memories':False,
        'memories.generate_memories':False,'web_search':'disabled','forced_login_method':'chatgpt',
        'model_reasoning_effort':'low','model_verbosity':'low','model_reasoning_summary':'none'}
    # Names only. Never copy server environment/headers, auth files or tokens.
    cfg=Path(os.environ.get('CODEX_HOME',str(Path.home()/'.codex')))/'config.toml'
    if cfg.exists():
        data=tomllib.loads(cfg.read_text('utf8'))
        for name in data.get('mcp_servers',{}):
            if not name.replace('_','').replace('-','').isalnum():fail('AI_CODEX_MCP_NAME','MCP名称无法安全关闭。',503)
            values['mcp_servers.'+name+'.enabled']=False
    args=[executable,'app-server']
    for name in DISABLED:args+=['--disable',name]
    args+=['--enable','skip_host_skill_discovery']
    for k,v in values.items():args+=['-c',k+'='+json.dumps(v,ensure_ascii=False)]
    return args

# cyberPolicy另存有限拒绝原件并抛专用异常；其他turn失败保留实际状态，不改提示或自动转通道。
def raise_turn_error(directory,tid,turn,error,status):
    if error.get('codexErrorInfo')=='cyberPolicy':
        save_new(Path(directory)/'provider-error.json',encoded({'schema':'security-ai-provider-error/1',
            'provider':'codex_pro','code':'cyberPolicy','thread_id':tid,'turn_id':turn,
            'message':'供应商未放行本次材料，本任务没有取得审查结果；未更改提示或切换服务重试。',
            'provider_error_event_sha256':digest(encoded(error)),'automatic_retry':False}))
        raise ProviderPolicyBlocked()
    raise RuntimeError('AI_CODEX_TURN_'+str(status))

# 管理一个自有Job内的App Server、有限消息队列、采集线程和耐久退出回执；不连接共享daemon。
class Connection:
    # 仅设置目录、单调期限、取消通道和回执初态；对象构造不意味着进程已经存在。
    def __init__(self,directory,identity,cancel,timeout=240,on_spawn=None):
        self.directory=ordinary(Path(directory));self.cancel=cancel;self.deadline=time.monotonic()+timeout
        self.identity=identity;self.process=None;self.job=None;self.threads=[];self.messages=queue.Queue(2048)
        self.seq=0;self.capture_error=threading.Event();self.bytes=0;self.closed=False;self.on_spawn=on_spawn;self.pending=[]
        self.job_name='Local\\SecurityAI-'+uuid.uuid4().hex;self.receipt={'started_at':timestamp(),'job_name':self.job_name,
            'profile':AI_PROFILE,'local_exit_confirmed':False,'provider_remote_cancel_confirmed':False,'pid':None}
    # 核CLI身份未换，再启动挂起进程并先分配自有Job/持久owner，然后恢复与初始化协议。
    # 任一前置失败仍走close保存实际收尾；不把启动回执当完成一次模型审查。
    def __enter__(self):
        system=self.directory/'system.txt';save_new(system,SYSTEM.encode())
        try:
            if cli_identity()!=self.identity:fail('AI_CODEX_CHANGED','CLI身份已变化，未静默更换执行版。',409)
            args=arguments(self.identity['path'],system)
            save_new(self.directory/'launch.json',encoded({'executable':self.identity,'argv':args,'job_name':self.job_name,
                'protocol':'app-server-stdio/installed-schema','cached_auth_read_by_cli_only':True,'global_config_modified':False}))
            self.job=WindowsJob(self.job_name,profile=AI_PROFILE)
            allowed={'SYSTEMROOT','WINDIR','SYSTEMDRIVE','USERPROFILE','APPDATA','LOCALAPPDATA','TEMP','TMP','PATH','CODEX_HOME',
                'HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY'}
            env={k:v for k,v in os.environ.items()if k.upper()in allowed}
            self.process=subprocess.Popen(args,cwd=self.directory,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                shell=False,creationflags=subprocess.CREATE_NO_WINDOW|0x00000004)
            tracked=psutil.Process(self.process.pid);self.receipt.update(pid=self.process.pid,create_time=tracked.create_time())
            self.job.assign(self.process)
            save_new(self.directory/'owner.json',encoded(self.receipt))
            if self.on_spawn:self.on_spawn(dict(self.receipt))
            for pipe,name in ((self.process.stdout,'stdout'),(self.process.stderr,'stderr')):
                t=threading.Thread(target=self.capture,args=(pipe,name),daemon=True);self.threads.append(t);t.start()
            tracked.resume()
            self.call('initialize',{'clientInfo':{'name':'project_security_ai','version':'0.1.0-rc1'},'capabilities':{'experimentalApi':True}})
            self.send({'method':'initialized'})
            return self
        except BaseException:
            self.close();raise
    # stdout按有界JSONL接收，stderr内部保留；任何行/总量/队列异常都会置采集失败门。
    # 当前账户元数据的第2号响应有专用PII投影；这一分支依赖现有初始化/账户调用顺序。
    def capture(self,pipe,name):
        total=0
        try:
            # stderr is internal only; no provider API secrets are ever in argv/env.
            with (self.directory/(name+'.jsonl'if name=='stdout'else name+'.log')).open('xb')as stream:
                while raw:=pipe.readline(1024*1024+1):
                    total+=len(raw)
                    if len(raw)>1024*1024 or total>4*1024*1024:raise ValueError('AI_PROVIDER_OUTPUT_LIMIT')
                    if name=='stdout':
                        value=strict(raw)
                        # Account responses contain PII: keep only safe auth classification in transcript.
                        if value.get('id')==2 and isinstance(value.get('result'),dict)and 'account'in value['result']:
                            account=value['result'].get('account')or{}
                            stream.write(encoded({'id':2,'result':{'auth_type':account.get('type')}})+b'\n')
                        else:stream.write(raw)
                        self.messages.put_nowait(value)
                    else:stream.write(raw)
                stream.flush();os.fsync(stream.fileno())
        except Exception:self.capture_error.set()
        finally:pipe.close()
    # RPC请求先追加落盘并fsync再写stdin；发送成功仍不等于对应响应或动作已完成。
    def send(self,value):
        raw=encoded(value)+b'\n'
        with(self.directory/'rpc-requests.jsonl').open('ab')as transcript:
            transcript.write(raw);transcript.flush();os.fsync(transcript.fileno())
        self.process.stdin.write(raw);self.process.stdin.flush()
    # 先消费call暂存的通知，避免同步RPC等待时丢失turn事件。
    def next(self):
        if self.pending:return self.pending.pop(0)
        return self.wire_next()
    # 轮询统一核取消、总期限、采集错误和进程退出；不是无限等候消息的阻塞队列。
    def wire_next(self):
        while True:
            if self.cancel.is_set():raise InterruptedError('AI_CANCELLED')
            if time.monotonic()>=self.deadline:raise TimeoutError('AI_PROVIDER_TIMEOUT')
            if self.capture_error.is_set():raise RuntimeError('AI_CAPTURE_FAILED')
            try:return self.messages.get(timeout=.1)
            except queue.Empty:
                if self.process.poll()is not None:raise RuntimeError('AI_PROVIDER_EXITED')
    # 请求seq精确匹配响应，期间通知留给后续消费；非预期服务器请求直接拒绝。
    def call(self,method,params):
        self.seq+=1;identity=self.seq;self.send({'id':identity,'method':method,'params':params})
        while True:
            message=self.wire_next()
            if message.get('id')==identity and 'method'not in message:
                if 'error'in message:raise RuntimeError('AI_CODEX_RPC_'+str(message['error'].get('code','ERROR')))
                return message['result']
            if 'id'in message and 'method'in message:raise RuntimeError('AI_UNEXPECTED_SERVER_REQUEST')
            self.pending.append(message)
    # 只接受chatgpt登录类型并取账户模型目录；不会偷偷切成API key计费。
    def account_models(self):
        value=self.call('account/read',{'refreshToken':False});kind=(value.get('account')or{}).get('type')
        if kind!='chatgpt':fail('AI_CODEX_AUTH','需要本机Codex的ChatGPT登录，不接受自动切换API付费。',503)
        models=self.call('model/list',{'includeHidden':False,'limit':100})
        return {'auth_type':kind,'models':[{'id':x['id'],'model':x.get('model',x['id']),'is_default':x.get('isDefault',False),
            'name':x.get('displayName',x['id'])}for x in models.get('data',[])],'next_cursor':models.get('nextCursor')}
    # 要求明确模型和ephemeral/空environments回执后才允许推理，登记仅三类只读取材工具。
    def start(self,model):
        response=self.call('thread/start',{'model':model,'modelProvider':'openai','allowProviderModelFallback':False,
            'ephemeral':True,'cwd':str(self.directory),'sandbox':'read-only','approvalPolicy':'never',
            'baseInstructions':SYSTEM,'developerInstructions':'Only approved defensive review. No environment access. Output structured JSON.',
            'environments':[],'runtimeWorkspaceRoots':[],'selectedCapabilityRoots':[],
            'dynamicTools':[{'type':'function',**tool}for tool in TOOLS]})
        thread=response['thread']
        if not thread.get('ephemeral')or thread.get('environments')!=[] or response.get('model')!=model:
            fail('AI_CODEX_ISOLATION','本机Codex未回执独立无环境会话或准确模型；未发送审查。',503)
        save_new(self.directory/'isolation.json',encoded({'model':response['model'],'model_provider':response.get('modelProvider'),
            'thread_id':thread['id'],'ephemeral':True,'environments':thread['environments'],
            'runtime_workspace_roots':response.get('runtimeWorkspaceRoots'),'disabled_plugins':response.get('disabledPluginIds'),
            'instruction_sources':response.get('instructionSources'),'dynamic_tools':[t['name']for t in TOOLS],
            'arbitrary_client_requests':'deny','source_execution':False}))
        return thread['id']
    # 派发前核模型实际在账户目录；只处理本线程/turn的取材与受控事件，未知执行工具立即失败。
    # 供应商回答须有完成turn和文本；共享订阅用量与现金费用分列，不将未报价格补为0。
    def review(self,model,context):
        account=self.account_models()
        if model not in {m['id']for m in account['models']}|{m['model']for m in account['models']}:fail('AI_MODEL_UNAVAILABLE','所选Codex模型不在当前账户目录；未切换模型。',503)
        tid=self.start(model);usage=None;answer=None;tools=0;items=[]
        turn=self.call('turn/start',{'threadId':tid,'environments':[],'runtimeWorkspaceRoots':[],
            'input':[{'type':'text','text':'Review this approved context. Reply JSON only.\n'+encoded(context).decode()}],
            'outputSchema':response_schema(),'effort':'low'})['turn']['id']
        if self.on_spawn:self.on_spawn({**self.receipt,'thread_id':tid,'turn_id':turn,'inference_started':True})
        while True:
            event=self.next();method=event.get('method');params=event.get('params',{})
            if 'id'in event and method:
                if method!='item/tool/call':raise RuntimeError('AI_CODEX_NON_EVIDENCE_REQUEST')
                if params.get('threadId')!=tid or params.get('turnId')!=turn:raise RuntimeError('AI_CODEX_CROSS_TURN_TOOL')
                tools+=1
                if tools>context['budget']['tool_calls']:raise RuntimeError('AI_TOOL_BUDGET')
                value=evidence_tool(context,params['tool'],params['arguments'])
                self.send({'id':event['id'],'result':{'contentItems':[{'type':'inputText','text':encoded(value).decode()}],'success':True}})
            if method=='thread/tokenUsage/updated'and params.get('threadId')==tid:
                usage=params.get('tokenUsage',{}).get('last')
            if method=='item/completed'and params.get('threadId')==tid:
                item=params.get('item',{});items.append(item.get('type'))
                if item.get('type')=='agentMessage':answer=item.get('text')
                if item.get('type')in {'commandExecution','fileChange','webSearch','mcpToolCall','collabAgentToolCall'}:raise RuntimeError('AI_CODEX_UNEXPECTED_TOOL')
            if method=='turn/completed'and params.get('threadId')==tid:
                final=params['turn']
                if final.get('status')!='completed':
                    raise_turn_error(self.directory,tid,turn,final.get('error')or{},final.get('status'))
                break
        if not isinstance(answer,str):raise RuntimeError('AI_CODEX_NO_ANSWER')
        return {'text':answer,'model':model,'reported_revision':None,'provider':'codex_pro','usage':usage,
            'billing':'shared_chatgpt_codex_entitlement','monetary_cost':None,'cost_state':'subscription_usage_not_cash_quote',
            'thread_id':tid,'turn_id':turn,'tool_calls':tools,'requests':1,'item_types':items,'provider_remote_cancel_confirmed':False}
    # 只收尾本连接/本Job；stdin关闭后有界等待，必要时回收自有进程并join采集线程。
    # 重复close幂等，最终保存本地退出事实；不宣称供应商远端turn已停止或费用归零。
    def close(self):
        if self.closed:return
        self.closed=True
        try:
            if self.process:
                try:self.process.stdin.close()
                except OSError:pass
                try:self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    if self.job:self.job.terminate()
                    else:self.process.kill()
                    self.process.wait(timeout=10)
            active=self.job.active()if self.job else 0
            if active and self.job:self.job.terminate();active=self.job.active()
            for t in self.threads:t.join(timeout=5)
            self.receipt.update(exit_code=self.process.returncode if self.process else None,active_processes=active,
                capture_threads_exited=all(not t.is_alive()for t in self.threads),local_exit_confirmed=(active==0 and all(not t.is_alive()for t in self.threads)),finished_at=timestamp())
        finally:
            if self.job:self.job.close()
            save_new(self.directory/'process-receipt.json',encoded(self.receipt))
    # with正常结束或异常离开都执行同一自有连接收尾路径。
    def __exit__(self,*_):self.close()

# 注册表调用的薄适配层，生命周期仍由Connection掌握，不复用当前开发聊天。
class CodexProvider:
    name='codex_pro'
    # 按上下文固定期限打开自有连接，审查完成/失败均由with触发close。
    def run(self,context,settings,directory,cancel,on_spawn=None):
        with Connection(directory,settings['cli'],cancel,context['budget']['timeout_seconds'],on_spawn)as conn:
            return conn.review(settings['model'],context)
