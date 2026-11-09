# AI同源HTTP接线：读取状态/历史/材料与显式提交/取消/审核分开，不因GET派发模型。
# 新规则生命周期走独立rule_routes，不扩写旧AI记录的kind或在页面加载时迁移。
"""Same-origin explicit review routes; reads never start provider inference."""
import threading
from ..contracts import fail
from .broker import Broker
from .experience import Experiences

_lock=threading.RLock()
# 模块RLock保护每个server的Broker惰性创建，避免并发请求生成重复worker台账。
def manager_for(server):
    with _lock:
        if getattr(server,'ai_manager',None)is None:server.ai_manager=Broker(server)
        return server.ai_manager

# snapshot上下文决定项目级取材/预览/提交，其余分支管理配置、历史、比较及经验审核。
# 只有项目根POST提交返回202；读取和取消回执不代表供应商执行或清理已完成。
# rule前缀显式委托新路由，原AI接口仍以登记的GET/POST与封闭正文为界。
def routes(handler,parts,key,snapshot=None):
    broker=manager_for(handler.server);method=handler.command
    # 新方法保留独立记录表，不扩写旧AI记录种类或让GET隐式迁移。
    if snapshot is None and parts[:1]==['static-feedback']:
        # 非AI静态反馈独立持久化；不会伪造模型job或在GET时做DDL。
        from .static_feedback import routes as feedback_routes
        return feedback_routes(handler,parts[1:],key,broker)
    if snapshot is None and parts[:1]==['rules']:
        from .rule_routes import routes as rule_routes
        return rule_routes(handler,parts[1:],key,broker)
    if snapshot is not None:
        if parts==[]and method=='GET':value=broker.list(snapshot)
        elif parts==['comparison-options']and method=='GET':value=Experiences(broker).comparison_options(snapshot)
        elif len(parts)==2 and parts[0]=='regions'and method=='GET':value=broker.builder().regions(snapshot,parts[1])
        elif parts==['preview']and method=='POST':
            from ..contracts import digest,encoded
            value=broker.preview(snapshot,handler.read_body(maximum=8192))
            value={**value,'transport_sha256':digest(encoded(value))}
        elif parts==[]and method=='POST':value=broker.submit(snapshot,handler.read_body(maximum=8192),key)
        else:fail('AI_ROUTE','AI项目接口不存在。',404)
    elif method=='GET':
        if parts==['status']:value=broker.settings.public()
        elif parts==['experiences']:value=Experiences(broker).history()
        elif parts==['comparisons']:value={'items':broker.repo.list('comparison')if broker.repo.ready()else[]}
        elif len(parts)==2 and parts[0]=='jobs':value=broker.detail(parts[1])
        elif len(parts)==4 and parts[0]=='jobs'and parts[2]=='artifacts':
            handler.send_bytes(200,broker.artifact(parts[1],parts[3]),'application/json',filename='ai-'+parts[3]);return True
        elif len(parts)==4 and parts[0]=='jobs'and parts[2]=='snippets':value=broker.tool(parts[1],'read_snippet',{'id':parts[3]})
        else:fail('AI_ROUTE','AI只读接口不存在。',404)
    elif method=='POST':
        if parts==['settings']:value=broker.settings.save(handler.read_body(maximum=8192),key)
        elif parts==['codex','probe']:
            handler.read_body(maximum=4096);value=broker.settings.probe(key)
        elif parts==['comparisons']:value=Experiences(broker).compare(handler.read_body(maximum=8192),key)
        elif len(parts)==3 and parts[0]=='comparisons'and parts[2]=='propose':
            handler.read_body(maximum=4096);value=Experiences(broker).propose_comparison(parts[1],key)
        elif len(parts)==3 and parts[0]=='jobs'and parts[2]=='cancel':
            handler.read_body(maximum=4096);value=broker.cancel(parts[1],key)
        elif len(parts)==3 and parts[0]=='jobs'and parts[2]=='propose':
            payload=handler.read_body(maximum=4096)
            from ..contracts import fields
            fields(payload,{'finding_id'});value=Experiences(broker).propose(parts[1],payload['finding_id'],key)
        elif len(parts)==3 and parts[0]=='experiences'and parts[2]=='review':value=Experiences(broker).revise(parts[1],handler.read_body(maximum=8192),key)
        elif len(parts)==3 and parts[0]=='experiences'and parts[2]=='derive-recipe-scope':
            value=Experiences(broker).derive_scope(parts[1],handler.read_body(maximum=8192),key)
        else:fail('AI_ROUTE','AI写入接口不存在。',404)
    else:fail('AI_METHOD','AI入口只接受已登记GET/POST。',405)
    handler.send_json(202 if snapshot is not None and method=='POST'and parts==[]else 200,value);return True
