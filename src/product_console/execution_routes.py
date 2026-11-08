# 把原生依赖任务的HTTP请求转交权威仓储和执行管理器；不是历史资料查询的镜像表。
# 新建任务必须经过完整性门和统一派发锁；读取、取消和证据读取各走独立分支。
"""Loopback product routes to authoritative D12 native objects, not job mirrors."""
import json
from .execution_activation import execution_status,require_execution
from .execution_core import D12Repository,ExecutionManager
from .store import StoreError


# 在服务级锁内惰性创建一个原生管理器，避免并发请求各自生成一套线程/仓储状态。
def manager_for(server):
    # ConsoleServer creates the lock at startup. Only trusted server construction
    # may replace this manager in isolated, no-network engineering checks.
    with server.execution_manager_lock:
        if server.execution_manager is None:
            repo=D12Repository(server.store,server.root)
            server.execution_manager=ExecutionManager(repo)
        return server.execution_manager


# 只接目录、原生Run及其文件/取消接口；其他路径返回False交给上层路由。
# POST创建先持派发锁并核stopping/冻结状态，再准入和启动；GET不创建Run。
# 预览只输出有限UTF-8替换视图，下载返回仓储已核验的原字节，不把预览当新证据。
def native_routes(handler,path,query):
    if path!='/api/execution/catalog' and path!='/api/runs' and not path.startswith('/api/runs/'):
        return False
    server=handler.server
    manager=manager_for(server)
    repo=manager.repo
    key=handler.headers.get('Idempotency-Key')
    if path=='/api/execution/catalog' and handler.command=='GET':
        value=repo.catalog()
        if isinstance(value,list):value={'targets':value}
        handler.send_json(200,{**value,**execution_status(server.root)})
        return True
    if path=='/api/runs':
        if handler.command=='GET':
            handler.send_json(200,{'items':repo.list()})
            return True
        if handler.command=='POST':
            body=handler.read_body()
            with server.execution_admission_lock:
                if server.stopping:raise StoreError('STOPPING','控制台正在停止，不能创建新任务。',503)
                require_execution(server.root)
                result=repo.admit(body,key)
                run_id=result.get('run_id') or result.get('run',{}).get('run_id')
                if not run_id:raise StoreError('NATIVE_RUN_ID_MISSING','原生准入未返回运行标识。',503)
                manager.start(run_id)
            handler.send_json(201,repo.detail(run_id))
            return True
    parts=path.strip('/').split('/')
    if len(parts)>=3 and parts[:2]==['api','runs']:
        run_id=parts[2]
        if len(parts)==3 and handler.command=='GET':
            handler.send_json(200,repo.detail(run_id));return True
        if len(parts)==4 and parts[3]=='cancel' and handler.command=='POST':
            body=handler.read_body()
            if type(body) is not dict or set(body)-{'reason'}:
                raise StoreError('CANCEL_FIELDS','取消请求字段无效。')
            reason=body.get('reason','用户请求取消')
            if not isinstance(reason,str) or len(reason)>512:
                raise StoreError('CANCEL_REASON','取消理由最多512字符。')
            handler.send_json(200,repo.cancel(run_id,key,reason=reason.strip() or '用户请求取消'));return True
        if len(parts) in (5,6) and parts[3]=='files' and handler.command=='GET':
            entry,raw=repo.read_file(run_id,parts[4])
            if len(parts)==6:
                if parts[5]!='preview':raise StoreError('NOT_FOUND','原件接口不存在。',404)
                limit=262144
                handler.send_json(200,{'text':raw[:limit].decode('utf-8',errors='replace'),'truncated':len(raw)>limit,
                                       'integrity':{'status':'verified'},'file':entry})
            else:
                handler.send_bytes(200,raw,filename='native-evidence.bin' if 'download' in query else None)
            return True
    raise StoreError('NATIVE_ROUTE_NOT_FOUND','此原生执行接口未开放。',404)
