# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
# 产品HTTP／数据库接线工程检查；会启动临时回环服务，注释任务不执行此入口。
"""D12 read-only real HTTP/DB wiring checks; never starts an execution."""
from datetime import datetime, timezone
from pathlib import Path
import json
import sys
import threading
import urllib.error
import urllib.request
import uuid

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from product_console.server import ConsoleServer
from product_console.store import Store
from verification.d11_lifecycle_checks import snapshots


# 读取前后数据库快照，所有创建请求均为拒绝分支；不启动原生执行任务。
def main():
    store=Store.from_root(ROOT,'D12工程检查')
    before=snapshots(store)
    server=ConsoleServer(('127.0.0.1',0),ROOT,store)
    thread=threading.Thread(target=server.serve_forever,daemon=True)
    thread.start()
    base=server.origin
    jar=__import__('http.cookiejar',fromlist=['CookieJar']).CookieJar()
    client=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    checks=[]
    # 未认证分支使用新客户端，不借已登录Cookie；HTTP错误仍作为响应供断言。
    def request(path,method='GET',body=None,headers=None,authenticated=True):
        data=None if body is None else json.dumps(body).encode()
        req=urllib.request.Request(base+path,data=data,method=method,headers=headers or {})
        try:
            response=(client if authenticated else urllib.request.build_opener()).open(req,timeout=15)
        except urllib.error.HTTPError as exc:
            response=exc
        raw=response.read()
        return response.status,json.loads(raw) if 'json' in response.headers.get('Content-Type','') else raw
    # 每项先记录再断言；失败经finally关闭自有临时服务。
    def check(name,condition):
        checks.append({'name':name,'passed':bool(condition)})
        if not condition:raise AssertionError(name)
    try:
        status,value=request('/api/runs',authenticated=False)
        check('unauthenticated_runs_rejected',status==401)
        status,raw=request('/')
        check('real_html_contains_native_host',status==200 and b'runs-root' in raw)
        status,session=request('/api/session')
        check('real_authenticated_session',status==200 and bool(session.get('csrf_token')))
        status,catalog=request('/api/execution/catalog')
        check('fixed_native_catalog',status==200 and len(catalog.get('targets',[]))==1 and catalog['targets'][0]['component_count']==165)
        check('other_methods_and_target_access_closed',catalog['other_methods_enabled'] is False and catalog['target_service_access'] is False)
        status,runs=request('/api/runs')
        check('native_list_real_database',status==200 and isinstance(runs.get('items'),list))
        status,value=request('/api/runs/not-a-uuid')
        check('invalid_run_id_rejected',status==404)
        status,value=request('/api/runs','POST',{}, {'Content-Type':'application/json'})
        check('native_write_requires_csrf',status==403)
        headers={'Content-Type':'application/json','X-Console-CSRF':session['csrf_token'],'Idempotency-Key':str(uuid.uuid4())}
        status,value=request('/api/executions','POST',{},headers)
        check('generic_execution_remains_closed',status==409 and value['error']['code']=='EXECUTION_DISABLED')
        status,value=request('/api/runs','POST',{},headers)
        check('invalid_or_unfrozen_create_rejected',status in (400,409,422) and value['error']['code'] in ('EXECUTION_BASELINE_REQUIRED','NATIVE_RUN_FIELDS'))
        # 错误Origin只发往本轮回环服务，用于验证写入边界，不访问该示例域名。
        headers['Origin']='http://example.invalid'
        status,value=request('/api/runs','POST',{},headers)
        check('cross_origin_write_denied',status==403)
        status,capabilities=request('/api/capabilities')
        check('only_dependency_candidate_may_open',status==200 and all(x['availability']=='关闭' for x in capabilities['items'] if x['id']!='d6-dependencies'))
        check('product_data_unchanged',snapshots(store)==before)
    finally:
        # 无论断言成功或失败均请求退出、关监听并等待线程，不把请求ACK当退出证明。
        server.shutdown();server.server_close();thread.join(5)
    directory=ROOT/'runtime/d12/product-checks'/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:8])
    directory.mkdir(parents=True)
    value={'passed':all(x['passed'] for x in checks),'checks':checks,'native_runs_created':0,'source_requests':0,'target_access':0}
    (directory/'result.json').write_text(json.dumps(value,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps({'result':str(directory/'result.json'),'passed':value['passed'],'checks':len(checks)},ensure_ascii=False))


if __name__=='__main__':main()
