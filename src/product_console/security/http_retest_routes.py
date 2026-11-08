# HTTP配置关系读取与显式提交路由，不把compare当成运行引擎。
"""Same session/origin/CSRF boundary as other HTTP material operations."""
from . import contracts as c,capture_revisions as revisions
from .http_retests import manager_for

# 写关系须走上层同源身份门及停止锁，读取旧关系不新建任务或隐式准备环境。
def routes(handler,parts,key):
    manager=manager_for(handler.server)
    if handler.command=='GET':
        if parts==['catalog']:handler.send_json(200,revisions.inspect(handler.server.root))
        elif parts==['repairs']:handler.send_json(200,{'items':manager.records.items('repairs')})
        elif len(parts)==2 and parts[0]=='repairs':handler.send_json(200,manager.detail(parts[1]))
        elif len(parts)==2 and parts[0]=='comparisons':handler.send_json(200,manager.records.get('comparisons',parts[1]))
        else:c.fail('HTTP_RETEST_ROUTE','不存在此HTTP配置复测接口。',404)
        return True
    if handler.command!='POST':c.fail('HTTP_RETEST_METHOD','只接受读取或明确提交关系。',405)
    with handler.server.execution_admission_lock:
        if handler.server.stopping:c.fail('HTTP_RETEST_STOPPING','平台正在停止。',503)
        payload=handler.read_body(maximum=8192)
        if parts==['repairs']:handler.send_json(201,manager.create(payload,key))
        elif len(parts)==3 and parts[0]=='repairs' and parts[2]=='compare':handler.send_json(201,manager.compare(parts[1],payload,key))
        else:c.fail('HTTP_RETEST_ROUTE','不存在此HTTP配置复测接口。',404)
    return True
