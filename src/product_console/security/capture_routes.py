# 显式采集路由位于原会话／同源／CSRF边界后，GET不启动目标。
"""Explicit local capture operations behind the normal console session/CSRF gate."""
from . import contracts as c
from .capture_tasks import manager_for,readiness

# POST先核服务停止与body预算，再做具名准入／取消／核清；读取原件不重采。
def routes(handler,parts,key):
    manager=manager_for(handler.server)
    if handler.command=='GET':
        if parts==['catalog']:handler.send_json(200,readiness(handler.server.root))
        elif not parts:handler.send_json(200,{'items':manager.items()})
        elif len(parts)==1:handler.send_json(200,manager.detail(parts[0]))
        elif len(parts)==3 and parts[1]=='artifacts':
            handler.send_bytes(200,manager.download(parts[0],parts[2]),'application/octet-stream',filename=parts[0]+'-'+parts[2])
        else:c.fail('CAPTURE_ROUTE','不存在此采集接口。',404)
        return True
    if handler.command!='POST':c.fail('CAPTURE_METHOD','只接受读取或明确提交。',405)
    with handler.server.execution_admission_lock:
        if handler.server.stopping:c.fail('CAPTURE_STOPPING','平台正在停止。',503)
        body=handler.read_body(maximum=4096)
        if not parts:handler.send_json(202,manager.admit(body,key))
        elif len(parts)==2 and parts[1] in {'stop','reconcile'}:
            handler.send_json(200,manager.control(parts[0],body,key,reconcile=parts[1]=='reconcile'))
        else:c.fail('CAPTURE_ROUTE','不存在此采集接口。',404)
    return True
