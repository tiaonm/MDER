# HTTP材料路由复用上层会话／同源／CSRF门；读取、准入、停止和显式核清分开。
"""HTTP-only routes behind existing same-origin/session/CSRF gate."""
from . import contracts as c
from .http_contracts import BODY_LIMIT
from .http_tasks import manager_for
from .http_versions import catalog
from .http_tool import inspect


# GET不派发任务；POST在服务准入锁下核停止状态和各自body预算，再转给具名管理方法。
def routes(handler, parts, key):
    if parts and parts[0]=='retests':
        from .http_retest_routes import routes as retests
        return retests(handler,parts[1:],key)
    if parts and parts[0]=='captures':
        from .capture_routes import routes as captures
        return captures(handler,parts[1:],key)
    manager = manager_for(handler.server)
    if handler.command == "GET":
        if parts == ["catalog"]:
            handler.send_json(200, {"engine": catalog(), "readiness": inspect(handler.server.root)})
        elif parts == ["sources"]:
            handler.send_json(200, {"items": manager.sources()})
        elif len(parts) == 2 and parts[0] == "sources":
            handler.send_json(200, manager.source_detail(parts[1]))
        elif len(parts) == 3 and parts[0] == "sources" and parts[2] == "material":
            source, _, raw = manager.store.source(parts[1])
            handler.send_bytes(200, raw, "application/json", filename=source["id"] + "-headers.har")
        elif parts == ["tasks"]:
            handler.send_json(200, {"items": manager.tasks()})
        elif len(parts) == 2 and parts[0] == "tasks":
            handler.send_json(200, manager.detail(parts[1]))
        elif len(parts) == 4 and parts[0] == "tasks" and parts[2] == "observations":
            handler.send_json(200, manager.observation(parts[1], parts[3]))
        elif len(parts) == 4 and parts[0] == "tasks" and parts[2] == "artifacts":
            handler.send_bytes(200, manager.download(parts[1], parts[3]), "application/octet-stream",
                               filename=parts[1] + "-" + parts[3])
        else:
            c.fail("HTTP_ROUTE", "HTTP材料接口不存在。", 404)
        return True
    if handler.command != "POST":
        c.fail("HTTP_METHOD", "HTTP材料只支持GET或明确POST操作。", 405)
    with handler.server.execution_admission_lock:
        if handler.server.stopping:
            c.fail("HTTP_STOPPING", "平台正在停止，没有接受新操作。", 503)
        if parts == ["sources"]:
            value = manager.create_source(handler.read_body(maximum=BODY_LIMIT), key)
            handler.send_json(201, value)
        elif len(parts) == 3 and parts[0] == "sources" and parts[2] == "confirm":
            handler.send_json(200, manager.approve(parts[1], handler.read_body(maximum=4096), key))
        elif parts == ["tasks"]:
            handler.send_json(202, manager.admit(handler.read_body(maximum=8192), key))
        elif len(parts) == 3 and parts[0] == "tasks" and parts[2] in {"stop", "reconcile"}:
            handler.send_json(200, manager.control(parts[1], handler.read_body(maximum=4096), key,
                                                 reconcile=parts[2] == "reconcile"))
        else:
            c.fail("HTTP_ROUTE", "HTTP材料接口不存在。", 404)
    return True

