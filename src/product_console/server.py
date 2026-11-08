# 同源单操作员HTTP边界：静态入口引导会话，其余API经身份、输入、并发和业务路由门。
# 本模块串接多个阶段的能力，通用execution_enabled=False不能被读成所有专用执行都关闭。
"""Bounded loopback HTTP entry point for the D9 local single-operator console."""
from __future__ import annotations

import argparse
import errno
from copy import deepcopy
import getpass
import hashlib
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import threading
import time
import uuid
from urllib.parse import parse_qs, unquote, urlsplit

import psycopg
import psutil

from . import __version__
from . import history
from . import history_presentation as presentation
from .store import Store, StoreError
from .plans import PlanRepository
from .plan_references import PlanReferenceRepository
from .execution_routes import native_routes, manager_for
from .execution_activation import execution_status
from .project_tests import project_test_routes, manager_for as project_tests_for
from .local_projects import local_project_routes
from .project_environments import project_environment_routes
from .project_planning import project_planning_routes
from .imported_tests import imported_test_routes, manager_for as imported_tests_for
from .material_reviews import material_review_routes
from .material_review_plans import material_review_plan_routes
from .supplemental_planning import supplemental_routes
from .followups import followup_routes
from .joint_delivery import joint_delivery_routes
from .security.routes import security_routes
from .security.task_records import has_retained_responsibility as security_responsibility


CAPABILITIES = [
    {"id": "d4-pytest", "name": "质量：指定pytest / JUnit", "domain": "quality", "implementation": "已实现", "validation": "限定范围已验证", "scope": "两个固定项目各1个指定测试方法；全量节点分母未登记"},
    {"id": "d4-openapi", "name": "质量：所选接口契约", "domain": "quality", "implementation": "已实现", "validation": "限定范围已验证", "scope": "两个固定项目各1个所选操作；不是全API覆盖"},
    {"id": "d4-flow", "name": "质量：具名业务流程", "domain": "quality", "implementation": "已实现", "validation": "限定范围已验证", "scope": "InvenTree与Paperless指定流程和首项目绑定复测"},
    {"id": "d6-dependencies", "name": "安全：依赖公告匹配", "domain": "security", "implementation": "外部分析器已实现；原生适配未实现", "validation": "限定范围已验证", "scope": "既有PyPI组件与固定公告来源；版本命中保留原义"},
    {"id": "d7-method", "name": "安全：SQLi 布尔验证（合成靶场）", "domain": "security", "implementation": "外部工具已实现；原生适配未实现", "validation": "限定范围已验证", "scope": "自建SQLite单输入点，依赖目标侧trace；不外推黑盒"},
    {"id": "d8-method", "name": "安全：会话失效验证（合成靶场）", "domain": "security", "implementation": "本地工具已实现；原生适配未实现", "validation": "限定范围已验证", "scope": "本地Windows限定配置四例，10月26日复验；依赖目标侧审计"},
    {"id": "b017", "name": "安全：无插桩黑盒方法", "domain": "security", "implementation": "未实现", "validation": "未验证", "scope": "既有受控样例不能替代；尚未开放"},
]
for _capability in CAPABILITIES:
    _capability.update(availability="关闭", reason="本轮开放登记、计划草稿与历史查询；目标执行入口关闭。")


# 复制历史能力表后叠加已接入的专用入口；依赖能力的当前开放状态还要核实际冻结门。
# 只形成显示数据，不因页面取目录而准入或派发任务。
def capabilities_for(root):
    values = deepcopy(CAPABILITIES)
    values.append({"id": "d18-imported-pytest", "name": "质量：导入项目原有测试", "domain": "quality",
        "implementation": "已实现", "validation": "限定导入快照；实际结果以本次任务原件为准", "availability": "限定开放",
        "scope": "已批准tutorial原字节快照，绑定画像计划和环境修订；其他项目仍需适配。",
        "reason": "从导入项目详情发起，先核依赖与实际隔离，结果、停止和清理分别留存。"})
    values.append({"id": "d14-upstream-pytest", "name": "质量：Flaskr项目原有测试", "domain": "quality",
                   "implementation": "已实现", "validation": "固定来源与原测试已验证；本轮接线另行验收",
                   "availability": "限定开放", "scope": "仅已登记的固定Flaskr源码和准备镜像；原24项pytest，外部项目测试任务。",
                   "reason": "从测试任务页发起；须通过当前项目版本、冻结字节和镜像就绪校验。其他项目与方法未开放，安全检查本批不执行。"})
    status = execution_status(root)
    for value in values:
        if value["id"] == "d6-dependencies":
            value.update(implementation="原生适配已实现", validation="当前候选版本待本轮验证",
                         availability="限定开放" if status["execution_available"] else "关闭",
                         reason=status.get("blocked_reason") or "仅固定 InvenTree 依赖清单；正式安全判定与独立复核未完成。",
                         scope="固定165项依赖清单；实时查询OSV，结果保存为原生Observation；不访问目标服务。")
    return values


# 复用StoreError的业务码/消息/HTTP状态，使输入拒绝和仓储拒绝走同一响应通道。
class APIError(StoreError):
    pass


# 只识别传输层断连/超时；业务异常不能借此静默吞掉或改成成功。
def peer_disconnect(error):
    """Transport-only use; never use this predicate to suppress business errors."""
    return (isinstance(error, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError))
            or isinstance(error, OSError) and (getattr(error, 'winerror', None) in {10053, 10054, 10058, 10060}
                or error.errno in {errno.EPIPE, errno.ECONNRESET, errno.ECONNABORTED, errno.ETIMEDOUT}))


# 携带传输错误及发生阶段，供外层安全记录，不包含请求正文或会话值。
class RequestDisconnected(Exception):
    # 保留原传输异常和阶段标记，避免日志为定位问题去复制敏感请求。
    def __init__(self, error, stage):
        self.error, self.stage = error, stage


# 仅解析UTF-8对象；拒绝重复键、非有限常量、非对象及递归解析失败，统一返回输入错误。
def strict_json(raw):
    # 保留重复键检测机会，避免json.loads默认后值覆盖前值使请求含义不唯一。
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate")
            result[key] = value
        return result
    # 明确拒绝NaN/Infinity等扩展常量，保持JSON与后续摘要/数据库语义一致。
    def reject(value):
        raise ValueError("nonfinite")
    try:
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=reject)
        if type(result) is not dict:
            raise ValueError("not an object")
        return result
    except (ValueError, UnicodeError, RecursionError):
        raise APIError("INVALID_JSON", "请求需要有效的UTF-8 JSON对象。") from None


# 从当前OS登录环境取得默认提交者，不从请求正文接受任意actor身份。
def actor_name():
    return getpass.getuser()


# 只绑定回环地址；持有各专用管理器、共享派发锁及活动请求计数，不是多租户认证服务。
class ConsoleServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False
    request_queue_size = 16

    # 先确认产品库健康，再为本次进程生成会话/CSRF和实例ID；锁与计数在接受请求前就绪。
    def __init__(self, address, root, store=None):
        if address[0] != "127.0.0.1":
            raise ValueError("D9_LOOPBACK_REQUIRED")
        self.root = Path(root).resolve()
        self.store = store or Store.from_root(self.root, actor_name())
        self.store.healthy()
        self.session = secrets.token_urlsafe(32)
        self.csrf = secrets.token_urlsafe(32)
        self.instance_id = str(uuid.uuid4())
        self.process_identity = {"pid": os.getpid(), "create_time": psutil.Process().create_time(), "instance_id": self.instance_id}
        self.limiter = threading.BoundedSemaphore(16)
        self.request_condition = threading.Condition()
        self.active_requests = 0
        self.stopping = False
        self.execution_manager_lock = threading.Lock()
        self.execution_admission_lock = threading.RLock()
        self.execution_manager = None
        self.project_test_manager_lock = threading.Lock()
        self.project_test_manager = None
        self.imported_test_manager_lock = threading.Lock()
        self.imported_test_manager = None
        self.security_task_manager_lock = threading.Lock()
        self.security_task_manager = None
        self.ai_manager = None
        super().__init__(address, Handler)
        self.origin = f"http://127.0.0.1:{self.server_port}"
        self.authorities = {f"127.0.0.1:{self.server_port}", f"localhost:{self.server_port}"}

    # 给每个已接受套接字设10秒I/O超时，避免请求线程无限等待客户端。
    def get_request(self):
        sock, address = super().get_request()
        sock.settimeout(10)
        return sock, address

    # 停止阶段按单调时钟有界等待活动请求归零；返回布尔事实，不因超时假装排空。
    def drain(self, timeout=15):
        deadline = time.monotonic() + timeout
        with self.request_condition:
            while self.active_requests and time.monotonic() < deadline:
                self.request_condition.wait(max(0.01, deadline - time.monotonic()))
            return self.active_requests == 0


# HTTP动词统一进入handle_request；响应开始、传输失败与业务失败分开处理。
class Handler(BaseHTTPRequestHandler):
    server_version = "D9Console/" + __version__
    sys_version = ""
    protocol_version = "HTTP/1.0"

    # 关闭当前连接，只记阶段及错误类型/数值，不记URL、正文或秘密；不推断事务回滚。
    def disconnected(self, error, stage):
        self.close_connection = True
        # No URL/query/body/session values; a disconnect is not a successful
        # response or evidence that a submitted operation was rolled back.
        self.log_message('client_disconnect stage=%s error=%s errno=%s winerror=%s', stage,
                         type(error).__name__, getattr(error, 'errno', None), getattr(error, 'winerror', None))

    # 覆盖标准库读头/flush等外围断连，并让非传输错误保持可见；每次请求重置响应起始标记。
    def handle_one_request(self):
        self._response_started = False
        try:
            super().handle_one_request()
        except RequestDisconnected as exc:
            self.disconnected(exc.error, exc.stage)
        except OSError as exc:
            # Header reads and final flush are performed by the stdlib, outside
            # handle_request. Application exceptions are handled there first.
            if not peer_disconnect(exc):
                raise
            self.disconnected(exc, 'request_io')

    # 收尾flush也可能断连；只处理已识别的传输异常，其余继续抛出。
    def finish(self):
        try:
            super().finish()
        except OSError as exc:
            if not peer_disconnect(exc):
                raise
            self.disconnected(exc, 'finish_io')

    # 把正文读取的传输异常加阶段包装，业务长度/格式校验仍由read_body负责。
    def read_transport(self, size):
        try:
            return self.rfile.read(size)
        except OSError as exc:
            if peer_disconnect(exc):
                raise RequestDisconnected(exc, 'body_read') from None
            raise

    # 一旦响应已开始就不发送第二份HTTP头；只关闭连接并留有限日志。
    def error_response(self, status, value):
        if getattr(self, '_response_started', False):
            self.close_connection = True
            self.log_error('response_already_started error_status=%s; no second response', status)
            return
        self.send_json(status, value)

    # 与POST/PUT/DELETE共用认证、限流、输入和异常处理入口，避免各动词旁路。
    def do_GET(self):
        self.handle_request()

    # 写入仍经共享派发锁和路由内门禁；此包装自身不创建任务。
    def do_POST(self):
        self.handle_request()

    # 编辑请求沿公共入口处理，具体版本条件由对应仓储核验。
    def do_PUT(self):
        self.handle_request()

    # 解除关联等删除动作沿公共入口处理，不直接删除原证据。
    def do_DELETE(self):
        self.handle_request()

    # 不提供跨源预检入口，明确返回405而非放宽CORS。
    def do_OPTIONS(self):
        self.send_json(405, {"error": {"code": "METHOD_DENIED", "message": "未开放跨源或OPTIONS请求。"}})

    # 统一禁缓存、禁类型嗅探并使用同源CSP；文件和JSON响应均沿同一头策略。
    def headers_common(self, kind, size):
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(size))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'")

    # 在写头前锁存响应开始；可选首页会话Cookie或固定下载名，不反射宿主路径为下载名。
    def send_bytes(self, status, data, kind="application/octet-stream", *, cookie=False, filename=None):
        self._response_started = True
        stage = 'headers_write'
        try:
            self.send_response(status)
            self.headers_common(kind, len(data))
            if cookie:
                self.send_header("Set-Cookie", f"d9_session={self.server.session}; HttpOnly; SameSite=Strict; Path=/")
            if filename:
                # Use a fixed ASCII disposition. Original path is available as metadata.
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            stage = 'body_write'
            self.wfile.write(data)
        except OSError as exc:
            if peer_disconnect(exc):
                raise RequestDisconnected(exc, stage) from None
            raise

    # UTF-8紧凑序列化并拒绝NaN，再复用字节响应，保持Content-Length对应真实字节数。
    def send_json(self, status, value):
        raw = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
        self.send_bytes(status, raw, "application/json; charset=utf-8")

    # 会话令牌用常量时间比较；非GET另核可用Origin和CSRF，不能只相信loopback地址。
    def authenticate(self):
        if self.headers.get("Sec-Fetch-Site") == "cross-site":
            raise APIError("CROSS_ORIGIN_DENIED", "仅允许本地控制台的同源请求。", 403)
        jar = cookies.SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie", ""))
        except cookies.CookieError:
            raise APIError("SESSION_REQUIRED", "请从本地控制台入口重新打开。", 401) from None
        token = jar.get("d9_session")
        if not token or not secrets.compare_digest(token.value, self.server.session):
            raise APIError("SESSION_REQUIRED", "会话已失效，请刷新本地控制台。", 401)
        if self.command != "GET":
            origin = self.headers.get("Origin")
            if origin and origin not in {self.server.origin, self.server.origin.replace("127.0.0.1", "localhost")}:
                raise APIError("CROSS_ORIGIN_DENIED", "仅允许本地控制台的同源请求。", 403)
            if not secrets.compare_digest(self.headers.get("X-Console-CSRF", ""), self.server.csrf):
                raise APIError("CSRF_REQUIRED", "请求缺少本地会话令牌，请刷新页面。", 403)

    # 拒绝分块、非法长度、非JSON及不完整正文；上界由调用方按业务契约指定。
    # 轻微超限只作有界排空便于返回413，不解析/保存被拒正文，大幅超限立即拒绝。
    def read_body(self, maximum=32768):
        if self.headers.get("Transfer-Encoding"):
            raise APIError("BODY_ENCODING_DENIED", "不接受分块请求。")
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise APIError("BODY_LENGTH", "请求长度无效。") from None
        if not 0 <= size <= maximum:
            # Drain only a small, bounded excess so ordinary clients can read
            # the explicit 413 instead of a TCP reset while still transmitting.
            # Larger bodies are rejected immediately; none are parsed/stored.
            if maximum < size <= maximum + 65536:
                remaining=size
                while remaining:
                    chunk=self.read_transport(min(65536,remaining))
                    if not chunk:
                        break
                    remaining-=len(chunk)
            raise APIError("BODY_LIMIT", f"请求超过{maximum // 1024}KiB限制。", 413)
        if self.headers.get_content_type() != "application/json":
            raise APIError("CONTENT_TYPE", "写入需要application/json。", 415)
        raw = self.read_transport(size)
        if len(raw) != size:
            raise APIError("BODY_INCOMPLETE", "请求内容未完整送达。")
        return strict_json(raw or b"{}")

    # 先取并发名额并登记活动请求，再核Host/路径；固定静态入口之外才进入认证API。
    # POST持统一可重入派发锁，使跨引擎互斥检查和具体准入处于同一临界区。
    # finally总归还请求计数/名额；业务码、DB未知和内部异常分别映射，禁止泄漏私有堆栈。
    def handle_request(self):
        if not self.server.limiter.acquire(blocking=False):
            self.send_json(503, {"error": {"code": "BUSY", "message": "本地控制台繁忙，请稍后重试。"}})
            return
        with self.server.request_condition:
            if self.server.stopping:
                self.server.limiter.release()
                self.send_json(503, {"error": {"code": "STOPPING", "message": "控制台正在停止，请等待后再操作。"}})
                return
            self.server.active_requests += 1
        try:
            if self.headers.get("Host") not in self.server.authorities:
                raise APIError("HOST_DENIED", "仅允许本地控制台地址。", 403)
            target = urlsplit(self.path)
            if target.scheme or target.netloc or len(target.path) > 1024:
                raise APIError("PATH_DENIED", "路径无效。", 400)
            path = unquote(target.path)
            static_files = {
                "/": ("index.html", "text/html"), "/index.html": ("index.html", "text/html"),
                "/app.js": ("app.js", "text/javascript"), "/style.css": ("style.css", "text/css"),
                "/static/app.js": ("app.js", "text/javascript"), "/static/style.css": ("style.css", "text/css"),
                "/static/materials.js": ("materials.js", "text/javascript"),
                "/static/ledger.js": ("ledger.js", "text/javascript"),
                "/static/materials.css": ("materials.css", "text/css"),
                "/static/materials.js.LEGAL.txt": ("materials.js.LEGAL.txt", "text/plain"),
                "/materials": ("material-demo.html", "text/html"),
                "/security": ("security.html", "text/html"),
                "/static/security.js": ("security.js", "text/javascript"),
                "/static/security.css": ("security.css", "text/css"),
                "/static/security.js.LEGAL.txt": ("security.js.LEGAL.txt", "text/plain"),
            }
            if self.command == "GET" and path in static_files:
                name, kind = static_files[path]
                data = (Path(__file__).parent / "static" / name).read_bytes()
                self.send_bytes(200, data, kind + "; charset=utf-8", cookie=name in {"index.html", "security.html"})
                return
            self.authenticate()
            if self.command == "POST":
                # Keep cross-engine checks and legacy admission in one common
                # critical section; each existing inner lock is reentrant.
                with self.server.execution_admission_lock:
                    self.route(path, parse_qs(target.query))
            else:
                self.route(path, parse_qs(target.query))
        except (StoreError, history.HistoryError) as exc:
            self.error_response(getattr(exc, "status", 422), {"error": {"code": exc.code, "message": exc.message}})
        except psycopg.Error:
            self.error_response(503, {"error": {"code": "DATABASE_UNAVAILABLE", "message": "D9数据库不可用，本次操作未确认；可使用同一幂等键重试。"}})
        except RequestDisconnected:
            raise
        except Exception as exc:
            # Do not disclose DSNs, credentials, source file contents or local tracebacks.
            self.log_error("request failed: %s", type(exc).__name__)
            self.error_response(500, {"error": {"code": "INTERNAL_ERROR", "message": "本地请求失败；未将此状态标记为成功。"}})
        finally:
            with self.server.request_condition:
                self.server.active_requests -= 1
                self.server.request_condition.notify_all()
            self.server.limiter.release()

    # 按专用路由优先分发；返回True意味着已负责响应，不继续跌入后续默认分支。
    # 计划/历史/文件都是资料路径；原生或项目任务各有自己的授权/冻结门，通用executions仍拒绝。
    # 关闭只锁存stopping并异步调用shutdown；真实排空/退出journal由主循环finally完成。
    def route(self, path, query):
        store = self.server.store
        key = self.headers.get("Idempotency-Key")
        if self.command == "POST" and path in {"/api/imported-tests", "/api/project-tests", "/api/runs"}:
            with self.server.execution_admission_lock:
                from .security.ai.routes import manager_for as ai_for
                if ai_for(self.server).has_active():
                    raise APIError('AI_REVIEW_ACTIVE','AI任务仍活动或退出待核；请先取消并核实收尾，不能停止数据库。',409)
                if security_responsibility(self.server.root):
                    raise APIError("SECURITY_TASK_ACTIVE", "安全任务活动或停止/清理待核，不能创建其他任务。", 409)
        if security_routes(self, path, query, key):
            return
        if joint_delivery_routes(self, path, query, key):
            return
        if followup_routes(self, path, query, key):
            return
        if supplemental_routes(self, path, query, key):
            return
        if material_review_plan_routes(self, path, query, key):
            return
        if material_review_routes(self, path, query, key):
            return
        if imported_test_routes(self, path, query):
            return
        if self.command == "POST" and path in {"/api/project-tests", "/api/runs"}:
            with self.server.execution_admission_lock:
                if imported_tests_for(self.server).has_active():
                    raise APIError("IMPORTED_TEST_ACTIVE", "导入项目测试活动或责任待核，暂不能创建其他任务。", 409)
                if project_test_routes(self, path, query) or native_routes(self, path, query):
                    return
        if project_planning_routes(self, path, query):
            return
        if project_environment_routes(self, path, query):
            return
        if local_project_routes(self, path, query):
            return
        if project_test_routes(self, path, query):
            return
        if native_routes(self, path, query):
            return
        if path.startswith("/api/executions"):
            raise APIError("EXECUTION_DISABLED", "通用执行入口关闭；仅固定依赖清单可通过原生依赖任务入口执行。", 409)
        if path == "/api/plans" or path.startswith("/api/plans/"):
            plans = PlanRepository(store, capabilities_for(self.server.root))
            parts = path.strip("/").split("/")
            if len(parts) >= 4 and parts[3] == "references":
                revision = query.get("revision", [None])[0]
                version = query.get("reference_version", [None])[0]
                if revision is None or not revision.isdigit() or not 0 < int(revision) <= 100000:
                    raise APIError("REVISION_INVALID", "请指定有效的计划内容版本。")
                if version is not None and (not version.isdigit() or not 0 <= int(version) <= 100000):
                    raise APIError("REFERENCE_VERSION_INVALID", "历史引用集版本无效。")
                revision = int(revision)
                version = int(version) if version is not None else None
                refs = PlanReferenceRepository(store, self.server.root)
                if len(parts) == 4:
                    if self.command == "GET":
                        self.send_json(200, refs.get(parts[2], revision, version))
                        return
                    if self.command == "PUT":
                        if version is not None:
                            raise APIError("REFERENCE_VERSION_INVALID", "保存时请使用正文中的并发版本条件。")
                        self.send_json(200, refs.put(parts[2], revision, self.read_body(maximum=524288), key))
                        return
                elif len(parts) == 5 and self.command == "GET":
                    if parts[4] == "versions":
                        self.send_json(200, {"items":refs.versions(parts[2], revision)})
                        return
                    if parts[4] == "export":
                        value = refs.export(parts[2], revision, version)
                        raw = json.dumps(value,ensure_ascii=False,allow_nan=False,indent=2).encode("utf-8")
                        self.send_bytes(200, raw, "application/json; charset=utf-8", filename="plan-history-reference.json")
                        return
                raise APIError("NOT_FOUND", "历史参考接口不存在。", 404)
            if len(parts) == 2:
                if self.command == "GET":
                    values = plans.list(query.get("subject_id", [None])[0], query.get("kind", [None])[0])
                    for value in values:
                        value["subject_display_name"] = presentation.present_subject({"name":value["subject_name"]})["display_name"]
                    self.send_json(200, {"items": values})
                    return
                if self.command == "POST":
                    self.send_json(201, plans.create(self.read_body(maximum=524288), key))
                    return
            elif len(parts) == 3:
                if self.command == "GET":
                    revision = query.get("revision", [None])[0]
                    if revision is not None:
                        if not revision.isdigit() or not 0 < int(revision) <= 100000:
                            raise APIError("REVISION_INVALID", "计划版本无效。")
                        revision = int(revision)
                    value = plans.detail(parts[2], revision)
                    value["subject_display_name"] = presentation.present_subject(value["revision"]["subject_snapshot"])["display_name"]
                    self.send_json(200, value)
                    return
                if self.command == "PUT":
                    self.send_json(200, plans.update(parts[2], self.read_body(maximum=524288), key))
                    return
            elif len(parts) == 4:
                if parts[3] == "revisions" and self.command == "GET":
                    self.send_json(200, {"items": plans.revisions(parts[2])})
                    return
                if parts[3] == "reviews" and self.command == "POST":
                    self.send_json(200, plans.review(parts[2], self.read_body(maximum=524288), key))
                    return
            raise APIError("NOT_FOUND", "计划接口不存在，执行入口保持关闭。", 404)
        if self.command == "POST" and path == "/api/local/shutdown":
            self.read_body()
            if not key:
                raise APIError("IDEMPOTENCY_REQUIRED", "管理请求需要Idempotency-Key。")
            with self.server.execution_admission_lock:
                if security_responsibility(self.server.root):
                    raise APIError("SECURITY_TASK_ACTIVE", "安全任务活动或清理待核，先停止/核对任务，不能停止平台。", 409)
                if project_tests_for(self.server).has_active():
                    raise APIError("PROJECT_TEST_ACTIVE", "项目测试仍在运行或状态待确认；先处理任务，不能停止服务或数据库。", 409)
                if imported_tests_for(self.server).has_active():
                    raise APIError("IMPORTED_TEST_ACTIVE", "导入项目测试仍活动或收尾待核，不能停止服务或数据库。", 409)
                if manager_for(self.server).has_active():
                    raise APIError("NATIVE_EXECUTION_ACTIVE", "原生任务仍在运行、清理或状态待确认；先处理任务，不能停止数据库。", 409)
                with self.server.request_condition:
                    self.server.stopping = True
            self.send_json(200, {"stopping": True, "target_execution": False})
            threading.Thread(target=self.server.shutdown, daemon=True).start()
        elif self.command == "GET" and path == "/api/session":
            self.send_json(200, {"version": __version__, "workspace": store.workspace,
                                 "workspace_label": getattr(self.server,"workspace_label",self.server.root.name), "actor": store.actor,
                                 "profile": "d9-local-single-operator", "csrf_token": self.server.csrf,
                                 "execution_enabled": False, **self.server.process_identity})
        elif self.command == "GET" and path == "/api/health":
            self.send_json(200, {**store.healthy(), "execution_enabled": False, "version": __version__,
                                 "workspace": store.workspace, **self.server.process_identity})
        elif path == "/api/subjects" and self.command == "GET":
            self.send_json(200, {"items": [presentation.present_subject(item) for item in store.subjects()]})
        elif path == "/api/subjects" and self.command == "POST":
            self.send_json(201, store.create_subject(self.read_body(), key))
        elif path == "/api/sources" and self.command == "GET":
            self.send_json(200, {"items": [presentation.present_source(item) for item in history.catalog(self.server.root)]})
        elif path == "/api/imports" and self.command == "POST":
            body = self.read_body()
            if set(body) != {"source_id"} or not isinstance(body["source_id"], str):
                raise APIError("SOURCE_REQUIRED", "请选择已登记的历史来源。")
            bundle = history.load_source(self.server.root, body["source_id"])
            self.send_json(200, store.import_source(bundle, key))
        elif path == "/api/history" and self.command == "GET":
            domain = query.get("domain", [None])[0]
            if domain not in (None, "quality", "security"):
                raise APIError("DOMAIN_INVALID", "请选择质量或安全中心。")
            records = store.histories(query.get("subject_id", [None])[0], domain)
            # The current package state is checked again, not inferred from import-time success.
            integrity_cache = {}
            presentation_cache = {}
            for record in records:
                source_id = record["source_id"]
                if source_id not in integrity_cache:
                    integrity_cache[source_id] = source_integrity(self.server.root, source_id)
                record["integrity"] = integrity_cache[source_id]
                # Keep list responses small while allowing original-id searches.
                full_record = store.history(record["id"])["record"]
                details = full_record.get("details", {})
                record["presentation"] = presentation.presentation_for(self.server.root, full_record, presentation_cache)
                source_item = details.get("source_item", {})
                record["original_source_id"] = record.get("native_run_id") or details.get("source_batch_id") or source_item.get("source_batch_id") or source_item.get("analysis_id")
            self.send_json(200, {"items": records})
        elif path == "/api/capabilities" and self.command == "GET":
            self.send_json(200, {"items": capabilities_for(self.server.root)})
        else:
            parts = path.strip("/").split("/")
            if len(parts) >= 3 and parts[:2] == ["api", "subjects"]:
                if len(parts) == 3 and self.command == "PUT":
                    self.send_json(200, store.update_subject(parts[2], self.read_body(), key))
                    return
                if len(parts) == 4 and parts[3] == "history" and self.command == "POST":
                    body = self.read_body()
                    if set(body) != {"record_id"} or not isinstance(body["record_id"], str):
                        raise APIError("RECORD_REQUIRED", "请选择历史记录。")
                    self.send_json(200, store.associate(parts[2], body["record_id"], key))
                    return
                if len(parts) == 5 and parts[3] == "history" and self.command == "DELETE":
                    self.read_body()
                    self.send_json(200, store.associate(parts[2], parts[4], key, remove=True))
                    return
            if len(parts) >= 3 and parts[:2] == ["api", "history"] and self.command == "GET":
                item = store.history(parts[2])
                if len(parts) == 4 and parts[3] == "plan-references":
                    self.send_json(200, {"items":PlanReferenceRepository(store, self.server.root).reverse(parts[2]), "reference_only":True})
                    return
                if len(parts) == 3:
                    item["integrity"] = source_integrity(self.server.root, item["record"]["source_id"])
                    item["record"]["integrity"] = item["integrity"]
                    item["record"] = presentation.present_record(self.server.root, item["record"])
                    self.send_json(200, item)
                    return
                if len(parts) == 4 and parts[3] == "package":
                    data = history.read_package(self.server.root, item["record"]["source_id"])
                    self.send_bytes(200, data, "application/zip", filename="historical-evidence.zip")
                    return
                if len(parts) in (5, 6) and parts[3] == "files":
                    entry = next((f for f in item["files"] if f["id"] == parts[4]), None)
                    if entry is None:
                        raise APIError("FILE_NOT_FOUND", "本条历史记录没有这个证据成员。", 404)
                    data = history.read_file(self.server.root, item["record"]["source_id"], entry)
                    if len(parts) == 6 and parts[5] == "preview":
                        text = data[:262144].decode("utf-8", errors="replace")
                        self.send_json(200, {"text": text, "truncated": len(data) > 262144, "integrity": "verified"})
                    elif len(parts) == 5:
                        self.send_bytes(200, data, filename="evidence" + (Path(entry["path"]).suffix if Path(entry["path"]).suffix.isascii() else ".bin"))
                    else:
                        raise APIError("NOT_FOUND", "接口不存在。", 404)
                    return
            raise APIError("NOT_FOUND", "接口不存在。", 404)


# 回看时重新核原来源字节；摘要完整性与客户下载资格是两个事实，过期导出不自动等于原件损坏。
def source_integrity(root, source_id):
    try:
        # Byte integrity and customer-download eligibility are separate facts.
        # Retiring an unsafe old export must not mark preserved bytes corrupt.
        history._verified(root, source_id)
        return "verified"
    except history.HistoryError as exc:
        code = exc.code.lower()
        if "missing" in code or "not_found" in code:
            return "missing"
        if "digest" in code or "changed" in code or "hash" in code:
            return "digest_mismatch"
        return "unsupported"


# 构造实例后先恢复AI责任而不自动派发旧任务；结束时关闭AI、监听并有界排空。
# 退出证明以独占新文件、flush和fsync持久化；排空未确认以非零退出保留失败。
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    from workspace_layout import workspace_root
    parser.add_argument("--root", type=Path, default=workspace_root(__file__))
    parser.add_argument("--port", type=int, default=18769)
    args = parser.parse_args()
    server = ConsoleServer(("127.0.0.1", args.port), args.root)
    from .security.ai.routes import manager_for as ai_for
    ai_for(server).recover()
    print(json.dumps({"url": server.origin, "version": __version__, "execution_enabled": False}, ensure_ascii=False), flush=True)
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        if server.ai_manager is not None:
            server.ai_manager.close()
        server.server_close()
        drained = server.drain()
        directory = args.root / "runtime/d9/http-exits"
        directory.mkdir(parents=True, exist_ok=True)
        with (directory / (server.instance_id + ".json")).open("x", encoding="utf-8") as stream:
            json.dump({**server.process_identity, "requests_drained": drained,
                       "active_requests": server.active_requests, "listener_closed": True,
                       "recorded_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat()}, stream)
            stream.flush()
            os.fsync(stream.fileno())
        if not drained:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
