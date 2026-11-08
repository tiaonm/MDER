# 安全中心业务分派层；同源／会话／CSRF由外层HTTP入口负责，本层按路径和方法选择既有服务。
# 目录、材料、任务、问题与复核分别接线；读取目录或完成选择不等于已经启动或验收某项方法。
"""Versioned intake and explicit OSV task routes, behind the same auth gate."""
from . import FRAMEWORK_VERSION
from .catalog import default_registry
from .contracts import LIMITS, policy, fail
from .projects import SecurityProjects
from .tasks import manager_for
from .findings import Findings
from .reviews import Reviews
from .calibrations import Calibrations
from .retests import Retests
from . import rule_pack, sql_rule_pack, process_crypto_rule_pack
from .http_versions import catalog as http_catalog

BASE = "/api/security/v1"


# 非本前缀返回False供其他路由继续；本前缀仅问题列表GET接受查询参数，其余附加查询直接拒绝。
def security_routes(handler, path, query, key):
    if path != BASE and not path.startswith(BASE + "/"):
        return False
    suffix = path[len(BASE):].strip("/").split("/")
    findings_list = len(suffix) == 3 and suffix[0] == "projects" and suffix[2] == "findings"
    engine_view = len(suffix) == 3 and suffix[0] == 'projects' and suffix[2] == 'engine-integration'
    if query and not (handler.command == "GET" and (findings_list or engine_view)):
        fail("QUERY", "只有只读问题列表接受已登记的筛选参数。")
    # M桥接层只读精确历史并显式准备交接，不把新算法尚未交付当成可运行。
    if len(suffix) >= 3 and suffix[0] == 'projects' and suffix[2] == 'engine-integration':
        from .engine_integration_routes import routes
        return routes(handler, suffix, query, key, manager_for(handler.server),
                      SecurityProjects(handler.server.root, handler.server.store))
    # HTTP材料及AI由各自路由完整处理；这些提前委托分支不经过下方主分支锁，写入约束由各自入口实施。
    if suffix[0] == "http":
        from .http_routes import routes
        return routes(handler, suffix[1:], key)
    if suffix[0] == 'ai':
        from .ai.routes import routes
        return routes(handler,suffix[1:],key)
    if len(suffix)>=3 and suffix[0]=='projects'and suffix[2]=='ai':
        from .ai.routes import routes
        return routes(handler,suffix[3:],key,snapshot=suffix[1])
    # 项目分析只读视图按已有任务取概要、章节或来源，不从这个入口提交新执行。
    if len(suffix)>=3 and suffix[0]=='projects' and suffix[2]=='analysis':
        if handler.command!='GET':fail('METHOD','项目分析视图只读；执行仍由显式原生任务入口提交。',405)
        from .project_analysis import ProjectAnalysisViews
        service=ProjectAnalysisViews(manager_for(handler.server),SecurityProjects(handler.server.root,handler.server.store))
        if len(suffix)==3:handler.send_json(200,service.overview(suffix[1]))
        elif len(suffix)==5 and suffix[4]=='download':handler.send_bytes(200,service.download(suffix[1],suffix[3]),'application/json',filename='project-analysis.json')
        elif len(suffix)==6 and suffix[4]=='source':handler.send_json(200,service.source(suffix[1],suffix[3],suffix[5]))
        elif len(suffix)==6:handler.send_json(200,service.section(suffix[1],suffix[3],suffix[4],suffix[5]))
        else:fail('ROUTE','项目分析视图路径无效。',404)
        return True
    registry = default_registry()
    if handler.command == "GET" and suffix == ["policy"]:
        handler.send_json(200, policy(handler.server.root,handler.server.store.workspace))
        return True
    # 目录保留旧通用execution_enabled声明与专用接线说明；登记、制品核对和当前具名任务准入不是同一事实。
    if handler.command == "GET" and suffix == ["catalog"]:
        handler.send_json(200, {"schema": FRAMEWORK_VERSION, "engines": registry.describe(),
                               "execution_enabled": False,
                               "execution_policy": "OSV显式v2在线确认；Semgrep显式v3本地确认；目录读取不启动执行",
                               "reserved_methods": [{"method": "dast", "engine": "zap", "stage": 8,
                                                     "registered": False, "implemented": False,
                                                     "note": "完整在线方法未接入；独立响应材料方法见http_material_method"}],
                               "http_material_method": http_catalog(),
                               "rule_packs": [rule_pack.inspect(handler.server.root), sql_rule_pack.inspect(handler.server.root), process_crypto_rule_pack.inspect(handler.server.root)],
                               "candidate_binding_sha256": sql_rule_pack.BINDING_SHA256,
                               "process_crypto_binding_sha256": process_crypto_rule_pack.BINDING_SHA256,
                               "rule_pack": {**rule_pack.inspect(handler.server.root), "implemented": True}})
        return True
    projects = SecurityProjects(handler.server.root, handler.server.store, registry)
    # 各类GET委托既有仓库／判定投影取回记录与原件，不因页面读取自动创建新任务或核清旧资源。
    if handler.command == "GET":
        if len(suffix)==4 and suffix[0]=='repairs' and suffix[2]=='source':
            raw,filename=Retests(Findings(manager_for(handler.server),projects)).source(suffix[1],suffix[3])
            handler.send_bytes(200,raw,'application/octet-stream',filename=filename)
        elif len(suffix)==2 and suffix[0]=='comparisons':
            handler.send_json(200,Retests(Findings(manager_for(handler.server),projects)).repository.get('comparison',suffix[1]))
        elif len(suffix)==5 and suffix[0]=='projects' and suffix[2]=='findings' and suffix[4]=='repairs':
            handler.send_json(200,Retests(Findings(manager_for(handler.server),projects)).context(suffix[1],suffix[3]))
        elif len(suffix) in {5,6} and suffix[:2] == ["calibration", "evaluations"] and suffix[3] == "cases" and (len(suffix)==5 or suffix[5]=="source"):
            service = Calibrations(Findings(manager_for(handler.server), projects))
            if len(suffix)==6:
                raw, filename = service.case_download(suffix[2], suffix[4])
                handler.send_bytes(200, raw, "application/octet-stream", filename=filename)
            else:
                handler.send_json(200, service.case_detail(suffix[2], suffix[4]))
        elif suffix == ["calibration", "catalog"]:
            handler.send_json(200, Calibrations(Findings(manager_for(handler.server), projects)).catalog())
        elif len(suffix) == 5 and suffix[0] == "projects" and suffix[2] == "findings" and suffix[4] == "assessment":
            handler.send_json(200, Reviews(Findings(manager_for(handler.server), projects)).detail(suffix[1], suffix[3]))
        elif len(suffix) == 5 and suffix[0] == "projects" and suffix[2] == "findings" and suffix[4] == "reviews":
            handler.send_json(200, Reviews(Findings(manager_for(handler.server), projects)).history(suffix[1], suffix[3]))
        # 只有问题列表把查询交给Findings继续校验；问题详情和原件下载仍绑定路径中的项目／问题／出现项。
        elif findings_list:
            handler.send_json(200, Findings(manager_for(handler.server), projects).list(suffix[1], query))
        elif len(suffix) == 4 and suffix[0] == "projects" and suffix[2] == "findings":
            handler.send_json(200, Findings(manager_for(handler.server), projects).detail(suffix[1], suffix[3]))
        elif (len(suffix) == 7 and suffix[0] == "projects" and suffix[2] == "findings"
              and suffix[4] == "occurrences" and suffix[6] == "source"):
            raw, filename = Findings(manager_for(handler.server), projects).source(suffix[1], suffix[3], suffix[5])
            handler.send_bytes(200, raw, "application/octet-stream", filename=filename)
        elif suffix == ["tasks"]:
            # 此GET分支只列台账；下方独立POST分支才按请求schema提交任务。
            handler.send_json(200, {"items": manager_for(handler.server).list()})
        elif len(suffix) == 2 and suffix[0] == "tasks":
            handler.send_json(200, manager_for(handler.server).detail(suffix[1]))
        elif len(suffix) == 3 and suffix[0] == "projects" and suffix[2] == "osv-readiness":
            handler.send_json(200, manager_for(handler.server).readiness(suffix[1]))
        elif len(suffix) == 3 and suffix[0] == "projects" and suffix[2] == "semgrep-readiness":
            handler.send_json(200, manager_for(handler.server).sast.readiness(suffix[1]))
        elif len(suffix) == 3 and suffix[0] == 'projects' and suffix[2] == 'native-readiness':
            handler.send_json(200, manager_for(handler.server).native.readiness(suffix[1]))
        elif len(suffix) == 4 and suffix[0] == "tasks" and suffix[2] == "artifacts":
            raw = manager_for(handler.server).download(suffix[1], suffix[3])
            handler.send_bytes(200, raw, "application/octet-stream", filename="security-" + suffix[3])
        elif suffix == ["projects"]:
            handler.send_json(200, {"items": projects.list()})
        elif len(suffix) == 2 and suffix[0] == "projects":
            handler.send_json(200, projects.detail(suffix[1]))
        elif len(suffix) == 2 and suffix[0] == "uploads":
            handler.send_json(200, projects.status(suffix[1]))
        else:
            fail("ROUTE", "安全框架接口不存在。", 404)
        return True
    if handler.command != "POST":
        fail("METHOD", "此安全框架接口不支持该HTTP方法。", 405)
    # 主POST分支共用服务级准入锁并检查stopping；具体来源、版本、字段和幂等仍由所委托服务重新核对。
    with handler.server.execution_admission_lock:
        if handler.server.stopping:
            fail("STOPPING", "控制台正在停止，未提交新操作。", 503)
        if len(suffix)==3 and suffix[0]=='repairs' and suffix[2]=='compare':
            handler.send_json(200,Retests(Findings(manager_for(handler.server),projects)).compare(suffix[1],handler.read_body(maximum=4096),key))
        elif len(suffix)==5 and suffix[0]=='projects' and suffix[2]=='findings' and suffix[4]=='repairs':
            handler.send_json(200,Retests(Findings(manager_for(handler.server),projects)).append(suffix[1],suffix[3],handler.read_body(maximum=24576),key))
        elif len(suffix) == 4 and suffix[:2] == ["calibration", "datasets"] and suffix[3] in {"import", "evaluate"}:
            service = Calibrations(Findings(manager_for(handler.server), projects))
            body = handler.read_body(maximum=8192)
            handler.send_json(200, service.import_dataset(suffix[2], body, key) if suffix[3] == "import" else service.evaluate(suffix[2], body, key))
        elif len(suffix) == 5 and suffix[0] == "projects" and suffix[2] == "findings" and suffix[4] == "reviews":
            handler.send_json(200, Reviews(Findings(manager_for(handler.server), projects)).append(suffix[1], suffix[3], handler.read_body(maximum=24576), key))
        # 选择接口仅返回与指定制品绑定的就绪／缺口信息，不能把选择响应当作已执行结果。
        elif len(suffix) == 3 and suffix[0] == "projects" and suffix[2] == "semgrep-selection":
            handler.send_json(200, manager_for(handler.server).sast.selected_readiness(suffix[1], handler.read_body(maximum=4096)))
        elif len(suffix) == 3 and suffix[0] == 'projects' and suffix[2] == 'native-selection':
            from . import contracts as c
            body = handler.read_body(maximum=4096)
            if type(body) is not dict: c.fail('FIELDS','选择请求必须是对应版本对象。')
            revision = None
            if body.get('schema') == 'security-native-select-request/v2':
                c.fields(body, {'schema','selected_rules','engine_revision'})
                revision = body['engine_revision']
                # HTTP外层与任务/容器共用封闭profile，不能把已登记I3挡在仍写死I2的路由之外。
                from .native_candidate import profile
                try: profile(revision)
                except ValueError: c.fail('NATIVE_REVISION','没有登记该候选版本。',409)
            else:
                c.fields(body, {'schema','selected_rules'}); c.schema(body['schema'],'security-native-select-request/v1')
            handler.send_json(200, manager_for(handler.server).native.readiness(suffix[1],body['selected_rules'],revision))
        elif suffix == ["uploads"]:
            handler.send_json(200, projects.begin(handler.read_body(maximum=LIMITS["manifest_bytes"]), key))
        elif len(suffix) == 3 and suffix[0] == "uploads" and suffix[2] == "files":
            handler.send_json(200, projects.upload_batch(suffix[1], handler.read_body(maximum=LIMITS["body_bytes"]), key))
        elif len(suffix) == 3 and suffix[0] == "uploads" and suffix[2] == "commit":
            handler.send_json(200, projects.commit(suffix[1], handler.read_body(maximum=4096), key))
        elif suffix == ["tasks"]:
            # 创建仅接受五种已登记schema，不自动升级旧请求；进入各自准入器前先核旧质量和旧原生占用。
            payload = handler.read_body(maximum=16384)
            if type(payload) is not dict or payload.get("schema") not in {"security-run-request/v2", "security-run-request/v3", "security-run-request/v4", "security-run-request/v5", "security-native-run-request/v1", "security-native-run-request/v2"}:
                fail("RUN_SCHEMA", "OSV使用v2在线确认，Semgrep使用v3本地确认；旧请求不自动升级。")
            from ..project_tests import has_retained_responsibility as old_quality
            from ..imported_tests import has_retained_responsibility as old_imported
            if old_quality(handler.server.root) or old_imported(handler.server.root):
                fail("LEGACY_ACTIVE", "旧项目任务活动或责任待核，不能另起安全任务。", 409)
            # 旧原生锁表有任一占用就拒绝另起安全任务，不能只看当前安全中心线程是否空闲。
            with handler.server.store.connect() as db:
                if db.execute("SELECT to_regclass('d12_core.locks') AS ref").fetchone()["ref"] and db.execute("SELECT 1 FROM d12_core.locks LIMIT 1").fetchone():
                    fail("LEGACY_NATIVE_ACTIVE", "旧原生任务占用尚未释放。", 409)
            manager = manager_for(handler.server)
            handler.send_json(202, manager.native.admit(payload,key) if payload['schema'] in ('security-native-run-request/v1','security-native-run-request/v2') else manager.sast.admit(payload, key) if payload["schema"] in {"security-run-request/v3", "security-run-request/v4", "security-run-request/v5"} else manager.admit(payload, key))
        # 停止和核清均为显式控制请求；HTTP回执本身不等于资源退出或责任已经释放。
        elif len(suffix) == 3 and suffix[0] == "tasks" and suffix[2] in {"stop", "reconcile"}:
            handler.send_json(200, manager_for(handler.server).control(suffix[1], handler.read_body(maximum=4096), key,
                              reconcile=suffix[2] == "reconcile"))
        else:
            fail("ROUTE", "安全框架接口不存在。", 404)
    return True
