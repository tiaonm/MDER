# HTTP材料分析任务的接入、执行与证据定位；读取材料不自动重放HTTP，独立采集来源另核原件绑定。
"""Explicit user-admitted passive HTTP tasks. Reads never start or reconcile resources."""
from copy import deepcopy
from pathlib import Path
import re
import threading
import time
import uuid
from ..local_projects import ordinary, save_new, read_json
from ..store import timestamp
from . import contracts as c
from . import http_contracts as hc
from . import http_store as hs
from . import http_tool as tool
from .http_versions import MATERIAL_PROFILE, recipe
from .adapters.osv import strict_json
from .adapters.http_materials import HTTPMaterialsAdapter, require_current_plan
from .http_header_checks import evaluate as evaluate_headers
from .docker_cli import DockerCommands
from .osv_tool import file_sha
from .semgrep_container import absent

ARTIFACTS = {"input.har", "source.json", "plan.json", "request.json", "stdout.json", "stderr.log",
             "result.json", "cleanup.json", "reconciliation.json", "engine-manifest.json",
             "management-index.json", "header-verifier.json", "zap-result.json"}
RECONCILIATION = re.compile(r"^reconciliation-[0-9a-f]{32}\.json$")


# 按工作区保存来源／批准／任务；持久状态与当前监督观察分列，不把方法输出等同于清理完成。
class HTTPTasks:
    def __init__(self, server):
        self.server, self.root = server, Path(server.root)
        self.store = hs.HTTPStore(server.root, server.store.workspace)
        self.flags, self.threads = {}, {}
        self.adapter = HTTPMaterialsAdapter()

    # 操作键稳定绑定材料请求；重放只回旧来源，相同键换内容或达到数量上限均拒绝，不删除历史腾空。
    def create_source(self, payload, key):
        value, raw, _ = hc.intake(payload)
        identifier = hs.stable_id(self.store.workspace, "hs", key)
        request_sha = c.digest(c.encoded(payload))
        directory = self.store.directory("sources", identifier)
        with hs.LOCK:
            if directory.exists():
                saved, plan, _ = self.store.source(identifier)
                if saved["intake_request_sha256"] != request_sha:
                    c.fail("HTTP_REPLAY_CONFLICT", "相同操作标识对应不同材料，旧记录未改。", 409)
                return {"source": saved, "plan": plan}
            if len(self.store.ids("sources")) >= 50:
                c.fail("HTTP_SOURCE_LIMIT", "本版最多50份HTTP材料，不删除旧材料腾空。", 409)
            value.update(id=identifier, workspace=self.store.workspace, created_at=timestamp(),
                         intake_request_sha256=request_sha)
            plan = hc.plan(value)
            save_new(directory / "input.har", raw)
            save_new(directory / "record.json", c.encoded(value))
            save_new(directory / "plan.json", c.encoded(plan))
            return {"source": value, "plan": plan}

    # 显式批准当前材料与重算兼容计划的确切摘要；批准记录独立追加，不因同名目标而继承。
    def approve(self, source_id, payload, key):
        c.fields(payload, {"schema", "source_sha256", "plan_sha256", "confirmed"})
        c.schema(payload["schema"], "security-http-confirm/v1")
        if payload["confirmed"] is not True:
            c.fail("HTTP_CONFIRM", "适用计划需要用户明确确认。")
        with hs.LOCK:
            source, plan, _ = self.store.source(source_id)
            require_current_plan(source, plan)
            if payload["source_sha256"] != source["har_sha256"] or payload["plan_sha256"] != plan["sha256"]:
                c.fail("HTTP_CONFIRM_STALE", "材料或适用计划已改变，未确认其他版本。", 409)
            identifier = hs.stable_id(self.store.workspace, "ha", key)
            path = self.store.directory("approvals", identifier) / "record.json"
            sha = c.digest(c.encoded([source_id, payload]))
            if path.exists():
                old = self.store.record("approvals", identifier)
                if old["request_sha256"] != sha:
                    c.fail("HTTP_REPLAY_CONFLICT", "确认请求发生冲突。", 409)
                return old
            if len(self.store.ids("approvals")) >= 200:
                c.fail("HTTP_APPROVAL_LIMIT", "本版最多200份计划确认，不覆盖历史确认。", 409)
            value = {"id": identifier, "workspace": self.store.workspace,
                     "schema": "security-http-approval/v1", "source_id": source_id,
                     "source_sha256": source["har_sha256"], "plan_sha256": plan["sha256"],
                     "request_sha256": sha, "created_at": timestamp(), "actor": self.server.store.actor}
            save_new(path, c.encoded(value))
            return value

    # 只给内部采集链使用：实际collection字节、脱敏HAR、工作区及一次完整响应事实必须互相闭合。
    # 平台来源仍是头部投影，不据此声称完整HTTP原文或浏览器策略效果已验证。
    def create_platform_source(self, raw, collection, collection_sha):
        """Internal collector only; public intake cannot assert this provenance."""
        import base64
        from .capture_store import CaptureStore
        from .capture_profile import APP_VERSION
        directory = CaptureStore(self.root, self.store.workspace).directory(collection['capture_id'])
        sealed = (directory/'collection.json').read_bytes()
        if (c.digest(sealed)!=collection_sha or strict_json(sealed)!=collection
                or (directory/'input.har').read_bytes()!=raw
                or collection['projection_sha256']!=c.digest(raw)
                or collection['workspace']!=self.store.workspace
                or collection['response_completed'] is not True or collection['http_get_attempts']!=1):
            c.fail('HTTP_CAPTURE_BINDING','平台采集原件、工作区和投影不一致。',409)
        revision=collection.get('target_revision');version=revision['version_label'] if revision else APP_VERSION
        payload={'schema':'security-http-intake/v1','name':'平台采集 Juice Shop '+version+' GET /',
            'target_version':version,'source_kind':'operator_import','collector':'platform-local-get/'+collection.get('collector_version','unknown'),
            'captured_at':collection['captured_at'],'headers_complete':True,'redaction_confirmed':True,
            'local_original_sha256':None,'original_entry_count':1,'excluded_entry_count':0,
            'har_base64':base64.b64encode(raw).decode()}
        value,raw,_=hc.intake(payload)
        value.update(source_kind='platform_capture',provenance='平台固定本地GET /现场采集；仅保存脱敏头投影与原值摘要，不是完整响应原件',
            collection={'capture_id':collection['capture_id'],'artifact':'collection.json','sha256':collection_sha,
                        'profile_sha256':collection['profile_sha256'],'target_image_id':collection['target_image_id'],
                        'network_namespace':collection['network_namespace'],'host_port_published':collection['host_port_published']},
            limitations=list(hc.CAPTURE_GAPS))
        if revision:
            value['target_revision']=deepcopy(revision)
            value['limitations']+=['配置修订仅增加CSP头；本轮不验证策略有效性、资源兼容或浏览器表现。']
        identifier=hs.stable_id(self.store.workspace,'hs','capture-source-'+collection['capture_id'])
        target=self.store.directory('sources',identifier)
        with hs.LOCK:
            if target.exists():
                saved,plan,old=self.store.source(identifier)
                if saved.get('collection')!=value['collection'] or old!=raw:
                    c.fail('HTTP_CAPTURE_REPLAY','采集来源已经封存且不一致。',409)
                return {'source':saved,'plan':plan}
            if len(self.store.ids('sources'))>=50:c.fail('HTTP_SOURCE_LIMIT','材料数量已达上限，旧材料不删除。',409)
            value.update(id=identifier,workspace=self.store.workspace,created_at=timestamp(),
                         intake_request_sha256=collection_sha)
            plan=hc.plan(value)
            save_new(target/'input.har',raw);save_new(target/'record.json',c.encoded(value));save_new(target/'plan.json',c.encoded(plan))
            return {'source':value,'plan':plan}

    def sources(self):
        with hs.LOCK:
            return [self.store.record("sources", identifier) for identifier in self.store.ids("sources")]

    # 只读返回来源、批准及计划兼容性和工具准备状态；准备可用不等于已获准执行。
    def source_detail(self, identifier):
        source, plan, _ = self.store.source(identifier)
        approvals = [self.store.record("approvals", item) for item in self.store.ids("approvals")]
        return {"source": source, "plan": plan,
                "plan_compatible": plan == hc.plan(source),
                "approvals": [a for a in approvals if a["source_id"] == identifier],
                "readiness": tool.inspect(self.root)}

    # 合并后追加新状态快照；旧请求和状态事件不在此处覆盖。
    def change(self, identifier, **changes):
        with hs.LOCK:
            _, state = self.store.task(identifier)
            state = {**state, **changes, "updated_at": timestamp()}
            hs.append_state(self.store.directory("tasks", identifier), state)
            return state

    # 原状态先保留，无法观察到原控制器／监督线程时另标execution_unknown；GET不接管、不重跑、不核清。
    # 结果只能按登记的字节数和摘要有界读取；能读到原件不单独代表任务成功或责任已释放。
    def detail(self, identifier, *, include_result=True):
        with hs.LOCK:
            request, state = self.store.task(identifier)
            directory = self.store.directory("tasks", identifier)
            value = deepcopy(state)
            if hs.released(directory, state):
                value["observed_status"] = state["status"]
            elif (state.get("controller_instance") != self.server.instance_id
                  or identifier not in self.threads or not self.threads[identifier].is_alive()):
                value["observed_status"] = "execution_unknown"
                value["note"] = "原控制器/监督线程不在；仅显示原记录，不自动重跑或释放责任。"
            else:
                value["observed_status"] = state["status"]
            value["request"] = request
            value["result"] = None
            item = state.get("artifacts", {}).get("result.json")
            if include_result and item and not state.get("artifact_budget_exceeded"):
                result_path = ordinary(directory / "result.json")
                if result_path.stat().st_size > 40*1024*1024:
                    c.fail("HTTP_RESULT_SIZE", "结果原件超限，未进行无界读取。", 409)
                raw = result_path.read_bytes()
                if c.digest(raw) != item["sha256"] or len(raw) != item["bytes"]:
                    c.fail("HTTP_RESULT_CHANGED", "HTTP结果原件不一致。", 409)
                value["result"] = strict_json(raw)
            return value

    def tasks(self):
        return [self.detail(identifier, include_result=False) for identifier in self.store.ids("tasks")]

    # 只接受明确的“不向目标发请求”确认，绑定来源、当前计划、批准和固定工具回执，且至少一条规则适用。
    # 启动前检查各入口保留责任及原生锁；请求与queued状态先落盘，再创建本实例监督线程。
    def admit(self, payload, key):
        c.fields(payload, {"schema", "source_id", "approval_id", "source_sha256", "plan_sha256",
                           "tool_receipt_sha256", "confirm_no_target_requests"})
        c.schema(payload["schema"], "security-http-run/v1")
        if payload["confirm_no_target_requests"] is not True:
            c.fail("HTTP_RUN_CONFIRM", "需要确认仅分析材料、不向目标发送请求。")
        identifier = hs.stable_id(self.store.workspace, "ht", key)
        request_payload_sha = c.digest(c.encoded(payload))
        with hs.LOCK:
            directory = self.store.directory("tasks", identifier)
            if directory.exists():
                old, _ = self.store.task(identifier)
                if old["payload_sha256"] != request_payload_sha:
                    c.fail("HTTP_REPLAY_CONFLICT", "任务标识对应不同请求，未重复启动。", 409)
                return self.detail(identifier)
            if len(self.store.ids("tasks")) >= 200:
                c.fail("HTTP_TASK_LIMIT", "本版最多200个HTTP任务，不删除旧结果腾空。", 409)
            from .task_records import has_retained_responsibility
            from ..project_tests import has_retained_responsibility as quality
            from ..imported_tests import has_retained_responsibility as imported
            if has_retained_responsibility(self.root) or quality(self.root) or imported(self.root):
                c.fail("HTTP_ACTIVE", "现有任务活动或保留责任，不能启动HTTP材料分析。", 409)
            with self.server.store.connect() as db:
                if db.execute("SELECT to_regclass('d12_core.locks') AS ref").fetchone()["ref"] and db.execute("SELECT 1 FROM d12_core.locks LIMIT 1").fetchone():
                    c.fail("HTTP_NATIVE_ACTIVE", "原生任务占用未释放。", 409)
            source, plan, _ = self.store.source(payload["source_id"])
            require_current_plan(source, plan)
            approval = self.store.record("approvals", payload["approval_id"])
            if (approval["source_id"] != source["id"] or approval["source_sha256"] != source["har_sha256"]
                    or approval["plan_sha256"] != plan["sha256"]
                    or payload["source_sha256"] != source["har_sha256"]
                    or payload["plan_sha256"] != plan["sha256"]):
                c.fail("HTTP_APPROVAL_BINDING", "确认、材料和计划必须是同一确切版本。", 409)
            status = tool.inspect(self.root)
            if not status["ready"] or payload["tool_receipt_sha256"] != status["receipt_sha256"]:
                c.fail("HTTP_TOOL_NOT_READY", "固定镜像准备未具备或回执已改变，不自动拉取/替换。", 409)
            if not any(row["applicable"] for row in plan["methods"]):
                c.fail("HTTP_NOT_APPLICABLE", "没有适用规则，未启动工具。", 409)
            request = {"schema": "security-http-task-request/v1", "id": identifier,
                       "workspace": self.store.workspace, "payload_sha256": request_payload_sha,
                       **{k: payload[k] for k in ("source_id", "approval_id", "source_sha256", "plan_sha256", "tool_receipt_sha256")},
                       "image_id": status["image_id"], "recipe_sha256": recipe(self.root)["sha256"],
                       "profile": MATERIAL_PROFILE, "actor": self.server.store.actor, "created_at": timestamp()}
            state = {"id": identifier, "workspace": self.store.workspace,
                     "schema": "security-http-task-state/v1", "request_sha256": c.digest(c.encoded(request)),
                     "status": "queued", "controller_instance": self.server.instance_id,
                     "create_intent": False, "container": None, "exit_confirmed": False,
                     "cancel_requested": False, "artifacts": {}, "release_receipt": None}
            save_new(directory / "request.json", c.encoded(request))
            hs.append_state(directory, state)
            flag = threading.Event()
            self.flags[identifier] = flag
            thread = threading.Thread(target=self.run, args=(identifier, flag), daemon=True,
                                      name="http-material-" + identifier)
            self.threads[identifier] = thread
            thread.start()
            return self.detail(identifier)

    # Docker inspect必须唯一并通过既定容器配置核对；这里只使用管理回执，不宣称独立OS隔离核验。
    def inspect_container(self, cli, request, reference):
        rows = strict_json(cli.require(cli.command(["container", "inspect", reference]))["out"])
        if type(rows) is not list or len(rows) != 1:
            raise ValueError("HTTP_CONTAINER_INSPECT_SHAPE")
        return tool.validate_container(rows[0], request)

    # 按本任务标签找完整容器ID；多个或异常ID拒绝归属，不随便选一台容器清理。
    def locate(self, cli, request):
        out = cli.require(cli.command(["container", "ls", "--all", "--no-trunc",
            "--filter", "label=security.http.task=" + request["id"], "--format", "{{.ID}}"]))["out"]
        ids = out.decode("ascii").splitlines()
        if not ids:
            return None
        if len(ids) != 1 or not re.fullmatch(r"[0-9a-f]{64}", ids[0]):
            raise ValueError("HTTP_CONTAINER_LOOKUP_AMBIGUOUS")
        return self.inspect_container(cli, request, ids[0])

    # 再次核容器配置与Created世代，仅对仍运行的原ID发送TERM；发信号不等于已经停止。
    def normal_stop(self, cli, request, identity):
        item = self.inspect_container(cli, request, identity["id"])
        if item["Created"] != identity["created"]:
            raise ValueError("HTTP_CONTAINER_GENERATION_CHANGED")
        if item["State"]["Running"]:
            cli.require(cli.command(["kill", "--signal=TERM", identity["id"]], timeout=10))

    # 容器当前缺席与已观察正常退出分开；缺席只能支持当前资源不在，不能补造历史停止或方法成功。
    # 核对模式不停止活动资源；允许停止时有界轮询，只有观察到已停才非强制移除，再核原ID缺席。
    def cleanup(self, cli, request, state, *, allow_stop=True):
        identity = state.get("container")
        item = None
        if identity is not None and absent(cli, identity["id"]):
            return {"container": identity, "exit_confirmed": not cli.unknown,
                    "container_exit_observed": False, "container_removed": False,
                    "resource_absence_confirmed": not cli.unknown,
                    "creation_absence_confirmed": False,
                    "note": "只确认原ID当前已不存在，不补历史正常退出、事务关闭或方法成功。"}
        if state["create_intent"]:
            item = self.locate(cli, request) if identity is None else self.inspect_container(cli, request, identity["id"])
        if item is None:
            return {"container": identity, "exit_confirmed": not cli.unknown and identity is None,
                    "container_exit_observed": False, "container_removed": False,
                    "creation_absence_confirmed": state["create_intent"] and identity is None and not cli.unknown}
        found = {"id": item["Id"], "created": item["Created"]}
        if identity is not None and found != identity:
            raise ValueError("HTTP_CONTAINER_GENERATION_CHANGED")
        identity = found
        if item["State"]["Running"]:
            if not allow_stop:
                c.fail("HTTP_RESOURCE_RUNNING", "原资源仍活动；核对不自动停止，请显式请求取消。", 409)
            self.normal_stop(cli, request, identity)
            limit = time.monotonic()+30
            while item["State"]["Running"] and time.monotonic()<limit:
                time.sleep(.25)
                item = self.inspect_container(cli, request, identity["id"])
        before_cleanup = item["State"]
        started_at = before_cleanup.get("StartedAt")
        ever_started = bool(started_at) and not started_at.startswith("0001-")
        never_started = before_cleanup.get("Status") == "created" and not ever_started
        finished_at = before_cleanup.get("FinishedAt")
        ended = before_cleanup["Running"] is False and (never_started or
                    bool(finished_at) and not finished_at.startswith("0001-"))
        removed = False
        if ended:
            # Only an observed stopped resource; no --force and no target deletion.
            cli.require(cli.command(["container", "rm", identity["id"]], timeout=15))
            removed = absent(cli, identity["id"])
        return {"container": identity, "exit_confirmed": ended and removed and not cli.unknown,
                "container_exit_observed": ended and ever_started, "container_removed": removed,
                "created_without_start_observed": never_started,
                "started_at": started_at if ever_started else None,
                "creation_absence_confirmed": False}

    # 再次核来源、计划、工具回执、配方和镜像身份，封存本次输入后才建立受控材料分析容器。
    # 只有未取消／未停止且工具成功时解析结果；finally独立记录真实清理，停止未确认则保留execution_unknown。
    def run(self, identifier, flag):
        directory = self.store.directory("tasks", identifier)
        cli = None
        reason = error = None
        result = None
        try:
            request, _ = self.store.task(identifier)
            source, plan, raw = self.store.source(request["source_id"])
            har, _ = hc.load_har(raw)
            self.adapter.prepare(request, {"source": source, "plan": plan})
            if c.digest(tool.receipt(self.root).read_bytes()) != request["tool_receipt_sha256"]:
                raise ValueError("HTTP_TOOL_RECEIPT_CHANGED")
            if recipe(self.root)["sha256"] != request["recipe_sha256"]:
                raise ValueError("HTTP_RECIPE_CHANGED")
            save_new(directory / "input.har", raw)
            save_new(directory / "source.json", c.encoded(source))
            save_new(directory / "plan.json", c.encoded(plan))
            cli = DockerCommands(self.root, directory)
            image = strict_json(cli.require(cli.command(["image", "inspect", request["image_id"]]))["out"])[0]
            if (image.get("Id") != request["image_id"] or image.get("Os") != "linux"
                    or image.get("Architecture") != "amd64"
                    or (image.get("Config", {}).get("Labels") or {}).get("security.http.recipe") != request["recipe_sha256"]):
                raise ValueError("HTTP_TOOL_IMAGE_MISMATCH")
            save_new(directory / "engine-manifest.json", c.encoded(read_json(tool.receipt(self.root))))
            if flag.is_set():
                reason = "cancelled"
                return
            # 先耐久记录创建意图；Docker响应丢失时仍有资源责任，不能以没有容器ID推断没有创建。
            self.change(identifier, status="starting", create_intent=True)
            created = cli.require(cli.command(tool.container_args(request)))["out"].decode("ascii").strip()
            if not re.fullmatch(r"[0-9a-f]{64}", created):
                raise ValueError("HTTP_CONTAINER_CREATE_ID")
            item = self.inspect_container(cli, request, created)
            identity = {"id": created, "created": item["Created"]}
            self.change(identifier, container=identity, status="starting", launch_requested_at=timestamp())
            if flag.is_set():
                reason = "cancelled"
                return
            # 取消／期限先追加stopping，再请求原容器TERM；原因与退出观察不能混成一个事实。
            def interrupt(cause):
                nonlocal reason
                reason = "cancelled" if cause == "cancelled" else "timed_out" if cause == "timed_out" else "failed"
                self.change(identifier, status="stopping", stop_reason=reason)
                self.normal_stop(cli, request, identity)
            seen_running = [False]
            # 运行状态来自inspect实际观察，不因start命令已派发就推定已经运行。
            def observe_start():
                if seen_running[0]:
                    return
                observed = self.inspect_container(cli, request, created)
                if observed["State"]["Running"]:
                    seen_running[0] = True
                    with hs.LOCK:
                        _, current = self.store.task(identifier)
                        self.change(identifier, status="stopping" if current["cancel_requested"] else "running",
                                    started_at=observed["State"].get("StartedAt"), running_observed_at=timestamp())
            # HAR经stdin交给材料分析器，300秒及输出上限沿现契约；这里不构造目标重放请求。
            execution = cli.command(["start", "--attach", "--interactive", created], timeout=300,
                stdout_limit=40*1024*1024, stderr_limit=5*1024*1024, cancel=flag, interrupt=interrupt,
                tick=observe_start,
                input_bytes=c.encoded({"schema": "security-zap-input/v1", "har": har}))
            save_new(directory / "stdout.json", execution["out"])
            save_new(directory / "stderr.log", execution["err"])
            if flag.is_set():
                reason = "cancelled"
            if not reason:
                cli.require(execution)
                self.change(identifier, status="collecting", analysis_finished_at=timestamp())
                if recipe(self.root)["sha256"] != request["recipe_sha256"]:
                    raise ValueError("HTTP_RECIPE_CHANGED_DURING_EXECUTION")
                input_raw = (directory / "input.har").read_bytes()
                # 平台头部核验与ZAP分件各留原件，解析后的组合结果仍保留各自生产者及覆盖限制。
                header_checks = evaluate_headers(source, input_raw)
                save_new(directory / "header-verifier.json", c.encoded(header_checks))
                result = self.adapter.parse({"stdout": execution["out"], "source": source, "plan": plan, "har": har,
                                             "input_raw": input_raw, "header_checks": header_checks})
                save_new(directory / "zap-result.json", c.encoded(result["component_results"]["zap"]))
                result.update(task_id=identifier, request_sha256=c.digest(c.encoded(request)),
                              started_at=self.store.task(identifier)[1].get("started_at"), finished_at=timestamp())
                save_new(directory / "result.json", c.encoded(result))
        except Exception as exc:
            error = exc.message if hasattr(exc, "message") else type(exc).__name__ + ":" + str(exc)[:160]
        finally:
            try:
                request, state = self.store.task(identifier)
                cleanup = {"container": state.get("container"), "exit_confirmed": False,
                           "container_exit_observed": False, "container_removed": False,
                           "creation_absence_confirmed": False}
                if cli is None and not state["create_intent"]:
                    cleanup["exit_confirmed"] = True
                elif cli is not None:
                    try:
                        cleanup = self.cleanup(cli, request, state)
                    except Exception as cleanup_error:
                        cleanup["error"] = type(cleanup_error).__name__ + ":" + str(cleanup_error)[:160]
                        error = error or cleanup["error"]
                cleanup.update(schema="security-http-cleanup/v1", task_id=identifier,
                    request_sha256=c.digest(c.encoded(request)), create_intent=state["create_intent"],
                    helpers_exit_confirmed=cli is None or not cli.unknown, finished_at=timestamp(),
                    evidence_deleted=False, observation_basis="Docker管理回执，不冒充独立OS或应用事务核验")
                if flag.is_set():
                    reason = "cancelled"
                if cli:
                    save_new(directory / "management-index.json", c.encoded(cli.index))
                save_new(directory / "cleanup.json", c.encoded(cleanup))
                artifacts = self.artifact_index(directory)
                # 证据总量按实际索引求和；超限记录错误并保留原件，不截断后伪装完整结果。
                oversized = sum(row["bytes"] for row in artifacts.values()) > 50*1024*1024
                if oversized:
                    error = error or "HTTP_ARTIFACT_BUDGET_EXCEEDED_ORIGINALS_RETAINED"
                with hs.LOCK:
                    if flag.is_set():
                        reason = "cancelled"
                    # 最终状态优先保留停止原因；已有分析摘要与退出确认是独立字段，不把有结果当作成功收尾。
                    status = reason or ("failed" if error or result is None else "completed")
                    self.change(identifier, status=status if cleanup["exit_confirmed"] else "execution_unknown",
                        container=cleanup["container"], exit_confirmed=cleanup["exit_confirmed"],
                        finished_at=timestamp(), error=error, stop_reason=reason,
                        result_summary={"observation_count": len(result["observations"]),
                                        "conclusion": result["conclusion"]} if result is not None else None,
                        artifact_budget_exceeded=oversized, release_receipt="cleanup.json", artifacts=artifacts)
            except Exception:
                # 最终状态封存失败时不补完成记录，旧非终态及管理事实继续留下未核清责任。
                # Keep the previous nonterminal record, request and management facts.
                pass

    # 只索引已登记文件名及具名核清回执，记录实际字节数和SHA；目录中其他文件不自动成为公开证据。
    def artifact_index(self, directory):
        names = ARTIFACTS | {p.name for p in directory.glob("reconciliation-*.json")
                             if RECONCILIATION.fullmatch(p.name)}
        return {name: {"bytes": (directory/name).stat().st_size, "sha256": file_sha(directory/name)}
                for name in sorted(names) if ordinary(directory/name).is_file()}

    # 存活监督线程先持久锁存取消再设内存标志，回包只是ACK；显式核清不与活线程并行。
    # 重启后先核旧管理命令有退出回执，再追加新的核清事实；不重写原失败或重放分析。
    def control(self, identifier, payload, key, reconcile=False):
        c.fields(payload, {"schema"})
        c.schema(payload["schema"], "security-http-control/v1")
        hs.stable_id(self.store.workspace, "ht", key)
        request, state = self.store.task(identifier)
        directory = self.store.directory("tasks", identifier)
        if hs.released(directory, state):
            return self.detail(identifier)
        thread = self.threads.get(identifier)
        if not reconcile and thread is not None and thread.is_alive():
            self.change(identifier, cancel_requested=True, cancel_requested_at=timestamp(), status="stopping")
            self.flags[identifier].set()
            return self.detail(identifier)  # ACK is not an exit observation
        if thread is not None and thread.is_alive():
            c.fail("HTTP_SUPERVISOR_ACTIVE", "监督线程仍在；先等待取消完成，不并行核对。", 409)
        # After restart, no automatic replay; preserve every old event and add a new receipt.
        for intent in directory.glob("management/*.intent.json"):
            outcome = intent.with_name(intent.name.replace(".intent.json", ".json"))
            if not outcome.is_file() or read_json(outcome).get("helper_exit_confirmed") is not True:
                c.fail("HTTP_HELPER_UNKNOWN", "旧管理helper退出未确认，不能自动清理或释放；原件保留。", 409)
        cli = DockerCommands(self.root, directory)
        cleanup = self.cleanup(cli, request, state, allow_stop=not reconcile)
        cleanup.update(schema="security-http-reconciliation/v1", task_id=identifier,
            request_sha256=c.digest(c.encoded(request)), create_intent=state["create_intent"],
            helpers_exit_confirmed=not cli.unknown, finished_at=timestamp(), evidence_deleted=False)
        receipt_name = "reconciliation-" + uuid.uuid4().hex + ".json"
        save_new(directory / receipt_name, c.encoded(cleanup))
        self.change(identifier, status="cancelled" if cleanup["exit_confirmed"] else "execution_unknown",
                    cancel_requested=not reconcile or state["cancel_requested"],
                    container=cleanup["container"], exit_confirmed=cleanup["exit_confirmed"],
                    release_receipt=receipt_name, finished_at=timestamp(),
                    artifacts=self.artifact_index(directory))
        return self.detail(identifier)

    # 只开放登记原件；总预算超限保留旧字节但收窄下载，不把部分可读材料称作完整交付。
    def download(self, identifier, name):
        if name not in ARTIFACTS and not RECONCILIATION.fullmatch(name):
            c.fail("HTTP_ARTIFACT", "没有此HTTP原件。", 404)
        state = self.detail(identifier)
        if state.get("artifact_budget_exceeded") and name not in {"request.json", "cleanup.json", "reconciliation.json"} and not RECONCILIATION.fullmatch(name):
            c.fail("HTTP_ARTIFACT_BUDGET", "原件总量超预算，保留原件；仅开放请求与清理说明，不伪装完整交付。", 409)
        item = state["artifacts"].get(name)
        if not item:
            c.fail("HTTP_ARTIFACT_NOT_READY", "原件未封存，不返回空成功。", 409)
        path = ordinary(self.store.directory("tasks", identifier)/name)
        if path.stat().st_size != item["bytes"] or not 0 <= item["bytes"] <= 40*1024*1024:
            c.fail("HTTP_ARTIFACT_SIZE", "原件字节数改变或超出读取预算。", 409)
        raw = path.read_bytes()
        if len(raw) != item["bytes"] or c.digest(raw) != item["sha256"]:
            c.fail("HTTP_ARTIFACT_CHANGED", "原件摘要不一致。", 409)
        return raw

    # 按任务内唯一候选回到同摘要HAR的具体响应头位置；缺结果、越界指针或未登记生产者均拒绝定位。
    def observation(self, identifier, observation_id):
        state = self.detail(identifier)
        result = state["result"]
        if result is None:
            c.fail("HTTP_OBSERVATION_UNAVAILABLE", "本任务没有可核的归一候选，未补成空成功。", 409)
        rows = [row for row in result["observations"] if row["id"] == observation_id]
        if len(rows) != 1:
            c.fail("HTTP_OBSERVATION_NOT_FOUND", "没有此任务中的确切HTTP候选。", 404)
        row = rows[0]
        raw = self.download(identifier, "input.har")
        if c.digest(raw) != state["request"]["source_sha256"]:
            c.fail("HTTP_EVIDENCE_BINDING", "任务原件与来源摘要不一致。", 409)
        har, _ = hc.load_har(raw)
        position = re.fullmatch(r"/log/entries/([0-9]+)/response/headers", row["source_pointer"])
        if position is None or int(position[1]) >= len(har["log"]["entries"]):
            c.fail("HTTP_EVIDENCE_POINTER", "HTTP证据位置不能在本原件中闭合。", 409)
        index = int(position[1])
        raw_artifact = row.get("raw_artifact", "stdout.json")
        if raw_artifact not in {"stdout.json", "header-verifier.json"}:
            c.fail("HTTP_EVIDENCE_PRODUCER", "证据生产者没有已登记的原件。", 409)
        # 平台核验分件额外绑定原件摘要、结果位置、规则及policy；不把声明的生产者名称当成原件证明。
        if raw_artifact == "header-verifier.json":
            proof = strict_json(self.download(identifier, raw_artifact))
            if (proof.get("source_sha256") != state["request"]["source_sha256"]
                    or row.get("raw_pointer") != f"/results/{index}"
                    or proof["results"][index]["source_pointer"] != row["source_pointer"]
                    or proof["producer"]["rule_id"] != row.get("rule_id")
                    or proof["producer"]["policy_sha256"] != row.get("policy_sha256")):
                c.fail("HTTP_EVIDENCE_PRODUCER", "平台头部原件与该候选不能闭合。", 409)
        value = {"schema": "security-http-evidence-location/v1", "task_id": identifier,
                "observation_id": observation_id, "task_status": state["observed_status"],
                "source_sha256": state["request"]["source_sha256"],
                "source_pointer": row["source_pointer"], "message_id": row["message_id"],
                "raw_tool_pointer": row["raw_pointer"], "alert_ref": row["alert_ref"],
                "raw_artifact": raw_artifact, "producer_engine": row["engine"],
                "producer_version": row["engine_version"], "rule_id": row.get("rule_id", row["alert_ref"]),
                "reference_kind": row.get("reference_kind", "zap_alert_ref"),
                "rule_package": row["rule_package"], "target_version": row["target_version"],
                "headers": har["log"]["entries"][index]["response"]["headers"],
                "scope": "任务封存的脱敏头部投影，不是完整原始HTTP材料",
                "conclusion": row["conclusion"], "limitations": row["limitations"]}
        source = strict_json(self.download(identifier, 'source.json'))
        # 平台采集来源再回读对应采集位置及封存collection摘要，不用导入者自称的平台来源代替核对。
        if source.get('source_kind')=='platform_capture':
            from .capture_tasks import manager_for as capture_manager
            ref=source['collection'];located=capture_manager(self.server).location(ref['capture_id'],source['har_sha256'])
            if located['artifact_sha256']!=ref['sha256']:c.fail('HTTP_CAPTURE_EVIDENCE','采集原件与封存来源不一致。',409)
            value['collection']=located
        return value


# 本服务实例在共享管理锁内惰性复用协调器，读取管理器本身不启动分析。
def manager_for(server):
    with server.security_task_manager_lock:
        manager = getattr(server, "http_material_manager", None)
        if manager is None:
            manager = HTTPTasks(server)
            server.http_material_manager = manager
        return manager

