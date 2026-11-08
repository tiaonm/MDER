# Semgrep生产任务适配：固定工具／规则／源选择、显式准入、容器监督和只增台账各自承担职责。
# 结果可用还要求无错误／停止且收尾已核清；工具输出和Docker管理观察不冒充独立业务或宿主OS复核。
"""Semgrep admission/worker, sharing the existing append-only task ledger."""
from copy import deepcopy
from pathlib import Path
import re
import threading
import uuid
from psycopg.types.json import Jsonb
from .. import __version__
from ..local_projects import ordinary, save_new, read_json
from ..store import timestamp, StoreError
from . import contracts as c, task_records as records, rule_pack
from .adapters.semgrep import SemgrepAdapter
from .adapters.python_sql import PythonSQLAdapter, selection as sql_selection_v2
from .adapters.python_sql_text import PythonSQLTextAdapter, PythonSQLStreamAdapter, selection_v3 as sql_selection_v3, selection as sql_selection
from . import sql_text_evidence
from . import sql_rule_pack
from . import process_crypto_rule_pack as process_pack
from .adapters.process_crypto import ProcessCryptoAdapter, selection as process_selection, SCHEMA as PROCESS_SCHEMA
from .adapters.osv import strict_json
from .semgrep_tool import inspect as inspect_tool, validate_image, IMAGE, IMAGE_ID, CONFIG_DIGEST, MANIFEST_DIGEST, IDENTITY_POLICY
from .docker_cli import DockerCommands
from . import semgrep_container as container
from .osv_tool import file_sha
from .projects import SecurityProjects

ARTIFACTS={"dataflow.txt","selection.json","artifact-binding.json","request.json","invocation.json","source-manifest.json","rulepack-manifest.json",
           "stdout.json","stderr.log","result.json","container-receipt.json","reconciliation.json","management-index.json"}


class SemgrepTasks:
    # 借主协调器的锁、线程表和事件仓库，不另建一套任务状态或全局运行许可。
    def __init__(self, owner):
        self.owner=owner
        self.root,self.store,self.server=owner.root,owner.store,owner.server
        self.adapter=SemgrepAdapter()

    # 默认包就绪值只合并工具、规则、可选输入和表存在等列明条件；gaps仍保留，不代表全部执行前置成立。
    # 新SQL／进程加密校准资料不能从默认旧包入口取得ready，须走具名选择。
    def readiness(self,snapshot_id):
        detail=SecurityProjects(self.root,self.store).detail(snapshot_id)
        tool,pack=inspect_tool(self.root),rule_pack.inspect(self.root)
        inputs,gaps=[],[]
        try:
            spec=self.adapter.prepare({},detail); inputs,gaps=spec["inputs"],spec["gaps"]
        except StoreError as exc: gaps=[exc.message]
        with self.store.connect() as db:
            present=bool(db.execute("SELECT to_regclass('d9_product.security_jobs') AS ref").fetchone()["ref"])
        return {"schema":"security-semgrep-readiness/v1","snapshot_id":snapshot_id,
                "execution_profile":container.PROFILE,
                "expected_plan_sha256":detail["plan"]["sha256"],"tool":tool,"rule_pack":pack,
                "inputs":inputs,"gaps":gaps,"task_schema_ready":present,
                "ready":bool(tool["ready"] and pack["ready"] and inputs and present
                             and detail['snapshot'].get('calibration',{}).get('dataset_id') not in sql_rule_pack.DATASETS+process_pack.DATASETS),
                "notice":"仅用户确认后启动本地容器；网络关闭，不执行项目或加载项目规则。"}

    # 选择绑定须匹配指定包，返回本次选择摘要与缺口；ready仍只是局部前置，acceptance保持未执行。
    def selected_readiness(self, snapshot_id, payload):
        c.fields(payload, {"schema", "rule_pack", "expected_binding_sha256"})
        c.schema(payload["schema"], "security-semgrep-select-request/v1")
        if payload['rule_pack']==process_pack.ID:
            if payload['expected_binding_sha256']!=process_pack.BINDING_SHA256:
                c.fail('PROCESS_CRYPTO_SELECTION_BINDING','制品绑定已变化，未选择其他包。',409)
            detail=SecurityProjects(self.root,self.store).detail(snapshot_id)
            adapter,selected,selected_sha=process_selection(self.root,detail)
            tool,pack=inspect_tool(self.root),process_pack.inspect(self.root)
            with self.store.connect() as db:
                present=bool(db.execute("SELECT to_regclass('d9_product.security_jobs') AS ref").fetchone()['ref'])
            return {'schema':'security-semgrep-readiness/v3','snapshot_id':snapshot_id,
                'execution_profile':container.PROFILE,'tool':tool,'rule_pack':pack,
                'expected_plan_sha256':detail['plan']['sha256'],'selection':selected,
                'expected_selection_sha256':selected_sha,'binding_sha256':process_pack.BINDING_SHA256,
                'inputs':selected['specification']['inputs'],'gaps':selected['specification']['gaps'],
                'task_schema_ready':present,'ready':bool(tool['ready'] and pack['ready'] and present),
                'acceptance':'not_executed','execution_enabled':False,'requires_explicit_confirmation':True,
                'notice':'D42制品仅字节冻结；选择不运行。只有另行具名确认的v5请求才提交本次任务。'}
        if payload["rule_pack"] != sql_rule_pack.ID or payload["expected_binding_sha256"] != sql_rule_pack.BINDING_SHA256:
            c.fail("SQL_SELECTION_BINDING", "候选包或制品绑定变化，请刷新；不自动选其他包。", 409)
        detail = SecurityProjects(self.root, self.store).detail(snapshot_id)
        adapter, selected, selected_sha = sql_selection(self.root, detail)
        tool, pack = inspect_tool(self.root), sql_rule_pack.inspect(self.root)
        with self.store.connect() as db:
            present = bool(db.execute("SELECT to_regclass('d9_product.security_jobs') AS ref").fetchone()["ref"])
        return {"schema": "security-semgrep-readiness/v2", "snapshot_id": snapshot_id,
                "execution_profile": container.PROFILE, "tool": tool, "rule_pack": pack,
                "expected_plan_sha256": detail["plan"]["sha256"], "selection": selected,
                "expected_selection_sha256": selected_sha, "binding_sha256": sql_rule_pack.BINDING_SHA256,
                "inputs": selected["specification"]["inputs"], "gaps": selected["specification"]["gaps"],
                "task_schema_ready": present, "ready": bool(tool["ready"] and pack["ready"] and present),
                "acceptance": "not_executed", "execution_enabled": False, "requires_explicit_confirmation": True,
                "notice": "候选包尚未验收；选择不启动。勾选并提交v4才是本次具名运行确认，不继承旧请求。"}

    # 按spec版本与固定包摘要选现有适配器，不宽松回退到默认包；除具名validate_spec分支外，不在此宣称完整spec验证。
    @staticmethod
    def components(spec):
        if spec.get('schema')==PROCESS_SCHEMA:
            adapter=ProcessCryptoAdapter(spec.get('dataset_id'))
            adapter.validate_spec(spec)
            return adapter,process_pack
        if (spec.get('schema')=='semgrep-specification/v4' and spec.get('rule_pack')==sql_rule_pack.ID
                and spec.get('rule_pack_sha256')==sql_rule_pack.SHA256
                and spec.get('binding_sha256')==sql_rule_pack.BINDING_SHA256 and type(spec.get('regression')) is bool):
            return PythonSQLStreamAdapter(regression=spec['regression']), sql_rule_pack
        if (spec.get('schema')=='semgrep-specification/v3' and spec.get('rule_pack')==sql_rule_pack.ID
                and spec.get('rule_pack_sha256')==sql_rule_pack.SHA256
                and spec.get('binding_sha256')==sql_rule_pack.BINDING_SHA256 and type(spec.get('regression')) is bool):
            return PythonSQLTextAdapter(regression=spec['regression']), sql_rule_pack
        if spec.get("schema") == "semgrep-specification/v1" and spec.get("rule_pack_sha256") == rule_pack.SHA256:
            return SemgrepAdapter(), rule_pack
        if (spec.get("schema") == "semgrep-specification/v2" and spec.get("rule_pack") == sql_rule_pack.ID
                and spec.get("rule_pack_sha256") == sql_rule_pack.SHA256
                and spec.get("binding_sha256") == sql_rule_pack.BINDING_SHA256
                and type(spec.get("regression")) is bool):
            return PythonSQLAdapter(regression=spec["regression"]), sql_rule_pack
        raise ValueError("SEMGREP_SPECIFICATION_CHANGED")

    # 按v3默认包／v4 SQL选择／v5进程加密选择分别核字段和确认，计划、镜像、规则及选择摘要必须精确匹配。
    # 请求固化、数据库索引和线程启动分别发生，磁盘原件不随数据库事务自动回滚；不能把入库当作工具已经启动。
    def admit(self,payload,key):
        process_selected=payload.get('schema')=='security-run-request/v5'
        selected = process_selected or payload.get("schema") == "security-run-request/v4"
        extra = {"rule_pack", "expected_selection_sha256", "expected_binding_sha256", "candidate_confirmed"} if selected else set()
        c.fields(payload,{"schema","snapshot_id","expected_plan_sha256","expected_image_id","expected_rule_pack_sha256","engines","local_confirmed"} | extra)
        c.schema(payload["schema"],"security-run-request/v5" if process_selected else "security-run-request/v4" if selected else "security-run-request/v3")
        if payload["engines"]!=["semgrep-ce"] or payload["local_confirmed"] is not True:
            c.fail("SEMGREP_CONFIRMATION","需要确认本次本地源码检查。")
        projects=SecurityProjects(self.root,self.store)
        detail=projects.detail(payload["snapshot_id"])
        adapter, package = self.adapter, rule_pack
        selected_plan, selected_sha = None, None
        if not selected and detail['snapshot'].get('calibration',{}).get('dataset_id') in sql_rule_pack.DATASETS+process_pack.DATASETS:
            if detail['snapshot'].get('calibration',{}).get('dataset_id') in process_pack.DATASETS:
                c.fail('PROCESS_CRYPTO_PACK_SELECTION_REQUIRED','此资料必须显式选定新包并具名提交v5；不使用默认旧包。',409)
            c.fail('SQL_PACK_SELECTION_REQUIRED', '新版本SQL校准资料必须显式选择候选包并提交v4；不使用默认旧包。', 409)
        # 选定新包还须单独candidate_confirmed及选择／制品摘要，不能把读取选择目录当本次确认。
        if selected:
            package=process_pack if process_selected else sql_rule_pack
            if payload["rule_pack"] != package.ID or payload["candidate_confirmed"] is not True:
                if process_selected:c.fail('PROCESS_CRYPTO_EXPLICIT_SELECTION','必须明确选择并确认本次新包v5请求。')
                c.fail("SQL_EXPLICIT_SELECTION", "必须明确选定并确认未验收的候选规则包。")
            adapter, selected_plan, selected_sha = (process_selection if process_selected else sql_selection)(self.root, detail)
            if (payload["expected_selection_sha256"] != selected_sha
                    or payload["expected_binding_sha256"] != package.BINDING_SHA256):
                if process_selected:c.fail('PROCESS_CRYPTO_SELECTION_CHANGED','新包实际选择或绑定已变化，未继续。',409)
                c.fail("SQL_SELECTION_CHANGED", "新包适用计划或制品绑定已变化，未继续。", 409)
        if (payload["expected_plan_sha256"]!=detail["plan"]["sha256"] or payload["expected_image_id"]!=IMAGE_ID
                or payload["expected_rule_pack_sha256"]!=package.SHA256):
            c.fail("SEMGREP_BINDING","计划、镜像或规则身份已变化，请刷新后确认。",409)
        if not inspect_tool(self.root)["ready"]: c.fail("SEMGREP_TOOL_NOT_READY","请先由用户准备固定Semgrep镜像。",409)
        package.load(self.root)
        spec=adapter.prepare(payload,detail)
        if selected: spec.update(selection_plan_sha256=selected_sha, dataset_id=selected_plan["dataset_id"])
        spec["container_profile"]=container.PROFILE
        spec["docker_sha256"]=inspect_tool(self.root)["docker_sha256"]
        # 安全执行域事务锁下检查残留责任和50份任务额度，再独占建立请求与初始事件，旧同键目录不得覆盖。
        def operation(db):
            self.owner.require_schema(db)
            db.execute("SELECT pg_advisory_xact_lock(hashtextextended('security.single-execution',0))")
            if records.has_retained_responsibility(self.root): c.fail("TASK_ACTIVE","已有任务活动或责任待核。",409)
            if db.execute("SELECT count(*) AS count FROM security_jobs WHERE workspace=%s",(self.store.workspace,)).fetchone()["count"]>=50:
                c.fail("TASK_LIMIT","任务达到50份额度；不自动删除历史。",409)
            task_id="st-"+uuid.uuid5(uuid.NAMESPACE_URL,self.store.workspace+":semgrep:"+key).hex
            request={"schema":"security-semgrep-task-request/v5" if process_selected else "security-semgrep-task-request/v4" if selected else "security-semgrep-task-request/v1","id":task_id,"workspace":self.store.workspace,
                "snapshot":{k:detail["snapshot"][k] for k in ("id","project_id","name","version_label","upload_id","source_sha256","selection_sha256")},
                "specification":spec,"plan_sha256":detail["plan"]["sha256"],"created_at":timestamp(),"platform_version":__version__}
            if "calibration" in detail["snapshot"]:
                request["snapshot"]["calibration"]=deepcopy(detail["snapshot"]["calibration"])
            if selected:
                request["selection_plan"]=selected_plan
                request["artifact_binding_sha256"]=package.BINDING_SHA256
            directory=records.folder(self.root,task_id)
            if directory.exists(): c.fail("TASK_REQUEST_RETAINED","同请求已有原件，先核对收尾；不覆盖。",409)
            directory.mkdir(parents=True,exist_ok=False)
            state={"schema":"security-task-state/v2","engine":"semgrep-ce","id":task_id,"workspace":self.store.workspace,
                "snapshot_id":payload["snapshot_id"],"project_name":detail["snapshot"]["name"],"created_at":request["created_at"],
                "request_sha256":c.digest(c.encoded(request)),"controller":dict(self.server.process_identity),
                "job_name":None,"process":None,"status":"queued","cleanup_state":"pending","cancel_requested":False,
                "launch_intent":False,"container":None,"exit_confirmed":False,"analysis_state":"not_executed",
                "result":None,"error":None,"artifacts":{},"release_receipt":"container-receipt.json"}
            save_new(directory/"request.json",c.encoded(request))
            if selected:
                save_new(directory/"selection.json",c.encoded(selected_plan))
                save_new(directory/"artifact-binding.json",ordinary(self.root/package.BINDING_PATH).read_bytes())
            records.append(directory,state)
            db.execute("INSERT INTO security_jobs(workspace,id,request,request_sha256,created_at) VALUES (%s,%s,%s,%s,%s)",
                       (self.store.workspace,task_id,Jsonb(request),c.digest(c.encoded(request)),request["created_at"]))
            return {"id":task_id,"status":"queued","snapshot_id":payload["snapshot_id"]}
        # 命令事务提交后，只有原控制器、本次queued且未登记线程时启动；幂等回执不意味着工具已实际运行。
        answer=self.store.command(key,"security.semgrep.create",payload,operation)
        with self.owner.lock:
            tid=answer["id"]; state=self.owner.detail(tid)
            if state["controller"]["instance_id"]==self.server.instance_id and state["status"]=="queued" and tid not in self.owner.threads:
                flag=threading.Event(); self.owner.cancel_flags[tid]=flag
                if state["cancel_requested"]: flag.set()
                thread=threading.Thread(target=self.run,args=(tid,),name=tid,daemon=True)
                self.owner.threads[tid]=thread; thread.start()
        return self.owner.detail(answer["id"])

    # 启动前重读请求与固定选择，再复制本次选中源文件及平台规则；运行结束后再核副本，没有执行被测项目。
    # 取消、限额、工具结果、管理helper及容器退出是独立事实，只有各门闭合才发布可用分析。
    def run(self,tid):
        directory=records.folder(self.root,tid)
        cli=None; identity=None; create_intent=False; created=False; ended=False; removed=False
        result=None; error=None; stop_reason=None; exit_code=None; started=None; capture_ok=True
        request=None
        adapter, package = self.adapter, rule_pack
        try:
            request=self.owner.indexed(tid)
            if c.digest((directory/"request.json").read_bytes())!=c.digest(c.encoded(request)): raise ValueError("TASK_REQUEST_CHANGED")
            spec=request["specification"]
            adapter, package = self.components(spec)
            if request["schema"] in {"security-semgrep-task-request/v2", "security-semgrep-task-request/v3", "security-semgrep-task-request/v4", "security-semgrep-task-request/v5"}:
                detail=SecurityProjects(self.root,self.store).detail(request["snapshot"]["id"])
                select={'security-semgrep-task-request/v2':sql_selection_v2,'security-semgrep-task-request/v3':sql_selection_v3,
                        'security-semgrep-task-request/v4':sql_selection,
                        'security-semgrep-task-request/v5':process_selection}[request['schema']]
                _, selected_now, selected_sha=select(self.root,detail)
                expected=selected_now['specification']
                # Admission-only fields are known; all other specification bytes must equal the frozen selection.
                # 只排除四个已知准入附加字段，其余spec必须等于重建选择；选择文件及制品绑定也分别核原字节。
                actual={k:v for k,v in spec.items() if k not in {"container_profile","docker_sha256","selection_plan_sha256","dataset_id"}}
                if (actual != expected or selected_now != request.get("selection_plan")
                        or selected_sha != spec.get("selection_plan_sha256")
                        or c.digest((directory/"artifact-binding.json").read_bytes()) != package.BINDING_SHA256
                        or (directory/"selection.json").read_bytes() != c.encoded(selected_now)):
                    raise ValueError("SQL_TASK_SELECTION_CHANGED")
            self.owner.change(tid,status="preparing")
            if not inspect_tool(self.root)["ready"]: raise ValueError("SEMGREP_TOOL_RECEIPT_CHANGED")
            pack=package.load(self.root)
            source=ordinary(directory/"source"); source.mkdir(exist_ok=False)
            rules=ordinary(directory/"rules"); rules.mkdir(exist_ok=False)
            reader=SecurityProjects(self.root,self.store).sources
            for entry in spec["inputs"]:
                save_new(ordinary(source/c.relative_path(entry["path"])),reader.read(request["snapshot"]["upload_id"],entry))
            for entry in pack["files"]:
                save_new(rules/entry["path"],ordinary(package.folder(self.root)/entry["path"]).read_bytes())
            save_new(directory/"rulepack-manifest.json",ordinary(package.folder(self.root)/"manifest.json").read_bytes())
            save_new(directory/"source-manifest.json",c.encoded({"schema":"semgrep-selected-source/v1","snapshot":request["snapshot"],
                "inputs":spec["inputs"],"project_config_loaded":False,"source_execution":False,"excluded_count":spec["excluded_count"]}))
            # 仅复核本次选中的源／规则副本并重载规则包身份，不声称已经检查所有未选项目文件。
            def verify_copies():
                for entry in spec["inputs"]:
                    path=ordinary(source/entry["path"])
                    if path.stat().st_size!=entry["bytes"] or file_sha(path)!=entry["sha256"]: raise ValueError("SEMGREP_SOURCE_COPY_CHANGED")
                for entry in pack["files"]:
                    if file_sha(rules/entry["path"])!=entry["sha256"]: raise ValueError("SEMGREP_RULE_COPY_CHANGED")
                package.load(self.root)
            verify_copies()
            cli=DockerCommands(self.root,directory,expected_executable_sha=spec["docker_sha256"])
            # 核本机已有镜像身份后留本次invocation，不在此拉取或替换镜像；Docker程序摘要沿spec绑定。
            local_image=validate_image(cli.require(cli.command(["image","inspect",IMAGE]))["out"])
            arguments=adapter.arguments()
            argv=container.create_arguments(request,directory,arguments)
            save_new(directory/"invocation.json",c.encoded({"schema":"semgrep-invocation/v1","image_id":IMAGE_ID,
                "config_digest":CONFIG_DIGEST,"manifest_digest":MANIFEST_DIGEST,
                "docker_image_id":local_image["Id"],"identity_policy":IDENTITY_POLICY,
                "create_arguments":argv,"engine_arguments":arguments,"profile":container.profile(request),"network":"none",
                "environment":container.environment(request),
                "rule_pack_sha256":package.SHA256,"source_execution":False,"project_config_loaded":False}))
            if self.owner.cancel_flags[tid].is_set():
                stop_reason="cancelled"
            else:
                # 创建意图先耐久记录再发命令，回包丢失不能因缺CID就声明从未创建。
                create_intent=True; started=timestamp()
                self.owner.change(tid,launch_intent=True,status="creating_container",started_at=started)
                creation=cli.require(cli.command(argv))
                cid=creation["out"].decode("ascii").strip()
                if not re.fullmatch(r"[0-9a-f]{64}",cid): raise ValueError("CONTAINER_CREATE_ID_MISSING")
                created=True
                item=container.inspect_container(cli,cid,request,directory,arguments)
                identity={"id":cid,"image_id":item["Image"],"name":item["Name"],"labels":container.labels(request)}
                self.owner.change(tid,container=identity,status="container_created")
                # 容器已创建但未启动时也要进入finally收尾，不能把取消回执当作资源从未存在。
                if self.owner.cancel_flags[tid].is_set():
                    stop_reason="cancelled"
                    return  # finally removes the never-started, bound container
                # 用实际inspect观察更新running展示；进度更新不构成终态、退出或资源释放证明。
                def tick():
                    current=container.inspect_container(cli,cid,request,directory,arguments)
                    state,_,_=records.load(directory)
                    if current["State"].get("Running") and state["status"]!="running": self.owner.change(tid,status="running")
                # 先记录停止原因，再核本容器绑定并调用既定Docker stop宽限；命令返回仍不是退出确认。
                def stop(reason):
                    nonlocal stop_reason
                    stop_reason=reason; self.owner.change(tid,status="stopping",stop_reason=reason)
                    # stop performs bounded TERM then Docker's timeout handling,
                    # only for this full ID after binding/isolation verification.
                    container.inspect_container(cli,cid,request,directory,arguments)
                    cli.require(cli.command(["container","stop","--time","5",cid],timeout=15))
                run=cli.command(["container","start","--attach",cid],timeout=spec["limits"]["timeout_seconds"],
                    stdout_limit=spec["limits"]["stdout_bytes"],stderr_limit=spec["limits"]["stderr_bytes"],
                    tick=tick,interrupt=stop,cancel=self.owner.cancel_flags[tid])
                if run["interrupted"] and stop_reason is None: stop_reason=run["interrupted"]
                # 完整采集同时要求双流结束、无截断和attach helper退出；保留输出不等于输出可用于判定。
                capture_ok=run["capture_complete"] and not run["output_truncated"] and run["helper_exit_confirmed"]
                save_new(directory/"stdout.json",run["out"]); save_new(directory/"stderr.log",run["err"])
                current=container.inspect_container(cli,cid,request,directory,arguments)
                ended=current["State"].get("Running") is False and current["State"].get("Status") in {"exited","dead"}
                exit_code=current["State"].get("ExitCode")
                if not ended: raise ValueError("CONTAINER_EXIT_UNCONFIRMED")
                if current["State"].get("OOMKilled"): raise ValueError("CONTAINER_MEMORY_LIMIT")
                if not capture_ok or run["error"]: raise ValueError("SEMGREP_CAPTURE_OR_HELPER_INCOMPLETE")
                verify_copies()
                if not stop_reason:
                    if run["exit_code"]!=0: raise ValueError("SEMGREP_ATTACH_EXIT_FAILURE")
                    self.owner.change(tid,status="collecting",exit_code=exit_code)
                    text_artifacts={}
                    # v3从容器取具名文本，v4／v5沿本次stderr取工具文本；这些是静态工具证据，不是目标SQL运行trace。
                    if request['schema'] in {'security-semgrep-task-request/v3','security-semgrep-task-request/v4','security-semgrep-task-request/v5'}:
                        text_raw=sql_text_evidence.collect(cli,cid) if request['schema']=='security-semgrep-task-request/v3' else run['err']
                        save_new(directory/'dataflow.txt',text_raw)
                        text_artifacts['dataflow_text']=text_raw
                    result=adapter.parse({"stdout":run["out"],"exit_code":exit_code,"spec":spec,"pack":pack,
                        "reader":lambda e: ordinary(source/e["path"]).read_bytes(),**text_artifacts})
                    result.update(task_id=tid,snapshot_id=request["snapshot"]["id"],image_id=IMAGE_ID,
                                  config_digest=CONFIG_DIGEST,manifest_digest=MANIFEST_DIGEST,
                                  docker_image_id=identity["image_id"],identity_policy=IDENTITY_POLICY,
                                  plan_sha256=request["plan_sha256"],execution_interval=[started,timestamp()])
        except Exception as exc:
            error=exc.message if isinstance(exc,StoreError) else type(exc).__name__+":"+str(exc)[:200]
        finally:
            try:
                if cli is not None and request is not None and create_intent:
                    # A lost create ACK is not absence. Recover a full ID only
                    # from this deterministic name and the immutable bindings.
                    # 创建回包缺失时按本次确定名字交专用inspect核完整绑定后恢复CID，不直接按名字认领或重发创建。
                    ref=identity["id"] if identity else "security-sast-"+tid
                    current=container.inspect_container(cli,ref,request,directory,adapter.arguments())
                    if identity is None:
                        identity={"id":current["Id"],"image_id":current["Image"],"name":current["Name"],"labels":container.labels(request)}
                        self.owner.change(tid,container=identity)
                    if current["State"].get("Running"):
                        cli.require(cli.command(["container","stop","--time","5",identity["id"]],timeout=15))
                        current=container.inspect_container(cli,identity["id"],request,directory,adapter.arguments())
                    ended=current["State"].get("Running") is False and current["State"].get("Status") in {"created","exited","dead"}
                    if not ended: raise ValueError("CONTAINER_STILL_ACTIVE")
                    cli.require(cli.command(["container","rm",identity["id"]]))
                    removed=container.absent(cli,identity["id"])
                # 有创建意图须同时核结束与移除，且任何未知管理helper都阻止释放；此处不作独立宿主OS进程核验。
                released=(not create_intent or ended and removed) and (cli is None or not cli.unknown)
            except Exception as exc:
                released=False
                if error is None: error=type(exc).__name__+":"+str(exc)[:160]
            try:
                if cli is not None: save_new(directory/"management-index.json",c.encoded({"schema":"semgrep-management-index/v1","commands":cli.index,"unknown_helper":cli.unknown}))
                # 只在结果存在、无错误／停止且责任释放时独占保存归一结果；错误分支不补空成功文件。
                if result is not None and not error and not stop_reason and released:
                    raw=c.encoded(result)
                    if len(raw)>48*1024*1024: raise ValueError("NORMALIZED_RESULT_LIMIT")
                    save_new(directory/"result.json",raw)
                status=stop_reason if stop_reason in {"cancelled","timed_out"} else "failed" if error or stop_reason else "completed"
                artifacts={name:{"bytes":(directory/name).stat().st_size,"sha256":file_sha(directory/name)}
                           for name in ARTIFACTS-{"container-receipt.json","reconciliation.json"} if (directory/name).is_file()}
                state,_,_=records.load(directory)
                receipt={"schema":"security-container-receipt/v1","task_id":tid,"request_sha256":state["request_sha256"],
                         "container":identity,"create_intent":create_intent,"container_exit_observed":ended,
                         "container_removed":removed,"helpers_exit_confirmed":cli is None or not cli.unknown,
                         "exit_confirmed":released,"cleanup_state":"released_evidence_retained" if released else "unknown",
                         "exit_code":exit_code,"stop_reason":stop_reason,"error":error,"finished_at":timestamp(),
                         "capture_complete":capture_ok,"evidence_deleted":False}
                save_new(directory/"container-receipt.json",c.encoded(receipt))
                artifacts["container-receipt.json"]={"bytes":(directory/"container-receipt.json").stat().st_size,"sha256":file_sha(directory/"container-receipt.json")}
                # 任务终态和分析可用性分列；未满足good时result=None／analysis_state=unavailable，不把缺结果计成零候选。
                good=result is not None and not error and not stop_reason and released
                self.owner.change(tid,status=status if released else "execution_unknown",container=identity,
                    cleanup_state=receipt["cleanup_state"],exit_confirmed=released,finished_at=receipt["finished_at"],
                    exit_code=exit_code,stop_reason=stop_reason,error=error,artifacts=artifacts,
                    analysis_state=result["analysis_state"] if good else "unavailable",
                    result={k:result[k] for k in ("selected_file_count","scanned_file_count","observation_count","conclusion")} if good else None)
            except Exception:
                # 回执或最终事件写入失败不擦除旧责任标记，也不自动重跑或修齐结果。
                # Do not clear the existing responsibility event on sealing failure.
                pass

    # 显式核清限定原管理进程世代／Job及原容器，可普通移除已停止容器；不重启工具或重造分析结果，核清后追加failed。
    # 原控制器必须已缺席；有创建意图但无完整容器身份仍拒绝，不靠名称查询失败推断已释放。
    def reconcile(self,tid,payload,key):
        from .tasks import absent as process_absent
        c.fields(payload,{"schema"}); c.schema(payload["schema"],"security-task-control/v1")
        request=self.owner.indexed(tid,allow_missing=True)
        if request is None: request=read_json(records.folder(self.root,tid)/"request.json")
        adapter, _ = self.components(request["specification"])
        def operation(db):
            state=self.owner.detail(tid)
            directory=records.folder(self.root,tid)
            if records.released(directory,state): return {"id":tid,"already_ended":True}
            if not process_absent(state["controller"]):
                c.fail("SEMGREP_CONTROLLER_PRESENT","原控制器仍在，未知管理线程责任不能由另一次核对抹去；请保留原件反馈。",409)
            # Each durable helper identity/Job must actually be absent/empty.
            from .windows_job import WindowsJob
            # 逐个已持久记录的helper启动意图要求身份可读、原世代缺席及命名Job为空；缺身份保持未知。
            for intent_path in ordinary(directory/"management").glob("*.intent.json"):
                intent=read_json(intent_path)
                process_path=intent_path.with_name(intent_path.name.replace(".intent.json",".process.json"))
                if not process_path.is_file(): c.fail("HELPER_IDENTITY_UNKNOWN","管理命令有启动意图但无身份，保留责任。",409)
                if not process_absent(read_json(process_path)): c.fail("HELPER_PRESENT","原管理进程世代仍在。",409)
                job=WindowsJob(intent["job_name"],existing=True)
                try:
                    if job.active()!=0: c.fail("HELPER_JOB_ACTIVE","原管理Job仍活动。",409)
                finally: job.close()
            cli=DockerCommands(self.root,directory,expected_executable_sha=request["specification"]["docker_sha256"])
            identity=state.get("container")
            ended=removed=False
            if state["launch_intent"]:
                if identity is None: c.fail("CONTAINER_IDENTITY_UNKNOWN","创建意图无完整容器ID，不能由名称未找到推定已释放。",409)
                # 仅完整ID未缺席时核现有容器；仍运行则拒绝接管，已停止才普通移除并再次核缺席。
                if not container.absent(cli,identity["id"]):
                    current=container.inspect_container(cli,identity["id"],request,directory,adapter.arguments())
                    if current["State"].get("Running"): c.fail("CONTAINER_PRESENT","原容器仍在运行；本核对不自动接管。",409)
                    ended=True
                    cli.require(cli.command(["container","rm",identity["id"]]))
                removed=container.absent(cli,identity["id"])
                if not removed or cli.unknown: c.fail("CONTAINER_RELEASE_UNKNOWN","移除未核清。",409)
            receipt={"schema":"security-container-reconciliation/v1","task_id":tid,"request_sha256":state["request_sha256"],
                     "container":identity,"create_intent":state["launch_intent"],"container_exit_observed":ended,
                     "container_removed":removed,"helpers_exit_confirmed":True,"exit_confirmed":True,
                     "cleanup_state":"released_evidence_retained","finished_at":timestamp(),"result_recreated":False,
                     "reconciliation_commands":cli.index}
            save_new(directory/"reconciliation.json",c.encoded(receipt))
            artifacts={**state["artifacts"],"reconciliation.json":{"bytes":(directory/"reconciliation.json").stat().st_size,"sha256":file_sha(directory/"reconciliation.json")}}
            self.owner.change(tid,status="failed",container=identity,release_receipt="reconciliation.json",artifacts=artifacts,
                exit_confirmed=True,cleanup_state="released_evidence_retained",result=None,analysis_state="unavailable",
                error="原控制器中断后显式核清原资源；没有补造分析。",finished_at=timestamp())
            return {"id":tid,"reconciled":True,"status":"failed"}
        return self.store.command(key,"security.semgrep.reconcile",{"id":tid,**payload},operation)
