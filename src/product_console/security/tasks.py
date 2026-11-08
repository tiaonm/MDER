# 当前安全任务协调入口：OSV任务自行监督，Semgrep／原生任务分派给专属适配；GET只回读，不启动检测。
# 数据库索引、耐久事件、实际进程／Job退出和分析结果是不同事实，未知责任不能用结束标签解除。
"""Single-operator durable OSV tasks. Only POST admission starts a worker."""
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import threading
import time
import uuid

import psutil
from psycopg.types.json import Jsonb

from .. import __version__
from ..local_projects import ordinary, save_new
from ..store import timestamp, StoreError
from . import contracts as c
from .adapters.osv import OSVAdapter, OSVExecutionError, COMPATIBILITY_POLICY, prepare_engine_input, strict_json
from .osv_tool import executable, inspect as inspect_tool, file_sha, SHA256
from .projects import SecurityProjects
from . import task_records as records
from .windows_job import WindowsJob


# 按PID和创建时间判断原世代是否缺席；只把NoSuchProcess作为不存在，其他检查错误不吞成已退出。
def absent(identity):
    try:
        return abs(psutil.Process(identity["pid"]).create_time() - identity["create_time"]) > .01
    except psutil.NoSuchProcess:
        return True


class SecurityTasks:
    # 每服务共享协调锁和线程／取消表，专属引擎复用本管理器的索引与事件责任。
    def __init__(self, server):
        self.server, self.root, self.store = server, server.root, server.store
        self.lock = threading.RLock()
        self.threads, self.cancel_flags = {}, {}
        self.adapter = OSVAdapter()
        from .semgrep_tasks import SemgrepTasks
        self.sast = SemgrepTasks(self)
        from .native_tasks import NativeTasks
        self.native = NativeTasks(self)

    # 缺表明确要求既定Prepare，不在请求处理期间自动迁移数据库。
    def require_schema(self, db):
        if not db.execute("SELECT to_regclass('d9_product.security_jobs') AS table_ref").fetchone()["table_ref"]:
            c.fail("TASK_SCHEMA", "请先由用户执行阶段3 Prepare；没有自动迁移。", 503)

    # 只查当前工作区任务并核请求摘要、ID及工作区；allow_missing仅允许进入孤立材料核对分支。
    def indexed(self, task_id, *, allow_missing=False):
        records.folder(self.root, task_id)
        with self.store.connect() as db:
            self.require_schema(db)
            row = db.execute("SELECT request,request_sha256 FROM security_jobs WHERE workspace=%s AND id=%s",
                             (self.store.workspace, task_id)).fetchone()
        if not row:
            if allow_missing:
                return None
            c.fail("TASK_NOT_FOUND", "当前工作区没有此已提交任务。", 404)
        if (c.digest(c.encoded(row["request"])) != row["request_sha256"]
                or row["request"].get("id") != task_id or row["request"].get("workspace") != self.store.workspace):
            c.fail("TASK_REQUEST_CHANGED", "任务请求摘要不一致。", 409)
        return row["request"]

    # saved status与observed_status分列：孤立未提交、收尾原件不足或原监督者缺席都显示待核，不改旧事件。
    # GET不能借stdout补造分析结果，也不自动恢复或重发中断任务。
    def detail(self, task_id):
        request = self.indexed(task_id, allow_missing=True)
        with self.lock:
            state, _, _ = records.load(records.folder(self.root, task_id))
            indexed = request is not None
            if request is None:
                path = ordinary(records.folder(self.root, task_id) / "request.json")
                if path.stat().st_size > (4 * 1024 * 1024 if state.get('engine')=='native-sast' else 128 * 1024):
                    c.fail("TASK_REQUEST_LIMIT", "未提交请求原件超限。", 409)
                request = strict_json(path.read_bytes())
                if request.get("id") != task_id or request.get("workspace") != self.store.workspace:
                    c.fail("TASK_ORPHAN_BINDING", "孤立材料归属不一致。", 409)
            if state["workspace"] != self.store.workspace or state["request_sha256"] != c.digest(c.encoded(request)):
                c.fail("TASK_BINDING", "任务身份与数据库请求不一致。", 409)
            result = deepcopy(state)
            result["index_state"] = "committed" if indexed else "not_committed"
        try:
            release_proven = records.released(records.folder(self.root, task_id), result)
        except (OSError, ValueError, KeyError, TypeError):
            release_proven = False
        if not indexed and not release_proven:
            result["observed_status"] = "execution_unknown"
            result["note"] = "有请求原件但数据库未提交任务，未当作已执行；请显式核对收尾。"
        elif result["status"] in records.TERMINAL and not release_proven:
            result["observed_status"] = "execution_unknown"
            result["note"] = "结束标签缺少可核的退出/清理原件，保留责任。"
        elif result["status"] not in records.TERMINAL and absent(result["controller"]):
            result["observed_status"] = "execution_unknown"
            result["note"] = "原控制器已退出；GET不自动恢复/启动，请显式核对收尾。"
        elif (result["status"] not in records.TERMINAL and result["controller"]["instance_id"] == self.server.instance_id
              and not (task_id in self.threads and self.threads[task_id].is_alive())):
            result["observed_status"] = "execution_unknown"
            result["note"] = "监督线程已不在但缺少最终收尾记录，请显式核对；GET不重跑。"
        else:
            result["observed_status"] = result["status"]
        return result

    # 数据库已提交任务加当前工作区孤立事件目录共同列示，磁盘存在不冒充数据库已提交。
    def list(self):
        with self.store.connect() as db:
            self.require_schema(db)
            rows = db.execute("SELECT id FROM security_jobs WHERE workspace=%s ORDER BY created_at DESC,id",
                              (self.store.workspace,)).fetchall()
        ids = [row["id"] for row in rows]
        here = records.base(self.root)
        if here.exists():
            for directory in here.iterdir():
                ordinary(directory)
                if directory.is_dir() and records.ID.fullmatch(directory.name) and directory.name not in ids:
                    state, _, _ = records.load(directory)
                    if state.get("workspace") == self.store.workspace:
                        ids.append(directory.name)
        return [self.detail(task_id) for task_id in ids]

    # 读取固定工具、可准备输入和schema三项就绪；ready不表示gaps为空，更不是已执行或结论有效。
    def readiness(self, snapshot_id):
        detail = SecurityProjects(self.root, self.store).detail(snapshot_id)
        tool = inspect_tool(self.root)
        gaps, inputs = [], []
        try:
            spec = self.adapter.prepare({}, {"snapshot": detail["snapshot"], "reader": lambda e:
                    SecurityProjects(self.root, self.store).sources.read(detail["snapshot"]["upload_id"], e)})
            inputs, gaps = spec["inputs"], spec["gaps"]
        except (StoreError, ValueError, UnicodeError) as exc:
            gaps = [exc.message if isinstance(exc, StoreError) else "依赖输入格式无法按首批方式读取。"]
        with self.store.connect() as db:
            present = bool(db.execute("SELECT to_regclass('d9_product.security_jobs') AS table_ref").fetchone()["table_ref"])
        return {"schema": "security-osv-readiness/v1", "snapshot_id": snapshot_id,
                "expected_plan_sha256": detail["plan"]["sha256"], "tool": tool, "inputs": inputs,
                "gaps": gaps, "task_schema_ready": present, "ready": tool["ready"] and bool(inputs) and present,
                "network_notice": "将组件名/版本等查询信息发送到OSV服务；不上传完整项目。"}

    # 在协调锁内读取最新事件后追加变更，不原地重写历史状态文件。
    def change(self, task_id, **changes):
        with self.lock:
            directory = records.folder(self.root, task_id)
            state, _, _ = records.load(directory)
            return records.append(directory, state, **changes)

    # POST必须明确同意在线组件查询，并绑定当前计划、固定工具及仅OSV方法；不接受任意引擎列表。
    # 新任务先写请求／事件并提交数据库，再按原控制器身份启动线程；文件写入不随数据库事务自动回滚。
    def admit(self, payload, key):
        c.fields(payload, {"schema", "snapshot_id", "expected_plan_sha256", "expected_tool_sha256", "engines", "network_confirmed"})
        c.schema(payload["schema"], "security-run-request/v2")
        if payload["engines"] != ["osv-scanner"] or payload["network_confirmed"] is not True:
            c.fail("OSV_CONFIRMATION", "首批仅OSV依赖方法，需要明确确认在线组件查询。")
        detail = SecurityProjects(self.root, self.store).detail(payload["snapshot_id"])
        if payload["expected_plan_sha256"] != detail["plan"]["sha256"] or payload["expected_tool_sha256"] != SHA256:
            c.fail("RUN_BINDING", "计划或工具身份已变化，请刷新后确认。", 409)
        if not inspect_tool(self.root)["ready"]:
            c.fail("OSV_TOOL_NOT_READY", "固定工具字节尚未准备。", 409)
        sources = SecurityProjects(self.root, self.store).sources
        spec = self.adapter.prepare(payload, {"snapshot": detail["snapshot"],
                 "reader": lambda entry: sources.read(detail["snapshot"]["upload_id"], entry)})

        # 安全执行域事务锁与全局残留责任检查共同限制并发；达到上限不自动删除旧任务，孤立同键原件不得覆盖。
        def operation(db):
            self.require_schema(db)
            db.execute("SELECT pg_advisory_xact_lock(hashtextextended('security.single-execution',0))")
            if records.has_retained_responsibility(self.root):
                c.fail("TASK_ACTIVE", "已有安全任务活动或责任待核，请先停止/核对。", 409)
            if db.execute("SELECT count(*) AS count FROM security_jobs WHERE workspace=%s", (self.store.workspace,)).fetchone()["count"] >= 50:
                c.fail("TASK_LIMIT", "任务达到50份额度；不自动删除历史。", 409)
            task_id = "st-" + uuid.uuid5(uuid.NAMESPACE_URL, self.store.workspace + ":osv:" + key).hex
            request = {"schema": "security-osv-task-request/v1", "workspace": self.store.workspace,
                       "id": task_id, "snapshot": {k: detail["snapshot"][k] for k in
                         ("id", "project_id", "name", "version_label", "upload_id", "source_sha256", "selection_sha256")},
                       "plan_sha256": detail["plan"]["sha256"], "specification": spec,
                       "created_at": timestamp(), "platform_version": __version__}
            if "calibration" in detail["snapshot"]:
                request["snapshot"]["calibration"] = deepcopy(detail["snapshot"]["calibration"])
            directory = records.folder(self.root, task_id)
            if directory.exists():
                c.fail("TASK_REQUEST_RETAINED", "同一请求已有未提交原件；先核对收尾，再结束本页请求后重新发起，未覆盖原件。", 409)
            directory.mkdir(parents=True, exist_ok=False)
            state = {"schema": "security-task-state/v1", "id": task_id, "workspace": self.store.workspace,
                     "snapshot_id": payload["snapshot_id"], "project_name": detail["snapshot"]["name"],
                     "created_at": request["created_at"], "request_sha256": c.digest(c.encoded(request)),
                     "controller": dict(self.server.process_identity), "job_name": "Local\\Security-" + task_id + "-" + uuid.uuid4().hex,
                     "status": "queued", "cleanup_state": "pending", "cancel_requested": False,
                     "launch_intent": False, "process": None, "exit_confirmed": False,
                     "analysis_state": "not_executed", "result": None, "error": None, "artifacts": {}}
            save_new(directory / "request.json", c.encoded(request))
            records.append(directory, state)
            db.execute("INSERT INTO security_jobs(workspace,id,request,request_sha256,created_at) VALUES (%s,%s,%s,%s,%s)",
                       (self.store.workspace, task_id, Jsonb(request), c.digest(c.encoded(request)), request["created_at"]))
            return {"id": task_id, "status": "queued", "snapshot_id": payload["snapshot_id"]}

        answer = self.store.command(key, "security.osv.create", payload, operation)
        with self.lock:
            task_id = answer["id"]
            state = self.detail(task_id)
            if state["controller"]["instance_id"] == self.server.instance_id and state["status"] == "queued" and task_id not in self.threads:
                self.cancel_flags[task_id] = threading.Event()
                if state["cancel_requested"]:
                    self.cancel_flags[task_id].set()
                thread = threading.Thread(target=self.run, args=(task_id,), name=task_id, daemon=True)
                self.threads[task_id] = thread
                thread.start()
        return self.detail(task_id)

    # stop仅耐久锁存意图；reconcile显式走相应引擎核清，不能把请求回执当实际退出。
    def control(self, task_id, payload, key, *, reconcile=False):
        c.fields(payload, {"schema"})
        c.schema(payload["schema"], "security-task-control/v1")
        state = self.detail(task_id)
        if state.get("engine") == "semgrep-ce" and reconcile:
            return self.sast.reconcile(task_id, payload, key)
        if state.get("engine") == "native-sast" and reconcile:
            return self.native.reconcile(task_id, payload, key)
        command_namespace = "security.semgrep" if state.get("engine") == "semgrep-ce" else "security.osv"
        self.indexed(task_id, allow_missing=reconcile)
        # OSV核清要求原控制器缺席或本实例无活动线程、启动身份完整、原进程世代缺席及Job空集；只追加失败核清，不重造分析结果。
        def operation(db):
            with self.lock:
                state = self.detail(task_id)
                if records.released(records.folder(self.root, task_id), state):
                    return {"id": task_id, "already_ended": True}
                if not reconcile:
                    self.change(task_id, cancel_requested=True)
                    if task_id in self.cancel_flags:
                        self.cancel_flags[task_id].set()
                    return {"id": task_id, "stop_requested": True, "exit_confirmed": False,
                            "note": "请求已保存；不代表已退出或清理。"}
                own_idle = (state["controller"]["instance_id"] == self.server.instance_id and
                            not (task_id in self.threads and self.threads[task_id].is_alive()))
                if not absent(state["controller"]) and not own_idle:
                    c.fail("CONTROLLER_ACTIVE", "原控制器仍在，请等待或使用停止请求。", 409)
                identity = state.get("process")
                if state["launch_intent"] and not identity:
                    c.fail("LAUNCH_IDENTITY_UNKNOWN", "启动意图存在但进程身份缺失，保留未知责任，请反馈原件。", 409)
                if identity and not absent(identity):
                    c.fail("PROCESS_STILL_PRESENT", "原进程世代仍在，不能以控制器退出替代清理。", 409)
                job = WindowsJob(state["job_name"], existing=True)
                try:
                    active_count = job.active()
                    if active_count != 0:
                        c.fail("JOB_STILL_ACTIVE", "原任务Job仍有进程，保留责任。", 409)
                finally:
                    job.close()
                receipt = {"schema": "security-task-reconciliation/v1", "task_id": task_id,
                           "job_name": state["job_name"], "process": state.get("process"),
                           "exit_confirmed": True, "cleanup_state": "released_evidence_retained",
                           "original_process_generation_absent": True, "job_active_processes_observed": active_count,
                           "recorded_at": timestamp(), "controller_interrupted": not own_idle, "result_recreated": False}
                directory = records.folder(self.root, task_id)
                save_new(directory / "reconciliation.json", c.encoded(receipt))
                artifacts = {**state["artifacts"], "reconciliation.json": {"bytes": (directory / "reconciliation.json").stat().st_size,
                                  "sha256": file_sha(directory / "reconciliation.json")}}
                result = self.change(task_id, status="failed", cleanup_state="released_evidence_retained", artifacts=artifacts,
                        release_receipt="reconciliation.json",
                        exit_confirmed=True, error="控制器中断；显式核到原进程世代不存在且Job无活动进程，未补造分析结果。",
                        analysis_state="unavailable", result=None, finished_at=timestamp(), reconciliation=True)
                return {"id": task_id, "reconciled": True, "status": result["status"]}
        return self.store.command(key, command_namespace + (".reconcile" if reconcile else ".stop"), {"id": task_id, **payload}, operation)

    # 启动前重核请求、适配版本、工具和源副本，原始清单与兼容变换输入分开保留来源。
    # 仅平台固定工具执行；进程先挂起、登记身份、加入本轮Job再恢复，输出和期限有界，所有分支保留真实收尾责任。
    def run(self, task_id):
        directory = records.folder(self.root, task_id)
        process = job = None
        readers, overflow = [], threading.Event()
        stop_reason, error, result, returncode = None, None, None, None
        exit_confirmed = False
        active_count = None
        try:
            request = self.indexed(task_id)
            if c.digest((directory / "request.json").read_bytes()) != c.digest(c.encoded(request)):
                raise ValueError("REQUEST_ORIGINAL_CHANGED")
            state = self.change(task_id, status="preparing")
            spec, binding = request["specification"], request["snapshot"]
            if (spec.get("schema") != "osv-specification/v2"
                    or spec.get("adapter_version") != self.adapter.descriptor.adapter_version
                    or spec.get("compatibility_policy") != COMPATIBILITY_POLICY):
                raise ValueError("OSV_SPECIFICATION_VERSION_CHANGED_CREATE_NEW_TASK")
            if not inspect_tool(self.root)["ready"]:
                raise ValueError("TOOL_IDENTITY_CHANGED")
            work = ordinary(directory / "work")
            work.mkdir(exist_ok=False)
            engine_work = ordinary(directory / "engine-inputs")
            for name in ("cache", "temp", "home"):
                (directory / name).mkdir(exist_ok=False)
            sources = SecurityProjects(self.root, self.store).sources
            input_provenance, engine_paths = [], {}
            for entry in spec["inputs"]:
                raw = sources.read(binding["upload_id"], entry)
                engine_raw, changes = prepare_engine_input(entry, raw)
                relative = c.relative_path(entry["path"])
                save_new(ordinary(work / relative), raw)
                # Normal inputs use their existing work copy. Only changed
                # parser inputs need another file, never another project copy.
                engine_path = ordinary(engine_work / relative) if changes else ordinary(work / relative)
                if changes:
                    save_new(engine_path, engine_raw)
                engine_paths[entry["path"]] = engine_path
                input_provenance.append({"source": dict(entry),
                    "original_copy": "work/" + entry["path"],
                    "engine_input": {"path": ("engine-inputs/" if changes else "work/") + entry["path"],
                                     "bytes": len(engine_raw), "sha256": c.digest(engine_raw)},
                    "policy": COMPATIBILITY_POLICY if changes else "unchanged-bytes/v1",
                    "changes": changes})
            compatibility_raw = c.encoded({"schema": "osv-input-provenance/v1", "task_id": task_id,
                "adapter_version": self.adapter.descriptor.adapter_version, "inputs": input_provenance,
                "source_modified": False, "versions_resolved": False, "dependencies_installed": False})
            if len(compatibility_raw) > 8 * 1024 * 1024:
                raise ValueError("OSV_COMPATIBILITY_MANIFEST_LIMIT")
            save_new(directory / "input-compatibility.json", compatibility_raw)
            save_new(work / "platform.toml", b"# Platform-owned empty override; no project config loaded.\n")

            # 同时复核原始工作副本、发生变换的引擎输入及兼容来源清单，不能用派生输入替代原被测字节。
            def verify_inputs():
                for item in input_provenance:
                    original, engine_input = item["source"], item["engine_input"]
                    if file_sha(work / original["path"]) != original["sha256"]:
                        raise ValueError("INPUT_COPY_CHANGED")
                    if engine_input["path"] != item["original_copy"] and file_sha(directory / engine_input["path"]) != engine_input["sha256"]:
                        raise ValueError("ENGINE_INPUT_COPY_CHANGED")
                if file_sha(directory / "input-compatibility.json") != c.digest(compatibility_raw):
                    raise ValueError("INPUT_PROVENANCE_CHANGED")

            arguments = self.adapter.arguments(work, spec["inputs"], engine_paths=engine_paths)
            save_new(directory / "invocation.json", c.encoded({"arguments": arguments, "tool_sha256": SHA256,
                     "network": spec["network"], "inputs": spec["inputs"], "source_execution": False,
                     "adapter_version": self.adapter.descriptor.adapter_version,
                     "input_provenance": {"artifact": "input-compatibility.json", "sha256": c.digest(compatibility_raw)}}))
            if self.cancel_flags[task_id].is_set():
                stop_reason = "cancelled"
            else:
                job = WindowsJob(state["job_name"])
                env = {k: v for k, v in os.environ.items() if k.upper() in {"SYSTEMROOT", "WINDIR", "SYSTEMDRIVE"}}
                env.update({"HOME": str(directory / "home"), "USERPROFILE": str(directory / "home"),
                            "LOCALAPPDATA": str(directory / "cache"), "APPDATA": str(directory / "cache"),
                            "XDG_CACHE_HOME": str(directory / "cache"), "TEMP": str(directory / "temp"), "TMP": str(directory / "temp"),
                            "PATH": str(Path(os.environ["SystemRoot"]) / "System32")})
                started_at = timestamp()
                verify_inputs()
                if file_sha(executable(self.root)) != SHA256:
                    raise ValueError("TOOL_IDENTITY_CHANGED_BEFORE_LAUNCH")
                # 启动意图先落盘，创建回包缺失时不能据未存PID断言未启动。
                self.change(task_id, launch_intent=True, started_at=started_at)
                process = subprocess.Popen([str(executable(self.root)), *arguments], cwd=work, env=env,
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False,
                    creationflags=subprocess.CREATE_NO_WINDOW | 0x00000004)
                tracked_process = psutil.Process(process.pid)
                identity = {"pid": process.pid, "create_time": tracked_process.create_time()}
                self.change(task_id, process=identity, status="launching_suspended")
                # 实际归属Job成功后才恢复挂起进程；分配失败仍负责终止本次自有Popen。
                job.assign(process)
                self.change(task_id, job_assigned=True)
                if process.poll() is not None or abs(tracked_process.create_time() - identity["create_time"]) > .01:
                    raise ValueError("PROCESS_GENERATION_CHANGED_BEFORE_RESUME")
                tracked_process.resume()
                self.change(task_id, status="running")

                # 限量保存但继续排空管道，溢出或采集异常触发停止；线程结束才可固定该流原件。
                def capture(pipe, path, limit):
                    try:
                        with path.open("xb") as stream:
                            count = 0
                            while block := pipe.read(65536):
                                room = max(0, limit - count)
                                stream.write(block[:room])
                                count += len(block)
                                if count > limit:
                                    overflow.set()
                            stream.flush()
                            os.fsync(stream.fileno())
                    except Exception:
                        overflow.set()
                    finally:
                        pipe.close()
                for pipe, name, limit in ((process.stdout, "stdout.json", spec["limits"]["stdout_bytes"]),
                                          (process.stderr, "stderr.log", spec["limits"]["stderr_bytes"])):
                    reader = threading.Thread(target=capture, args=(pipe, directory / name, limit), daemon=True)
                    reader.start()
                    readers.append(reader)
                deadline = time.monotonic() + spec["limits"]["timeout_seconds"]
                while process.poll() is None:
                    if self.cancel_flags[task_id].is_set():
                        stop_reason = "cancelled"
                    elif time.monotonic() >= deadline:
                        stop_reason = "timed_out"
                    elif overflow.is_set():
                        stop_reason = "output_limit"
                    if stop_reason:
                        self.change(task_id, status="stopping", stop_reason=stop_reason)
                        job.terminate()
                        break
                    time.sleep(.1)
                returncode = process.wait(timeout=10)
                for reader in readers:
                    reader.join(timeout=5)
                active_count = job.active()
                exit_confirmed = active_count == 0 and not any(t.is_alive() for t in readers)
                if not exit_confirmed:
                    raise ValueError("EXIT_OR_CAPTURE_UNCONFIRMED")
                verify_inputs()
                if file_sha(executable(self.root)) != SHA256:
                    raise ValueError("TOOL_IDENTITY_CHANGED_AFTER_LAUNCH")
                if overflow.is_set():
                    raise ValueError("OUTPUT_INCOMPLETE")
                if not stop_reason:
                    self.change(task_id, status="collecting", exit_code=returncode, exit_confirmed=True)
                    result = self.adapter.parse({"stdout": (directory / "stdout.json").read_bytes(),
                        "stderr": (directory / "stderr.log").read_bytes(), "work": work, "engine_paths": engine_paths,
                        "inputs": spec["inputs"], "exit_code": returncode, "gaps": spec["gaps"]})
                    result.update({"task_id": task_id, "snapshot_id": binding["id"], "tool_sha256": SHA256,
                                   "plan_sha256": request["plan_sha256"], "query_interval": [started_at, timestamp()],
                                   "adapter_version": self.adapter.descriptor.adapter_version,
                                   "input_provenance": input_provenance})
                    raw_result = c.encoded(result)
                    if len(raw_result) > 64 * 1024 * 1024:
                        raise ValueError("NORMALIZED_RESULT_LIMIT")
                    save_new(directory / "result.json", raw_result)
        except Exception as exc:
            if isinstance(exc, OSVExecutionError):
                error = str(exc)
            else:
                error = exc.message if isinstance(exc, StoreError) else type(exc).__name__ + ":" + (str(exc)[:100] if isinstance(exc, ValueError) else "运行/采集未完成，请查看保留原件。")
        finally:
            try:
                final_state, _, _ = records.load(directory)
                if process is None:
                    exit_confirmed = not final_state["launch_intent"]
                else:
                    if process.poll() is None:
                        if job is not None:
                            job.terminate()
                        # This exact Popen handle is ours; this also covers a
                        # failed Job assignment while the child is suspended.
                        if process.poll() is None:
                            process.terminate()
                    returncode = process.wait(timeout=10)
                    for reader in readers:
                        reader.join(timeout=5)
                    active_count = job.active() if job is not None else None
                    exit_confirmed = (job is None or active_count == 0) and not any(t.is_alive() for t in readers)
                if job is not None:
                    job.close()
            except Exception:
                exit_confirmed = False
            finally:
                if job is not None:
                    try:
                        job.close()
                    except Exception:
                        exit_confirmed = False
                if process is not None and exit_confirmed:
                    try:
                        for pipe in (process.stdout, process.stderr):
                            if pipe is not None:
                                pipe.close()
                        process._handle.Close()
                    except Exception:
                        exit_confirmed = False
            try:
                artifacts = {}
                for name in ("request.json", "invocation.json", "input-compatibility.json", "stdout.json", "stderr.log", "result.json"):
                    path = directory / name
                    if path.is_file():
                        artifacts[name] = {"bytes": path.stat().st_size, "sha256": file_sha(path)}
                # 任务状态与analysis_state分开；停止／错误分支不把已存在的部分结果升级为可用分析。
                status = (stop_reason if stop_reason in {"cancelled", "timed_out"} else "failed" if error or stop_reason else "completed")
                receipt = {"schema": "security-process-receipt/v1", "task_id": task_id,
                           "job_name": final_state["job_name"], "process": final_state.get("process"),
                           "job_active_processes_observed": active_count,
                           "capture_threads_ended": not any(t.is_alive() for t in readers),
                           "process_creation": "confirmed" if process is not None else "unconfirmed" if final_state["launch_intent"] else "not_requested",
                           "finished_at": timestamp(), "exit_code": returncode, "exit_confirmed": exit_confirmed,
                           "cleanup_state": "released_evidence_retained" if exit_confirmed else "unknown",
                           "stop_reason": stop_reason, "error": error, "evidence_deleted": False}
                save_new(directory / "process-receipt.json", c.encoded(receipt))
                artifacts["process-receipt.json"] = {"bytes": (directory / "process-receipt.json").stat().st_size,
                                                      "sha256": file_sha(directory / "process-receipt.json")}
                self.change(task_id, status=status if exit_confirmed else "execution_unknown", **{
                    k: receipt[k] for k in ("finished_at", "exit_code", "exit_confirmed", "cleanup_state", "stop_reason", "error")},
                    result={"package_count": result["package_count"], "observation_count": result["observation_count"], "conclusion": result["conclusion"]} if result and not error and not stop_reason else None,
                    analysis_state=result["analysis_state"] if result and not error and not stop_reason else "unavailable", artifacts=artifacts)
            except Exception:
                # 最终回执／事件写失败时不补成功；既有非终态链继续作为待核责任标记。
                # Existing nonterminal chain remains the responsibility marker.
                pass

    # 只开放具名工件且任务已有终态标签，再核登记大小和SHA；下载核字节不等于独立证明任务已释放责任。
    def download(self, task_id, name):
        if name not in {"request.json", "invocation.json", "input-compatibility.json", "stdout.json", "stderr.log", "result.json", "process-receipt.json", "reconciliation.json", "source-manifest.json", "rulepack-manifest.json", "container-receipt.json", "management-index.json", "selection.json", "artifact-binding.json", "dataflow.txt", "modelpack-manifest.json", "composition-manifest.json"}:
            c.fail("TASK_ARTIFACT", "没有此类原件。", 404)
        state = self.detail(task_id)
        item = state["artifacts"].get(name)
        if not item or state["status"] not in records.TERMINAL:
            c.fail("TASK_ARTIFACT_NOT_READY", "原件尚未完整提交，未返回空成功文件。", 409)
        path = ordinary(records.folder(self.root, task_id) / name)
        if path.stat().st_size != item["bytes"] or file_sha(path) != item["sha256"]:
            c.fail("TASK_ARTIFACT_CHANGED", "原件摘要不一致。", 409)
        return path.read_bytes()


# 服务专用锁下只初始化一个任务协调器，避免不同请求持有两套活动线程视图。
def manager_for(server):
    with server.security_task_manager_lock:
        if server.security_task_manager is None:
            server.security_task_manager = SecurityTasks(server)
        return server.security_task_manager
