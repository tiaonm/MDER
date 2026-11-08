# 候选问题的只读投影：同快照／方法身份／指纹关联观察，不持久改判定、复核或修复状态。
# 无可用结果保持unavailable与未知计数，不能把失败、取消、缺原件或新一轮零候选当作旧问题关闭。
"""Read-only, workspace/snapshot-scoped issue projection over immutable tasks.

No table, migration, event, review, execution or persisted result is written.
An issue is an exact candidate association; an occurrence is an original row
in a specific completed run. Aliases, engines and source snapshots never merge.
"""
from copy import deepcopy
from pathlib import PurePosixPath
import re

from ..store import StoreError
from . import contracts as c
from . import task_records as records
from .adapters.osv import strict_json
from .observation_readers import READERS, require

SCHEMA = "security-findings-view/v1"
PAGE_SIZE = 50
READ_BUDGET = 256 * 1024 * 1024
MAX_OBSERVATIONS = 100000
ISSUE_ID = re.compile(r"^fi-[0-9a-f]{64}$")
OCCURRENCE_ID = re.compile(r"^fo-[0-9a-f]{64}$")
SEVERITIES = {"high", "medium", "low", "not_rated"}
RANK = {name: index for index, name in enumerate(("high", "medium", "low", "not_rated"))}
BASE = "/api/security/v1"


# 公开错误只给具名产品码，不泄漏异常repr、宿主路径或SQL。
def error_code(exc):
    # Never put exception repr/host paths/SQL into a user-visible projection.
    return exc.code if isinstance(exc, StoreError) else "MATERIAL_INVALID_OR_UNAVAILABLE"


# 把任务、精确工件摘要及JSON指针绑定成导航引用，不复制原件文字作为新事实。
def artifact_ref(task_id, name, item, pointer_value=None):
    return {"task_id": task_id, "artifact": name, "sha256": item["sha256"], "bytes": item["bytes"],
            "pointer": pointer_value,
            "download_url": f"{BASE}/tasks/{task_id}/artifacts/{name}"}


# 筛选参数封闭、单值且有界；引擎必须有读取器登记，页码不接受宽松整数转换。
def filters(query):
    require(type(query) is dict, "FINDINGS_QUERY")
    if set(query) - {"engine", "run", "severity", "q", "page"}:
        c.fail("FINDINGS_QUERY", "问题列表只接受引擎、任务、提示等级、关键字和页码。")
    result = {}
    for key, values in query.items():
        if type(values) is not list or len(values) != 1 or type(values[0]) is not str:
            c.fail("FINDINGS_QUERY", "筛选参数不能重复。")
        result[key] = values[0]
    result = {key: result.get(key, "") for key in ("engine", "run", "severity", "q", "page")}
    if result["engine"] not in {""} | {reader.engine for reader in READERS.values()}:
        c.fail("FINDINGS_ENGINE", "尚未登记此结果读取器。")
    if result["severity"] not in SEVERITIES | {""}:
        c.fail("FINDINGS_SEVERITY", "提示等级无效。")
    if result["run"] and not records.ID.fullmatch(result["run"]):
        c.fail("FINDINGS_RUN", "任务标识无效。")
    if len(result["q"]) > 160 or any(ord(char) < 32 for char in result["q"]):
        c.fail("FINDINGS_SEARCH", "关键字最多160字符，不接受控制字符。")
    page = result["page"] or "0"
    if not re.fullmatch(r"0|[1-9][0-9]{0,4}", page):
        c.fail("FINDINGS_PAGE", "页码必须为从0开始的整数。")
    result["page"] = int(page)
    return result


class Findings:
    # 借任务管理器读取已登记工件，每次collect另行重置总读取预算。
    def __init__(self, manager, projects):
        self.manager, self.projects = manager, projects
        self.read_bytes = 0

    # 先核登记大小和累计预算，再经管理器下载并重复核实际大小／SHA，最后严格解JSON。
    def read_json(self, state, name, maximum):
        item = state["artifacts"].get(name)
        require(type(item) is dict and type(item.get("bytes")) is int
                and 0 <= item["bytes"] <= maximum, "FINDINGS_ARTIFACT_SIZE")
        if self.read_bytes + item["bytes"] > READ_BUDGET:
            c.fail("FINDINGS_READ_BUDGET", "本次读取超过256MiB预算；该任务未进入列表计数，原件保留。", 409)
        self.read_bytes += item["bytes"]
        raw = self.manager.download(state["id"], name)
        require(len(raw) == item["bytes"] and c.digest(raw) == item["sha256"], "FINDINGS_ARTIFACT_CHANGED")
        return strict_json(raw)

    # 限定工作区已提交任务及同快照／计划绑定，仅接受正常完成、未取消且原件闭合的结果进入候选集合。
    # 各引擎经登记reader重核归一行与原输出；先构建本轮整批occurrence再纳组，不按单行提前累加。
    # 列表只核快照清单和任务原件，当前源字节在定位时另核；不能声称列表已重读所有项目文件。
    def collect(self, snapshot_id):
        self.read_bytes = 0
        detail = self.projects.detail(snapshot_id, verify_sources=False)
        snapshot, plan = detail["snapshot"], detail["plan"]
        entries = {row["path"]: row for row in snapshot["files"]}
        with self.manager.store.connect() as db:
            self.manager.require_schema(db)
            ids = db.execute("SELECT id FROM security_jobs WHERE workspace=%s ORDER BY created_at DESC,id",
                             (self.manager.store.workspace,)).fetchall()
        require(len(ids) <= 50, "FINDINGS_TASK_COUNT_LIMIT")
        runs, issues, unassigned = [], {}, []
        count = 0
        for indexed in ids:
            task_id = indexed["id"]
            run = None
            try:
                request = self.manager.indexed(task_id)
                if request["snapshot"]["id"] != snapshot_id:
                    continue
                binding = request["snapshot"]
                require(all(binding[key] == snapshot[key] for key in
                            ("id", "project_id", "upload_id", "source_sha256", "selection_sha256")),
                        "FINDINGS_SNAPSHOT_BINDING")
                require(request["plan_sha256"] == plan["sha256"], "FINDINGS_PLAN_BINDING")
                spec = request["specification"]
                # 任务先以不可用／计数None登记，通过全部读取门后才改usable；不能从默认0启动统计。
                run = {"id": task_id, "snapshot_id": snapshot_id,
                       "platform_version": request.get("platform_version"), "created_at": request.get("created_at"),
                       "request_schema": request["schema"], "adapter_version": spec.get("adapter_version"),
                       "execution_profile": spec.get("container_profile"),
                       "engine_version": spec.get("tool", {}).get("version"),
                       "rule_pack_sha256": spec.get("rule_pack_sha256"), "image_id": spec.get("image_id"),
                       "tool_sha256": spec.get("tool", {}).get("sha256"),
                       "engine": READERS[request["schema"]].engine if request["schema"] in READERS else "unknown",
                       "status": "unavailable", "observed_status": "unavailable", "usable": False,
                       "observation_count": None, "gaps": list(spec.get("gaps", [])),
                       "projection_state": "unavailable", "note": "材料未完成核对，未计成零候选。"}
                runs.append(run)
                state = self.manager.detail(task_id)
                require(state["snapshot_id"] == snapshot_id, "FINDINGS_STATE_SNAPSHOT")
                run.update({key: state.get(key) for key in ("status", "observed_status", "analysis_state", "cleanup_state",
                                                           "exit_confirmed", "cancel_requested", "error", "finished_at")})
                run["artifacts"] = [artifact_ref(task_id, name, item) for name, item in state["artifacts"].items()
                                    if name in {"request.json", "invocation.json", "input-compatibility.json", "source-manifest.json",
                                                "rulepack-manifest.json", "result.json", "stdout.json", "stderr.log",
                                                "process-receipt.json", "container-receipt.json", "reconciliation.json",
                                                "selection.json", "artifact-binding.json", "dataflow.txt", "modelpack-manifest.json", "composition-manifest.json"}]
                if (state["index_state"] != "committed" or state["status"] != "completed"
                        or state["observed_status"] != "completed" or state.get("cancel_requested")
                        or state.get("result") is None):
                    run.update(projection_state="not_a_completed_result",
                               note="此任务未形成可用的正常完成结果；保留任务与原件，不从stdout补出候选或记零。")
                    continue
                reader = READERS.get(request["schema"])
                require(reader is not None, "FINDINGS_READER_NOT_REGISTERED")
                original_request = self.read_json(state, "request.json", 4 * 1024 * 1024 if request['schema']=='security-native-task-request/v1' else 128 * 1024)
                require(original_request == request, "FINDINGS_REQUEST_ORIGINAL")
                result = self.read_json(state, "result.json", 64 * 1024 * 1024)
                raw = self.read_json(state, "stdout.json", 32 * 1024 * 1024)
                if "input-compatibility.json" in state["artifacts"]:
                    compatibility = self.read_json(state, "input-compatibility.json", 8 * 1024 * 1024)
                    require(compatibility.get("task_id") == task_id
                            and compatibility.get("inputs") == result.get("input_provenance"), "FINDINGS_INPUT_PROVENANCE")
                require(type(result) is dict and result.get("task_id") == task_id
                        and result.get("snapshot_id") == snapshot_id and result.get("plan_sha256") == request["plan_sha256"],
                        "FINDINGS_RESULT_BINDING")
                require(result.get("analysis_state") == state.get("analysis_state")
                        and result.get("observation_count") == state["result"].get("observation_count")
                        and result.get("adapter_version") == spec.get("adapter_version"), "FINDINGS_STATE_RESULT")
                if request["schema"] in {"security-semgrep-task-request/v1", "security-semgrep-task-request/v2", "security-semgrep-task-request/v3", "security-semgrep-task-request/v4", "security-semgrep-task-request/v5"}:
                    require(result["raw_stdout_sha256"] == state["artifacts"]["stdout.json"]["sha256"], "FINDINGS_RAW_SHA256")
                parsed = reader.read(request, result, raw, entries, records.folder(self.manager.root, task_id))
                rows = parsed.pop("rows")
                require(count + len(rows) <= MAX_OBSERVATIONS, "FINDINGS_TOTAL_OBSERVATION_LIMIT")
                # Build the entire run first. One invalid observation must not
                # partially contribute rows or inflate an otherwise valid group.
                basis = {key: parsed.get(key) for key in ("engine", "method", "engine_version", "adapter_version", "tool_sha256",
                         "rule_pack", "rule_pack_sha256", "image_id", "manifest_digest", "config_digest", "identity_policy")}
                if parsed.get('model_pack_sha256') is not None:
                    basis['model_pack_sha256'] = parsed['model_pack_sha256']
                occurrences = []
                for row in rows:
                    # 候选关联包含引擎／工具／规则等basis，公告别名、不同引擎或不同快照不借同名合并确认。
                    identity = {"snapshot_id": snapshot_id, "basis": basis, "fingerprint": row["fingerprint"]}
                    issue_id = "fi-" + c.digest(c.encoded(identity))
                    # 每次观察由任务、结果原件摘要及定位指针标识，重复运行也不冒充同一条原始观察。
                    occurrence_id = "fo-" + c.digest(c.encoded({"task_id": task_id,
                        "result_sha256": state["artifacts"]["result.json"]["sha256"], "pointer": row["normalized_pointer"]}))
                    original = row.pop("original")
                    occurrence = {**row, "id": occurrence_id, "task_id": task_id, "basis": basis,
                                  "created_at": request.get("created_at"), "interval": parsed.get("interval"),
                                  "platform_version": request.get("platform_version"), "analysis_state": result["analysis_state"],
                                  "execution_profile": spec.get("container_profile"),
                                  "plan_sha256": request["plan_sha256"], "knowledge_version": parsed.get("knowledge_version"),
                                  "result_ref": artifact_ref(task_id, "result.json", state["artifacts"]["result.json"], row["normalized_pointer"]),
                                  "raw_ref": artifact_ref(task_id, "stdout.json", state["artifacts"]["stdout.json"], row["raw_pointer"]),
                                  "request_ref": artifact_ref(task_id, "request.json", state["artifacts"]["request.json"]),
                                  "gaps": result.get("gaps", []), "original": original}
                    occurrences.append((issue_id, occurrence))
                for issue_id, occurrence in occurrences:
                    issues.setdefault(issue_id, []).append(occurrence)
                count += len(rows)
                run.update({**parsed, "usable": True, "projection_state": "available", "note": "仅候选关联，不是独立漏洞数或复核结论。",
                            "gaps": result.get("gaps", []), "observation_count": len(rows), "coverage": result.get("coverage"),
                            "conclusion": result.get("conclusion"), "denominators": {key: result[key] for key in
                                ("package_count", "unresolved_output_packages", "selected_file_count", "scanned_file_count",
                                 "unsupported_file_count", "excluded_count") if key in result},
                            "skipped_rules": result.get("skipped_rules", []), "unscanned_files": result.get("unscanned_files", []), "tool_errors": result.get("tool_errors", [])})
            except (StoreError, OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, RecursionError) as exc:
                if run is None:
                    unassigned.append({"task_id": task_id, "code": error_code(exc),
                                       "note": "工作区任务的来源或索引无法核实，未强行归到当前快照；原件保留。"})
                else:
                    run.update(usable=False, observation_count=None, projection_state="unavailable",
                               note="该任务的来源/版本/原件/定位未闭合，未计成零候选；请查看独立任务原件。",
                               material_error=error_code(exc))
        return snapshot, plan, runs, issues, unassigned

    # 取最近可用occurrence作代表文字，不是最新运行覆盖旧问题状态；组数、观察数和运行数分别保留。
    @staticmethod
    def summary(issue_id, occurrences):
        # Representative text is explicitly the most recent available occurrence,
        # not a newest-run-wins issue status or a claim that older runs resolved.
        ordered = sorted(occurrences, key=lambda row: (row.get("created_at") or "", row["task_id"], row["id"]), reverse=True)
        row = ordered[0]
        return {"id": issue_id, **{key: deepcopy(row.get(key)) for key in
                ("engine", "method", "code", "component", "source", "start", "end", "location_precision", "cwe", "basis",
                 "summary", "severity", "severity_original", "severity_basis", "classification", "review_required",
                 "sink_model")},
                "representative_task": row["task_id"], "occurrence_count": len(ordered),
                "run_count": len({value["task_id"] for value in ordered}),
                "occurrences": [{key: value.get(key) for key in
                    ("id", "task_id", "platform_version", "created_at", "analysis_state", "interval", "severity")}
                    for value in ordered]}

    # 先按原观察筛选再分组分页，过滤后超界页拒绝空成功；各方法无任务／无可用结果／有历史分别展示。
    def list(self, snapshot_id, query):
        chosen = filters(query)
        snapshot, plan, runs, groups, unassigned = self.collect(snapshot_id)
        if chosen["run"] and chosen["run"] not in {run["id"] for run in runs}:
            c.fail("FINDINGS_RUN_SCOPE", "此任务不属于当前已核实的快照。", 404)
        items = []
        for identity, occurrences in groups.items():
            selected = [row for row in occurrences if
                        (not chosen["engine"] or row["engine"] == chosen["engine"])
                        and (not chosen["run"] or row["task_id"] == chosen["run"])
                        and (not chosen["severity"] or row["severity"] == chosen["severity"])
                        and (not chosen["q"] or chosen["q"].casefold() in c.encoded({key: row.get(key) for key in
                             ("code", "summary", "component", "source", "cwe")}).decode("utf-8").casefold())]
            if selected:
                item = self.summary(identity, selected)
                item["all_occurrence_count"] = len(occurrences)
                items.append(item)
        items.sort(key=lambda row: (RANK[row["severity"]], row["engine"], row["source"]["path"],
                                   (row.get("start") or {}).get("line", 0), row["code"], row["id"]))
        total = len(items)
        if chosen["page"] and chosen["page"] * PAGE_SIZE >= total:
            c.fail("FINDINGS_PAGE_RANGE", "此页已不存在；请返回第一页刷新，未返回空成功页。", 409)
        offset = chosen["page"] * PAGE_SIZE
        engines = sorted({(reader.engine, reader.method) for reader in READERS.values()})
        method_statuses = []
        for engine, method in engines:
            submitted = [run for run in runs if run["engine"] == engine]
            usable = [run for run in submitted if run["usable"]]
            method_statuses.append({"engine": engine, "method": method,
                "submitted_runs": len(submitted), "usable_runs": len(usable),
                "state": "no_submitted_run" if not submitted else "no_usable_result" if not usable else "has_historical_results",
                "note": "当前快照没有此方法的已提交任务；没有借用其他快照结果，不代表未发现。" if not submitted else
                        "此方法没有可用正常结果；失败、取消或材料待核不能记为零候选。" if not usable else
                        "只说明有可用历史；范围与解析缺口逐次保留，不表示最新版本已覆盖或项目安全。"})
        return {"schema": SCHEMA, "projection_version": "findings-projection/v1", "persisted": False,
                "snapshot": self.projects.public(snapshot), "plan_sha256": plan["sha256"], "source_bytes_rechecked": False,
                "filters": chosen, "page_size": PAGE_SIZE, "total": total, "occurrence_total": sum(row["occurrence_count"] for row in items),
                "items": items[offset:offset + PAGE_SIZE], "runs": runs, "unassigned_tasks": unassigned,
                "engines": [{"id": engine, "method": method} for engine, method in engines],
                "method_statuses": method_statuses,
                "totals_by_engine": [{"engine": engine, "candidate_groups": sum(row["engine"] == engine for row in items),
                                       "observations": sum(row["occurrence_count"] for row in items if row["engine"] == engine)}
                                      for engine, _ in engines],
                "excluded": snapshot["excluded"], "plan_gaps": plan.get("gaps", []),
                "notes": ["候选组数不是独立漏洞数；公告别名不合并，SCA与SAST不相互确认。",
                          "只在同一快照、引擎/适配器/工具/规则身份与原指纹相同时关联；各次观察保持独立。",
                          "默认显示全部可用历史；零候选的新运行不关闭旧候选，失败/取消/未核实结果不算零。",
                          "原始文件与事件均未改写；本接口是可重建的只读投影，不产生复核或修复状态。",
                          "仅数据库已提交任务进入正式投影；孤立未提交材料不从stdout补为结果，仍由独立任务入口保留核对。",
                          "列表校验登记清单及任务原件；定位时另核来源文件字节，源文件失效不删除历史观察。"]}

    # 同一候选仍保留各次独立原始细节和来源状态，源暂不可用不删除历史观察。
    def detail(self, snapshot_id, issue_id):
        if not ISSUE_ID.fullmatch(issue_id):
            c.fail("FINDING_ID", "候选标识无效。")
        snapshot, plan, runs, groups, unassigned = self.collect(snapshot_id)
        if issue_id not in groups:
            c.fail("FINDING_NOT_FOUND", "当前快照没有可闭合的此候选；请刷新列表并查看任务材料状态。", 404)
        values = groups[issue_id]
        item = self.summary(issue_id, values)
        occurrences = []
        for row in sorted(values, key=lambda value: (value.get("created_at") or "", value["id"]), reverse=True):
            source = self.locate(snapshot, row)
            occurrences.append({**{key: deepcopy(value) for key, value in row.items() if key != "original"},
                                "original_details": {key: deepcopy(row["original"].get(key)) for key in
                                    ("id", "aliases", "modified", "withdrawn", "severity", "model", "limitation", "language", "reason", "repair", "source_model", "sink_model", "conditions", "evidence")
                                    if key in row["original"]}, "source_evidence": source})
        return {"schema": "security-finding-detail/v1", "persisted": False, "item": item,
                "snapshot": self.projects.public(snapshot), "plan_sha256": plan["sha256"],
                "occurrences": occurrences, "run_material_gaps": [row for row in runs if not row["usable"]],
                "unassigned_tasks": unassigned}

    # 按快照源字节重新核定位，行号和上下文限量展示；OSV只有文件级位置时不猜精确行。
    # 上下文是文本预览，原件仍按原字节下载；解码展示不作为运行验证。
    def locate(self, snapshot, occurrence):
        entry = next(row for row in snapshot["files"] if row["path"] == occurrence["source"]["path"])
        output = {**occurrence["source"], "location_precision": occurrence["location_precision"],
                  "available": False, "context": None}
        try:
            raw = self.projects.sources.read(snapshot["upload_id"], entry)
            output["available"] = True
            if occurrence["location_precision"] == "line":
                lines = raw.decode("utf-8", errors="replace").splitlines()
                first, last = occurrence["start"]["line"], occurrence["end"]["line"]
                require(type(first) is int and type(last) is int and 1 <= first <= last <= max(1, len(lines)),
                        "FINDING_SOURCE_LINES")
                begin, end = max(1, first - 2), min(len(lines), last + 2, first + 36)
                text = "\n".join(lines[begin - 1:end])
                output["context"] = {"start_line": begin, "end_line": end, "text": text[:6000],
                                     "truncated": len(text) > 6000 or (end < last + 2 and end < len(lines))}
            output["note"] = ("按已保存源码字节重新定位；不是运行验证。" if occurrence["location_precision"] == "line"
                              else "OSV只给出依赖文件与组件/公告记录；没有原始行号，不推断精确行。")
        except (StoreError, OSError, ValueError, KeyError, TypeError) as exc:
            output.update(available=False, context=None, code=error_code(exc),
                          note="源文件或行范围未核实；历史候选及工具原件仍保留，没有补造源码片段。")
        return output

    # 观察必须属于所选候选且来源已核，再读原文件；下载名使用ASCII摘要，不将用户路径直接放HTTP头。
    def source(self, snapshot_id, issue_id, occurrence_id):
        if not OCCURRENCE_ID.fullmatch(occurrence_id):
            c.fail("FINDING_OCCURRENCE", "原观察标识无效。")
        value = self.detail(snapshot_id, issue_id)
        occurrence = next((row for row in value["occurrences"] if row["id"] == occurrence_id), None)
        if not occurrence or not occurrence["source_evidence"]["available"]:
            c.fail("FINDING_SOURCE_UNAVAILABLE", "此候选的来源字节未闭合，未提供替代文件。", 409)
        snapshot = self.projects.detail(snapshot_id, verify_sources=False)["snapshot"]
        entry = next(row for row in snapshot["files"] if row["path"] == occurrence["source"]["path"])
        # send_bytes uses an ASCII Content-Disposition. The original (possibly
        # non-ASCII) path remains in evidence metadata, never in a raw header.
        suffix = PurePosixPath(entry["path"]).suffix.lower()
        suffix = suffix if suffix in {".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".txt", ".json"} else ".bin"
        return self.projects.sources.read(snapshot["upload_id"], entry), "source-" + entry["sha256"][:16] + suffix
