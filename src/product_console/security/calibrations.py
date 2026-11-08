# 对固定oracle的相对评价；缺实际处理证据的单元不硬算TN或FN，不合成项目安全分数。
"""Fixed-oracle comparisons. Report fidelity is not perfect detector accuracy."""
import base64
from copy import deepcopy
import uuid
from pathlib import PurePosixPath
from ..store import timestamp
from . import contracts as c
from . import calibration_datasets as datasets
from .assessment_repository import AssessmentRepository
from .adapters.osv import strict_json
from ..store import StoreError


# 分母为零返回None；可评价与不可评价单元分列，覆盖不等于检测准确率。
def metrics(counts):
    tp, fp, fn, tn, unknown = (counts[key] for key in ("TP", "FP", "FN", "TN", "unassessable"))
    def ratio(numerator, denominator):
        return numerator / denominator if denominator else None
    total = tp + fp + fn + tn
    return {"counts": deepcopy(counts), "evaluated_units": total, "total_units": total + unknown,
            "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn), "accuracy": ratio(tp + tn, total),
            "false_positive_rate": ratio(fp, fp + tn), "false_discovery_rate": ratio(fp, tp + fp),
            "false_negative_rate": ratio(fn, tp + fn), "f1": ratio(2 * tp, 2 * tp + fp + fn),
            "coverage": ratio(total, total + unknown)}


# 有界递归提取错误作用路径；无法定位的工具错误保留unknown作用域。
def error_paths(errors):
    paths, unknown = set(), False
    for error in errors:
        found = set()
        def visit(value, depth=0):
            if depth > 12:
                raise ValueError("CALIBRATION_ERROR_DEPTH")
            if type(value) is dict:
                if type(value.get("path")) is str:
                    path = value["path"]
                    found.add(path[5:] if path.startswith("/src/") else path.removeprefix("./"))
                for item in value.values():
                    visit(item, depth + 1)
            elif type(value) is list:
                for item in value:
                    visit(item, depth + 1)
        visit(error)
        paths.update(found)
        unknown = unknown or not found
    return paths, unknown


# 先核所选输入、实际扫描和工具错误，再按资料位置／精确组件匹配候选；标签不能补缺失路径证据。
# 分层计算TP／FP／FN／TN和unassessable，未关联候选单列，不删除误报改善指标。
def compare(dataset, request, run, observations):
    selected = {row["path"] for row in request["specification"]["inputs"]}
    parsed_errors, unknown_errors = error_paths(run.get("tool_errors", []))
    unscanned = set(run.get("unscanned_files", []))
    rows, accounted = [], set()
    for case in dataset["cases"]:
        reason = None
        if case["path"] not in selected:
            reason = "文件未纳入本方法输入，未作为正常对照或漏项。"
        elif case["path"] in unscanned or case["path"] in parsed_errors or unknown_errors or run.get("skipped_rules"):
            reason = "文件未完整解析或工具事项无法明确定位；不能把缺证据当TN/FN。"
        elif dataset["engine"] == "osv-scanner" and not any(
                row.get("source", {}).get("path") == case["path"]
                and row.get("name", "").lower().replace("_", "-") == case["package"]["name"]
                and all(row.get(key) == case["package"][key] for key in ("ecosystem", "version"))
                for row in run.get("packages", [])):
            reason = "预期组件未在实际提取结果中闭合，保留提取缺口，不当正常对照。"
        matches = []
        if reason is None and dataset['id'] in {
                'python-process-crypto-models-v1','owasp-python-process-crypto-eight-v1',
                'python-process-crypto-sql-compat-v1','python-process-crypto-regression-v1'}:
            flow_rules={'PY.PROCESS.SHELL-ARGV-002','PY.PROCESS.MODELED-FLOW-003',
                        'PY.SQL.REQUEST-TO-EXEC-002','PY.SQL.MODELED-FLOW-003',
                        'PY.SQL.DYNAMIC-001','PY.PROCESS.SHELL-001','JS.NOSQL.INPUT-001','JS.PROCESS.SHELL-001'}
            if any(row['source']['path']==case['path'] and row['code'] in case['rule_ids']
                   and row['code'] in flow_rules and row.get('dataflow_evidence',{}).get('state')!='engine_provided'
                   for row in observations):
                reason='数据流候选缺同次真实路径；不由模型/标签补成TP或正常对照。'
        if reason is None and dataset['id'] in {'python-sql-four-v1', 'python-sql-models-v1', 'python-sql-regression-v1'}:
            if any(row['source']['path'] == case['path'] and row['code'] in case['rule_ids']
                   and row['code'] in {'PY.SQL.REQUEST-TO-EXEC-002','PY.SQL.MODELED-FLOW-003'}
                   and row.get('dataflow_evidence',{}).get('state') != 'engine_provided' for row in observations):
                reason = '新SQL候选缺引擎实际流路径；保留候选但不以模型声明补足评价证据。'
        if reason is None:
            for row in observations:
                if row["source"]["path"] != case["path"]:
                    continue
                if dataset["engine"] == "semgrep-ce":
                    hit = (row["code"] in case["rule_ids"] and row["start"]["line"] <= case["end_line"]
                           and row["end"]["line"] >= case["start_line"])
                else:
                    package = row["component"]
                    expected = case["package"]
                    hit = (package["name"].lower().replace("_", "-") == expected["name"]
                           and all(package[key] == expected[key] for key in ("version", "ecosystem"))
                           and bool(set([row["code"], *row["original"].get("aliases", [])]) & set(case["advisory_ids"])))
                if hit:
                    matches.append({key: deepcopy(row[key]) for key in ("id", "task_id", "code", "source", "start", "end", "result_ref", "raw_ref")})
                    accounted.add(row["id"])
        detected = bool(matches) if reason is None else None
        classification = ("unassessable" if reason else "TP" if detected and case["expected"] else
                          "FP" if detected else "FN" if case["expected"] else "TN")
        rows.append({"case": deepcopy(case), "detected": detected, "classification": classification,
                     "matches": matches, "gap": reason,
                     "diagnostic": {"FN": "输入已纳入且未报告该文件解析缺口，冻结预期为正例，但对应规则没有观察；源识别、传播和接收者模型中的具体原因仍需检查，不能用零告警覆盖漏项。",
                                    "FP": "对应规则有候选，但冻结预期为正常对照；需核对常量、分支与实际用途，不删除原候选来改善指标。",
                                    "TN": "只在本单元的对应规则/公告下未观察到候选，不能推广为项目安全。",
                                    "TP": "对应观察与预期位置/组件闭合；仅表明本固定单元命中。",
                                    "unassessable": "缺少足够的实际处理证据，保留覆盖缺口而不计算真假。"}[classification],
                     "interpretation": "对固定标签的相对分类，不是客户项目漏洞确认。"})
    groups = []
    for stratum in dataset["strata"]:
        counts = {name: sum(row["classification"] == name for row in rows if row["case"]["stratum"] == stratum["id"])
                  for name in ("TP", "FP", "FN", "TN", "unassessable")}
        groups.append({**deepcopy(stratum), **metrics(counts)})
    extra = [{key: deepcopy(row[key]) for key in ("id", "task_id", "code", "source", "result_ref", "raw_ref")}
             for row in observations if row["id"] not in accounted]
    return {"cases": rows, "groups": groups, "extra_unlabelled_observations": extra,
            "overall_accuracy": None, "overall_accuracy_reason": "不同来源/预期语义分别计分，不合成项目安全分数。"}


class Calibrations:
    def __init__(self, findings):
        self.findings, self.projects = findings, findings.projects
        self.manager, self.store = findings.manager, findings.manager.store
        self.repository = AssessmentRepository(self.store)

    # 从已存评价及确切快照回到原件，TN／FN没有观察也能定位，但不会新运行或改评价。
    def case_source(self, evaluation_id, case_id):
        # Resolve only through an existing hashed report and its exact snapshot,
        # including for FN/TN units which have no FindingObservation to link.
        report = next((row for row in self.repository.list("evaluation") if row["id"] == evaluation_id), None)
        if report is None:
            c.fail("EVALUATION_NOT_FOUND", "当前工作区没有此评价记录。", 404)
        item = next((row for row in report["cases"] if row["case"]["id"] == case_id), None)
        if item is None:
            c.fail("EVALUATION_CASE_NOT_FOUND", "该评价没有此判定单元。", 404)
        snapshot = self.projects.detail(report["snapshot_id"], verify_sources=False)["snapshot"]
        if snapshot["source_sha256"] != report["source_sha256"] or snapshot["selection_sha256"] != report["selection_sha256"]:
            c.fail("EVALUATION_SOURCE_BINDING", "评价与原来源摘要不一致，未替换来源。", 409)
        entry = next((row for row in snapshot["files"] if row["path"] == item["case"]["path"]), None)
        if entry is None:
            c.fail("EVALUATION_SOURCE_MISSING", "原快照不含该判定单元文件。", 409)
        raw = self.projects.sources.read(snapshot["upload_id"], entry)
        return report, item, entry, raw

    # 展示有界片段及截断事实，片段不是完整原件的替身。
    def case_detail(self, evaluation_id, case_id):
        report, item, entry, raw = self.case_source(evaluation_id, case_id)
        lines = raw.decode("utf-8", errors="replace").splitlines()
        start = max(1, item["case"].get("start_line", 1) - 2)
        end = min(len(lines), item["case"].get("end_line", len(lines)) + 2, start + 119)
        text = "\n".join(lines[start-1:end])
        return {"schema": "security-evaluation-case-evidence/v1", "evaluation_id": report["id"],
                "snapshot_id": report["snapshot_id"], "case": deepcopy(item["case"]),
                "source": {**entry, "available": True, "start_line": start, "end_line": end,
                           "text": text[:8000], "truncated": len(text)>8000 or end<len(lines)},
                "notice": "仅核本单元来源字节与原报告绑定；没有重新运行工具或改写评价。"}

    def case_download(self, evaluation_id, case_id):
        _, _, entry, raw = self.case_source(evaluation_id, case_id)
        extension = PurePosixPath(entry["path"]).suffix.lower()
        extension = extension if extension in {".py", ".js", ".json", ".txt"} else ".bin"
        return raw, "case-source-"+entry["sha256"][:16]+extension

    # 登记、快照、实际任务和评价分别展示；资料不可用仍保留旧评价，不把缺件当零成绩。
    def catalog(self):
        snapshots = self.projects.list()
        tasks = self.manager.list()
        ready = self.repository.ready()
        reports = self.repository.list("evaluation") if ready else []
        items = []
        for dataset_id in datasets.PINS:
            try:
                dataset = datasets.load(self.manager.root, dataset_id)
            except (StoreError, OSError, ValueError, KeyError) as exc:
                items.append({"id": dataset_id, "available": False, "error": getattr(exc, "code", "CALIBRATION_MATERIAL_UNAVAILABLE"),
                              "evaluations": [row for row in reports if row["dataset_id"] == dataset_id]})
                continue
            selected = [row for row in snapshots if row.get("calibration") == {"dataset_id": dataset_id, "dataset_sha256": dataset["sha256"]}]
            ids = {row["id"] for row in selected}
            items.append({**datasets.public(dataset), "available": True, "snapshots": selected,
                          "tasks": [{key: row.get(key) for key in ("id", "snapshot_id", "status", "observed_status", "analysis_state", "cleanup_state", "created_at")}
                                    for row in tasks if row["snapshot_id"] in ids],
                          "evaluations": [row for row in reports if row["dataset_id"] == dataset_id]})
        return {"schema": "security-calibration-catalog/v1", "items": items, "assessment_schema_ready": ready,
                "notice": "对照成绩与实际项目分开；登记、运行、计算评价分别显式进行。没有完整预期的实际项目准确率未知。",
                "metric_definitions": {"precision": "TP/(TP+FP)", "recall": "TP/(TP+FN)", "accuracy": "(TP+TN)/(TP+FP+FN+TN)",
                    "false_positive_rate": "FP/(FP+TN)", "false_discovery_rate": "FP/(TP+FP)", "false_negative_rate": "FN/(TP+FN)",
                    "f1": "2TP/(2TP+FP+FN)", "coverage": "可评价单元/全部预选单元；分母为0时指标为null"}}

    # 明确登记同一固定资料版本，沿正常接入链封存；存在同版本快照时复用，不按名称推定来源。
    def import_dataset(self, dataset_id, payload, key):
        c.fields(payload, {"schema", "expected_dataset_sha256"})
        c.schema(payload["schema"], "security-calibration-import/v1")
        if type(key) is not str or len(key) > 100:
            c.fail("CALIBRATION_KEY", "登记请求需要最多100字符的稳定幂等键。")
        dataset = datasets.load(self.manager.root, dataset_id)
        if payload["expected_dataset_sha256"] != dataset["sha256"]:
            c.fail("CALIBRATION_CHANGED", "对照版本已经变化，请刷新后登记。", 409)
        def operation(db):
            self.repository.lock(db, "import:" + dataset_id)
            # At most one source per exact dataset version; keep ordinary
            # intake objects and uploaded bytes append-only and recoverable.
            found = [row for row in self.projects.list() if row.get("calibration") == {"dataset_id": dataset_id, "dataset_sha256": dataset["sha256"]}]
            if found:
                return {"id": found[0]["id"], "snapshot": found[0], "reused": True}
            source = self.projects.begin({"schema": "security-upload-request/v3", "name": "平台校准 · " + dataset["name"],
                      "version_label": dataset["version"] + " / " + dataset["sha256"][:16], "policy_version": "security-intake-policy/v2",
                      "files": dataset["source_files"], "excluded": [], "calibration": {"dataset_id": dataset_id, "dataset_sha256": dataset["sha256"]}}, key + ".source")
            entries = [{"path": row["path"], "content_base64": base64.b64encode(datasets.read_source(self.manager.root, dataset, row)).decode("ascii")}
                       for row in dataset["source_files"]]
            self.projects.upload_batch(source["id"], {"schema": "security-upload-batch/v1", "files": entries}, key + ".files")
            saved = self.projects.commit(source["id"], {"schema": "security-upload-commit/v1", "expected_selection_sha256": source["selection_sha256"]}, key + ".commit")
            return {"id": saved["id"], "snapshot": saved, "reused": False}
        return self.store.command(key, "security.calibration.import", {"dataset_id": dataset_id, **payload}, operation)

    # 要求可用的同引擎、同资料及支持规则版本结果，失败／取消不计正常对照；评价另行追加。
    def evaluate(self, dataset_id, payload, key):
        c.fields(payload, {"schema", "expected_dataset_sha256", "task_id"})
        c.schema(payload["schema"], "security-calibration-evaluate/v1")
        dataset = datasets.load(self.manager.root, dataset_id)
        if payload["expected_dataset_sha256"] != dataset["sha256"]:
            c.fail("CALIBRATION_CHANGED", "固定预期摘要变化，未评价。", 409)
        request = self.manager.indexed(payload["task_id"])
        snapshot_id = request["snapshot"]["id"]
        source = self.projects.detail(snapshot_id)["snapshot"]
        binding = {"dataset_id": dataset_id, "dataset_sha256": dataset["sha256"]}
        if (source.get("calibration") != binding or request["snapshot"].get("calibration") != binding
                or source["files"] != dataset["source_files"] or source["excluded"]):
            c.fail("CALIBRATION_SCOPE", "任务不属于此固定校准来源；不能用实际项目或另一个版本补成绩。", 409)
        _, _, runs, groups, _ = self.findings.collect(snapshot_id)
        run = next((row for row in runs if row["id"] == payload["task_id"]), None)
        if not run or not run["usable"] or run["engine"] != dataset["engine"]:
            c.fail("CALIBRATION_RUN", "没有可用的本方法正常结果，失败/取消不计零分或正常对照。", 409)
        if dataset["engine"] == "semgrep-ce" and run.get("rule_pack_sha256") != dataset["expected_rule_pack_sha256"]:
            c.fail("CALIBRATION_RULE_VERSION", "此预期映射未覆盖该规则版本，未继承旧成绩。", 409)
        observations = [row for values in groups.values() for row in values if row["task_id"] == payload["task_id"]]
        normalized = strict_json(self.manager.download(payload["task_id"], "result.json"))
        raw = strict_json(self.manager.download(payload["task_id"], "stdout.json"))
        run["packages"] = normalized.get("packages", [])
        run["skipped_rules"] = raw.get("skipped_rules", [])
        compared = compare(dataset, request, run, observations)

        def operation(db):
            self.repository.lock(db, "evaluate:" + dataset_id)
            value = {"schema": "security-evaluation/v1", "id": "ev-" + uuid.uuid5(uuid.NAMESPACE_URL, self.store.workspace + ":evaluation:" + key).hex,
                     "workspace": self.store.workspace, "created_at": timestamp(), "actor": self.store.actor,
                     "dataset_id": dataset_id, "dataset_sha256": dataset["sha256"], "dataset_version": dataset["version"],
                     "dataset_name": dataset["name"], "origin": "platform_calibration", "scope": dataset["scope"],
                     "snapshot_id": snapshot_id, "source_sha256": source["source_sha256"], "selection_sha256": source["selection_sha256"],
                     "task_id": payload["task_id"], "request_sha256": c.digest(c.encoded(request)),
                     "result_sha256": self.manager.detail(payload["task_id"])["artifacts"]["result.json"]["sha256"],
                     "engine": run["engine"], "engine_version": run["engine_version"], "adapter_version": run.get("adapter_version"),
                     "rule_pack": run.get("rule_pack"), "rule_pack_sha256": run.get("rule_pack_sha256"),
                     "tool_sha256": run.get("tool_sha256"), "image_id": run.get("image_id"), "interval": run.get("interval"),
                     "analysis_state": run["analysis_state"], "gaps": run["gaps"], "limitations": dataset["limitations"],
                     "selection": dataset["selection"], "references": dataset["references"], **compared}
            self.repository.insert(db, "evaluation", value)
            return value
        return self.store.command(key, "security.calibration.evaluate", {"dataset_id": dataset_id, **payload}, operation)
