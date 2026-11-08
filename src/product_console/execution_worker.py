# 受限依赖分析子进程：只解析与求值，公告调用通过父进程IPC请求，不持数据库或回执签名能力。
"""D12 analysis-only child. Every source call is an IPC request to its parent.

It does not possess database configuration, a receipt key, target clients, or a
general-purpose command interface. Frozen D6 OSV query parsing is subclassed;
the original CLI and its external-tool result schema remain untouched.
"""
from __future__ import annotations

import argparse
from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import re
import sys
import time

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from product_console.execution_adapter import (ADAPTER_VERSION, CLEANUP_SECONDS, FORMAL_SECONDS,
    PILOT_NAMES, PILOT_SECONDS, POSITIVE_SECONDS, SOURCE_VERSION, frozen_modules, prepare_input)
from product_console.execution_evidence import (digest, encoded, file_identity, operation_folder, ordinary,
    require, scan, utc, write_json, write_new)

VALUES = ("命中", "未命中", "无法判定", "未执行")


# 标准输出仅传逐行JSON控制消息，立即flush避免父进程等待缓存中的消息。
def send(value):
    sys.stdout.buffer.write(json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8") + b"\n")
    sys.stdout.buffer.flush()


# 一条父回包必须以换行闭合且不超过4MiB；不把截断或非对象数据当成功。
def receive():
    raw = sys.stdin.buffer.readline(4 * 1024 * 1024 + 1)
    require(raw.endswith(b"\n") and len(raw) <= 4 * 1024 * 1024, "PARENT_IPC_UNAVAILABLE")
    value = json.loads(raw)
    require(type(value) is dict, "PARENT_IPC_INVALID")
    return value


# 阶段结果与正式清单分列；取消、源失败和时间预算均保留实际原因。
class Analysis:
    # 载入具名冻结解析器、清单和oracle；总deadline先扣清理保留窗，再转换为单调时钟。
    def __init__(self, root, manifest, staging):
        self.root, self.manifest, self.staging = root, manifest, staging
        self.modules = frozen_modules(root)
        self.osv, self.matcher = self.modules["osv"], self.modules["matching"]
        self.inventory = self.modules["inventory"].load_inventory(root / "runtime/d6/inputs/inventree-v1")
        self.positive_inventory = self.modules["inventory"].load_inventory(root / "runtime/d6/inputs/django-old-v1")
        self.oracle = json.loads(ordinary(root / "releases/d6-advisory-0.1.0rc4/oracles/django-initial-v1.json"))
        remaining = (datetime.fromisoformat(manifest["deadline_at"]) - datetime.now(timezone.utc)).total_seconds()
        self.end = time.monotonic() + max(0, remaining - CLEANUP_SECONDS)
        self.stop = None
        self.request_count = 0
        self.started = utc()

    # 追加写入前预留最终报告、父收尾与manifest空间，不覆盖已有证据成员。
    def put(self, name, value):
        # Retain capacity for final result, report, parent closure and manifest.
        raw = encoded(value)
        scan(self.staging, reserve_files=9, reserve_bytes=len(raw) + 4 * 1024 * 1024)
        return write_new(self.staging, name, raw)

    # 进度仅报告当前阶段计数，不决定任务终态或资源已经停止。
    def progress(self, stage, completed=0, total=0):
        send({"type": "progress", "phase": "running", "stage": stage,
              "completed": completed, "total": total})

    # 复用冻结OSV解析行为，仅把exchange替换为具名父RPC；每组件截止不超阶段或全局截止。
    def transport(self, stage, row, stage_end):
        analysis = self

        class AuthorizedOSV(self.osv.OSV):
            # 调用形状先校验，再由父侧准入与取源；收到的exchange保留即使同次回包带错误。
            # 预算／取消／未知停止类错误会锁存到分析对象，后续组件不能继续发起新动作。
            def exchange(client, path, payload, label):
                analysis.osv._validate_call(path, payload)
                remaining = min(client.deadline, analysis.end) - time.monotonic()
                if remaining <= 0:
                    raise analysis.osv.SourceFailure("EXECUTION_TIME_LIMIT", label)
                if analysis.stop is not None:
                    raise analysis.osv.SourceFailure(analysis.stop, label)
                send({"type": "rpc", "request": {"stage": stage, "component_id": row["component_id"],
                      "path": path, "payload": payload, "label": label, "remaining_seconds": min(90., remaining)}})
                response = receive()
                exchange = response.get("exchange")
                if exchange is not None:
                    client.exchanges.append(exchange)
                    analysis.request_count += 1
                code = response.get("error")
                if code:
                    if code in {"EXECUTION_CANCELLED", "EXECUTION_TIME_LIMIT", "RPC_HELPER_EXIT_UNCONFIRMED",
                                "SOURCE_REQUEST_BUDGET_EXHAUSTED", "SOURCE_ACTION_NOT_ADMITTED"}:
                        analysis.stop = code
                    raise analysis.osv.SourceFailure(code, label)
                require(type(response.get("value")) is dict, "PARENT_RPC_RESPONSE_INVALID")
                return response["value"]

        client = AuthorizedOSV(self.staging / "stages" / stage / "queries" / row["component_id"])
        client.deadline = min(client.deadline, stage_end, self.end)
        return client

    # 深拷贝清单行，初始为未执行；缺查询事实不预填未命中。
    def row(self, source):
        row = deepcopy(source)
        row.update(conclusion="未执行", queried=False, query_complete=False, advisories=[],
                   source_failures=[], network_refs=[], elapsed_seconds=0)
        return row

    # 依据实际请求与响应元数据给出原始正文摘要、JSON指针和来源时间，不以提取文件冒充原响应。
    def raw_ref(self, stage, row, label, pointer):
        prefix = "stages/" + stage + "/queries/" + row["component_id"] + "/" + label
        response = json.loads(ordinary(self.staging / prefix / "response.json"))
        request = json.loads(ordinary(self.staging / prefix / "request.json"))
        return {"path": prefix + "/" + response["body_ref"], "pointer": pointer,
                "sha256": response["sha256"], "queried_at": request["started_at"],
                "response_finished_at": response["finished_at"]}

    # 派生公告显式标extracted，关联来源字节与时间，再交冻结匹配器求值。
    def save_advisory(self, stage, row, advisory, refs):
        name = "stages/" + stage + "/advisories/" + row["component_id"] + "-" + digest(advisory["id"].encode())[:20] + "-" + digest(encoded(refs))[:12] + ".json"
        enriched = [{**ref, "published": advisory.get("published"), "modified": advisory.get("modified"),
                     "withdrawn": advisory.get("withdrawn")} for ref in refs]
        self.put(name, {"schema": "d12-extracted-advisory/v1", "extracted_not_original_response": True,
                       "advisory": advisory, "source_refs": enriched})
        return {"id": advisory["id"], "aliases": advisory.get("aliases", []), "record_ref": name,
                "source_refs": enriched,
                "evaluation": self.matcher.evaluate_advisory(row["name"], row["version"], advisory)}

    # 先置无法判定；完整分页／详情后才形成完整查询结论。
    # 源不完整时保留已具证据的命中，其余仍无法判定，不能因请求失败报未命中。
    def component(self, stage, row, stage_end):
        started = time.monotonic()
        client = self.transport(stage, row, stage_end)
        row.update(conclusion="无法判定")
        try:
            query = client.query(row["name"], row["version"])
            self.put("stages/" + stage + "/queries/" + row["component_id"] + "/query-index.json",
                     {"schema": "d12-current-query-index/v1", "complete": query["complete"],
                      "pages": query["pages"], "candidate_ids": sorted(query["advisories"])})
            for identifier, advisory in query["advisories"].items():
                if time.monotonic() >= client.deadline:
                    raise self.osv.SourceFailure("COMPONENT_PROCESSING_TIME_LIMIT", "query-page-01")
                page = next(item for item in query["pages"] if identifier in item["advisory_ids"])
                pointer = "/vulns/" + str(page["advisory_ids"].index(identifier))
                refs = [self.raw_ref(stage, row, page["label"], pointer)]
                if not isinstance(advisory.get("affected"), list) and advisory.get("withdrawn") is None:
                    label = "detail-" + digest(identifier.encode())[:20]
                    advisory = client.detail(identifier, label=label)
                    refs.append(self.raw_ref(stage, row, label, ""))
                    if not isinstance(advisory.get("affected"), list) and advisory.get("withdrawn") is None:
                        raise self.osv.SourceFailure("DETAIL_AFFECTED_MISSING", label)
                row["advisories"].append(self.save_advisory(stage, row, advisory, refs))
            if time.monotonic() >= client.deadline:
                raise self.osv.SourceFailure("COMPONENT_PROCESSING_TIME_LIMIT", "query-page-01")
            row["query_complete"] = True
            row["conclusion"], row["reasons"] = self.modules["analysis"].package_summary(row["advisories"], True)
            row["queried_advisory_alias_groups"] = self.modules["analysis"].advisory_groups(row["advisories"])
            row["matched_advisory_alias_groups"] = self.modules["analysis"].advisory_groups(
                [item for item in row["advisories"] if item["evaluation"]["status"] == "match"])
        except self.osv.SourceFailure as exc:
            row["conclusion"] = "命中" if any(item["evaluation"]["status"] == "match" for item in row["advisories"]) else "无法判定"
            row["reasons"] = ["SOURCE_UNAVAILABLE_OR_INCOMPLETE", exc.code]
            row["source_failures"].append({"code": exc.code, "exchange_ref": exc.exchange_ref})
        row["network_refs"] = ["stages/" + stage + "/queries/" + row["component_id"] + "/" + item["label"] + "/response.json"
                               for item in client.exchanges]
        row["queried"] = any(item["helper"]["started"] for item in client.exchanges)
        row["elapsed_seconds"] = time.monotonic() - started
        return row

    # 正例单独核本次查询和具名oracle；失败就关闭正式阶段，不换公告凑成立。
    def positive(self):
        stage_end = min(self.end, time.monotonic() + POSITIVE_SECONDS)
        row = self.row(self.positive_inventory["components"][0])
        client = self.transport("positive", row, stage_end)
        result = {"stage": "positive", "scope": "fixed oracle only; not formal inventory coverage",
                  "started_at": utc(), "established": False, "component_count": 1}
        begin = time.monotonic()
        try:
            query = client.query(row["name"], row["version"])
            self.put("stages/positive/query-index.json", {"complete": query["complete"],
                     "pages": query["pages"], "candidate_ids": sorted(query["advisories"])})
            detail = client.detail(self.oracle["expected_advisory_id"])
            oracle = self.modules["runner"].decide_oracle(row, query, detail, self.oracle)
            refs = [self.raw_ref("positive", row, "expected-advisory-detail", "")]
            row["advisories"] = [self.save_advisory("positive", row, detail, refs)]
            row.update(queried=True, query_complete=True,
                       conclusion="命中" if oracle["positive_established"] else "无法判定")
            result.update(established=oracle["positive_established"], oracle=oracle)
            if not result["established"]:
                result["reason"] = "FIXED_ORACLE_NOT_ESTABLISHED"
        except self.osv.SourceFailure as exc:
            row.update(queried=bool(client.exchanges), conclusion="无法判定")
            row["source_failures"] = [{"code": exc.code, "exchange_ref": exc.exchange_ref}]
            result["reason"] = exc.code
        row["network_refs"] = ["stages/positive/queries/" + row["component_id"] + "/" + item["label"] + "/response.json"
                               for item in client.exchanges]
        row["elapsed_seconds"] = time.monotonic() - begin
        result.update(components=[row], finished_at=utc(), elapsed_seconds=row["elapsed_seconds"])
        self.put("stages/positive/result.json", result)
        return result

    # 串行处理并遇停止原因中断，尚未处理行仍保留未执行；组件、完整查询与源请求分别计数。
    def batch(self, stage, rows, seconds):
        begin = time.monotonic()
        stage_end = min(self.end, begin + seconds)
        result = {"stage": stage, "started_at": utc(), "component_count": len(rows), "state": "completed",
                  "components": rows, "source_failures": []}
        for index, row in enumerate(rows):
            if self.stop is not None or time.monotonic() >= stage_end:
                result.update(state="blocked" if self.stop else "timed_out",
                              reason=self.stop or "STAGE_TIME_LIMIT")
                break
            if row["status"] == "unknown":
                row["conclusion"] = "无法判定"
            elif row["status"] == "unexecuted":
                row["conclusion"] = "未执行"
            else:
                self.component(stage, row, stage_end)
            self.progress(stage, index + 1, len(rows))
            if row["source_failures"]:
                result.update(state="timed_out" if time.monotonic() >= stage_end else "blocked",
                              reason="STAGE_TIME_LIMIT" if time.monotonic() >= stage_end else row["source_failures"][0]["code"])
                result["source_failures"].extend(row["source_failures"])
                break
        result.update(counts={value: sum(item["conclusion"] == value for item in rows) for value in VALUES},
                      queried_components=sum(item["queried"] for item in rows),
                      complete_queries=sum(item["query_complete"] for item in rows),
                      finished_at=utc(), elapsed_seconds=time.monotonic() - begin)
        self.put("stages/" + stage + "/result.json", result)
        return result

    # 先封存输入，再依次正例、十包校准、容量核对、正式清单；前置未立不开放后阶段。
    # 容量按本轮校准耗时计算但不得超过冻结正式时限；正式开始前重读输入绑定。
    def run(self):
        prepared = prepare_input(self.root, self.manifest["target_key"])
        for kind, inventory in (("formal", self.inventory), ("positive", self.positive_inventory)):
            for name, raw in inventory["raw_files"].items():
                write_new(self.staging, "input/" + kind + "/" + name, raw)
        self.put("oracle.json", self.oracle)
        self.put("inventory.json", {key: value for key, value in self.inventory.items() if key != "raw_files"})
        formal_rows = [self.row(source) for source in self.inventory["components"]]
        formal = {"stage": "formal", "state": "not_executed", "component_count": 165,
                  "components": formal_rows, "counts": {value: 165 if value == "未执行" else 0 for value in VALUES},
                  "queried_components": 0, "complete_queries": 0, "reason": "PREREQUISITES_NOT_ESTABLISHED"}
        result = {"schema": "d12-native-dependency-analysis/v1", "adapter_version": ADAPTER_VERSION,
                  "report_file_id": file_identity("report.md"),
                  "matcher_version": SOURCE_VERSION, "matcher_sha256": prepared["matcher_sha256"],
                  "source_kind": "current_live_osv_originals", "history_replay": False,
                  "formal_verdict": None, "independently_reviewed": False, "target_access_count": 0,
                  "started_at": self.started, "target": prepared, "stages": [], "formal": formal,
                  "execution_state": "failed", "scope": "public PyPI advisory range matching only",
                  "limitations": ["命中不代表可利用；未命中不代表安全。", "未安装、导入或访问被测目标。",
                                  "正例与校准不计入正式清单165组件覆盖；不同阶段的公告和请求分别计数。"]}
        try:
            self.progress("positive", 0, 1)
            positive = self.positive()
            result["stages"].append(positive)
            if not positive["established"]:
                result["blocked_reason"] = positive.get("reason", "FIXED_ORACLE_NOT_ESTABLISHED")
                return result
            pilot_rows = [self.row(next(row for row in self.inventory["components"] if row["name"] == name)) for name in PILOT_NAMES]
            self.progress("pilot", 0, 10)
            pilot = self.batch("pilot", pilot_rows, PILOT_SECONDS)
            result["stages"].append(pilot)
            if pilot["state"] != "completed" or any(not row["queried"] or not row["query_complete"] for row in pilot_rows):
                result["blocked_reason"] = pilot.get("reason", "TEN_CURRENT_COMPLETE_MEASUREMENTS_REQUIRED")
                return result
            measured = max(row["elapsed_seconds"] for row in pilot_rows)
            measured_bound = math.ceil((3 * 165 * measured + 60) / 60) * 60
            limits = {"schema": "d12-current-calibrated-limits/v1", "frozen_at": utc(),
                      "component_limit": 165, "total_seconds": FORMAL_SECONDS,
                      "pilot_max_component_seconds": measured, "measured_bound_seconds": measured_bound,
                      "formula": "ceil((3*165*max(current ten component seconds)+60)/60)*60",
                      "capacity_sufficient": measured_bound <= FORMAL_SECONDS,
                      "positive_result_sha256": digest(ordinary(self.staging / "stages/positive/result.json")),
                      "pilot_result_sha256": digest(ordinary(self.staging / "stages/pilot/result.json")),
                      "input_file_sha256": prepared["input_files"],
                      "same_adapter_version": ADAPTER_VERSION, "matcher_version": SOURCE_VERSION}
            self.put("formal-limits.json", limits)
            if not limits["capacity_sufficient"]:
                result["blocked_reason"] = "CURRENT_PILOT_EXCEEDS_FROZEN_840_SECOND_CAPACITY"
                return result
            # Re-read original bytes after calibration and before opening the formal stage.
            require(prepare_input(self.root, self.manifest["target_key"]) == prepared, "INPUT_CHANGED_BEFORE_FORMAL")
            self.progress("formal", 0, 165)
            formal = self.batch("formal", formal_rows, FORMAL_SECONDS)
            result["formal"] = formal
            result["execution_state"] = "completed" if formal["state"] == "completed" else "timed_out" if formal["state"] == "timed_out" else "failed"
            if formal.get("reason"):
                result["blocked_reason"] = formal["reason"]
        except Exception as exc:
            result["blocked_reason"] = str(exc) if re.fullmatch(r"[A-Z_0-9]+", str(exc)) else type(exc).__name__
        finally:
            if self.stop == "EXECUTION_CANCELLED":
                result["execution_state"] = "cancelled"
            elif self.stop == "EXECUTION_TIME_LIMIT":
                result["execution_state"] = "timed_out"
            result["formal"]["counts"] = {value: sum(row["conclusion"] == value for row in formal_rows) for value in VALUES}
            result.update(finished_at=utc(), source_requests=self.request_count,
                          stage_source_requests={stage: sum(len(row.get("network_refs", [])) for row in section.get("components", []))
                              for stage, section in [(item["stage"], item) for item in result["stages"]] + [("formal", result["formal"])]})
        return result


# 仅渲染本次阶段和组件原值；正例／校准不并入165组件分母，无来源链接时明确未查询。
def report(result):
    formal = result["formal"]
    lines = ["# 本次依赖公告检查", "", "来源策略：仅接受本次 OSV 原始响应；实际查询数量与前置状态如下。", "",
             "- 任务执行状态：" + result["execution_state"],
             "- 正式清单组件：165；实际查询组件：" + str(formal.get("queried_components", 0)),
             "- 组件结论：" + " · ".join(value + " " + str(formal["counts"][value]) for value in VALUES),
             "- 适配器：" + ADAPTER_VERSION + "；冻结解析/匹配器：" + SOURCE_VERSION,
             "- 正式判定：未开放；命中不等于可利用，未命中不等于安全。", "",
             "## 前置阶段", "", "正例与十包校准独立计数，不计入正式165组件成绩。", ""]
    for stage in result["stages"]:
        lines += ["- " + stage["stage"] + "：" + str(stage.get("state", stage.get("established")))
                  + "；组件 " + str(stage["component_count"]) + "。"]
    if result.get("blocked_reason"):
        lines += ["", "保留原因：`" + result["blocked_reason"] + "`。"]
    lines += ["", "## 正式组件", "", "| 依赖 | 声明版本 | 本次工具结论 | 依据 |", "| --- | --- | --- | --- |"]
    for row in formal["components"]:
        refs = row.get("network_refs", [])
        link = "[原始请求与响应](" + refs[0] + ")" if refs else "未查询；保留解析或前置原因"
        lines.append("| " + str(row.get("name") or "未知依赖") + " | " + str(row.get("version") or "未提供")
                     + " | " + row["conclusion"] + " | " + link + " |")
    return ("\n".join(lines) + "\n").encode("utf-8")


# 只接受父侧已准备的operation目录；写完结果和报告才发送collecting及结果摘要，不自行提交平台终态。
def main():
    parser = argparse.ArgumentParser(description="Internal finite D12 analysis worker; no standalone execution")
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--operation", required=True)
    args = parser.parse_args()
    root = Path(args.workspace).resolve()
    staging = operation_folder(root, args.operation) / "staging"
    manifest = json.loads(ordinary(staging / "execution-manifest.json"))
    require(manifest["operation_id"] == args.operation, "WORKER_OPERATION_MISMATCH")
    result = Analysis(root, manifest, staging).run()
    write_json(staging, "result.json", result)
    write_new(staging, "report.md", report(result))
    send({"type": "progress", "phase": "collecting"})
    send({"type": "result", "result_ref": "result.json", "sha256": digest(ordinary(staging / "result.json"))})
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        code = str(exc) if re.fullmatch(r"[A-Z_0-9]+", str(exc)) else type(exc).__name__
        send({"type": "error", "code": code})
        raise SystemExit(2)
