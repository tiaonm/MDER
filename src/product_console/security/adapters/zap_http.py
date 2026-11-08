# 只解析固定响应材料和工具输出，不构造或发送目标请求；告警归一后仍是配置候选。
"""Strict response-material adapter. Does not generate or send target requests."""
import re
from .. import contracts as c
from ..contracts import EngineDescriptor
from ..adapters.osv import strict_json
from ..http_versions import PROFILE, RULE_REFS, PLUGIN_IDS, RULE_LABELS
from ..http_contracts import GAPS

DESCRIPTOR = EngineDescriptor("zap-http-passive", PROFILE, "ZAP HTTP响应材料",
                              "2.17.0", "0.1.0", "pscanrules/77", "security-http-result/v1")


class ZAPHTTPAdapter:
    descriptor = DESCRIPTOR

    def inspect(self, context):
        from ..http_tool import inspect
        return inspect(context["root"])

    # 把确切材料和计划摘要绑定到无网络材料分析规格，规格声明不代替运行时核验。
    def prepare(self, request, context):
        source, plan = context["source"], context["plan"]
        if request["source_sha256"] != source["har_sha256"] or request["plan_sha256"] != plan["sha256"]:
            c.fail("HTTP_RUN_BINDING", "任务与确切来源/计划不一致。", 409)
        return {"schema": "security-http-specification/v1", "method": PROFILE,
                "send_requests": False, "mode": "safe", "network": "none",
                "plugin_ids": list(PLUGIN_IDS), "alert_refs": list(RULE_REFS), "threshold": "MEDIUM"}

    # 输出字段、版本、扩展、实际启用规则及阈值须符合固定契约；导入数或消息关联不闭合就拒绝。
    # 逐条比较请求行、状态码和选定响应头，以实际message ID关联告警，不按URL猜测；范围外子型另存限制。
    # 覆盖只说明本次适用材料是否产生候选，negative_confirmation保持False，不将未报告写成安全。
    def parse(self, artifacts):
        raw = strict_json(artifacts["stdout"])
        c.fields(raw, {"schema", "engine", "node", "addons", "effective", "imports", "messages",
                       "alerts", "queue_drained", "target_requests_allowed"})
        if (raw["schema"] != "security-zap-worker/v1" or raw["engine"] != "2.17.0"
                or raw["node"] != "22.23.4" or raw["queue_drained"] is not True
                or type(raw["target_requests_allowed"]) is not int or raw["target_requests_allowed"] != 0):
            c.fail("HTTP_OUTPUT_IDENTITY", "工具版本或排空事实不符合本版。", 409)
        from ..http_tool import EXPECTED_ADDONS
        if raw["addons"] != EXPECTED_ADDONS:
            c.fail("HTTP_ADDONS", "实际加载扩展不符合固定集合。", 409)
        effective = raw["effective"]
        c.fields(effective, {"mode", "sendRequests", "scanners"})
        if effective["mode"] != "safe" or effective["sendRequests"] is not False:
            c.fail("HTTP_EFFECTIVE", "有效配置不符合本次边界。", 409)
        enabled = {}
        if type(effective["scanners"]) is not list or len(effective["scanners"]) > 500:
            c.fail("HTTP_RULE_CONFIG", "实际规则清单超限或缺失。", 409)
        seen = set()
        for row in effective["scanners"]:
            if type(row) is not dict or str(row.get("id")) in seen:
                c.fail("HTTP_RULE_CONFIG", "实际规则清单重复或格式不符。", 409)
            seen.add(str(row.get("id")))
            if str(row.get("enabled")).lower() == "true":
                enabled[str(row.get("id"))] = row.get("alertThreshold")
        if set(enabled) != set(PLUGIN_IDS) or any(str(v).upper() != "MEDIUM" for v in enabled.values()):
            c.fail("HTTP_RULE_CONFIG", "实际启用规则/阈值不符合本版。", 409)
        source, plan, har = artifacts["source"], artifacts["plan"], artifacts["har"]
        entries = har["log"]["entries"]
        imports, messages = raw["imports"], raw["messages"]
        if not isinstance(imports, list) or len(imports) != len(entries) or not isinstance(messages, list) or len(messages) != len(entries):
            c.fail("HTTP_IMPORT_COUNT", "实际消息导入数不闭合，不生成阴性结果。", 409)
        by_message, entry_map = {}, []
        for index, item in enumerate(imports):
            c.fields(item, {"entry_index", "message_id", "sendRequests"})
            message_id = str(item["message_id"])
            if (type(item["entry_index"]) is not int or item["entry_index"] != index or item["sendRequests"] is not False
                    or not re.fullmatch(r"[0-9]+", message_id) or message_id in by_message):
                c.fail("HTTP_MESSAGE_MAP", "消息映射不唯一或顺序不符。", 409)
            msg = messages[index]
            if str(msg.get("id")) != message_id or str(msg.get("type")) != "15":
                c.fail("HTTP_MESSAGE_MAP", "实际消息ID与映射不一致。", 409)
            request_lines = msg.get("requestHeader", "").splitlines()
            first = request_lines[0].split() if request_lines else []
            url = entries[index]["request"]["url"]
            if len(first) != 3 or first[0] != "GET" or first[1] not in {"/", url}:
                c.fail("HTTP_MESSAGE_REQUEST", "工具消息请求行与材料不对应。", 409)
            if first[1] == "/":
                hosts = [line.split(":", 1)[1].strip() for line in request_lines[1:]
                         if line.lower().startswith("host:")]
                if hosts != ["127.0.0.1:13080"]:
                    c.fail("HTTP_MESSAGE_REQUEST", "相对请求行缺少唯一的固定Host。", 409)
            expected = entries[index]["response"]
            lines = msg.get("responseHeader", "").splitlines()
            if not lines or len(lines[0].split()) < 2 or lines[0].split()[1] != str(expected["status"]):
                c.fail("HTTP_MESSAGE_RESPONSE", "原消息状态无法对应。", 409)
            actual_headers = []
            for line in lines[1:]:
                if not line:
                    continue
                if ":" not in line:
                    c.fail("HTTP_MESSAGE_RESPONSE", "原消息头结构不完整。", 409)
                name, value = line.split(":", 1)
                if name.lower() in {"content-type", "content-security-policy", "x-content-type-options", "set-cookie"}:
                    actual_headers.append({"name": name.lower(), "value": value.strip()})
            if actual_headers != expected["headers"]:
                c.fail("HTTP_MESSAGE_RESPONSE", "工具消息头与提交投影不相同，未按URL猜测关联。", 409)
            pointer = f"/log/entries/{index}/response/headers"
            by_message[message_id] = index
            entry_map.append({"entry_index": index, "message_id": message_id,
                              "source_pointer": pointer, "raw_message_pointer": f"/messages/{index}",
                              "entry_sha256": c.digest(c.encoded(entries[index]))})
        alerts = raw["alerts"]
        if type(alerts) is not list or len(alerts) > 5000:
            c.fail("HTTP_ALERT_LIMIT", "原告警数量或格式超出本版。", 409)
        observations, outside = [], []
        for index, alert in enumerate(alerts):
            if type(alert) is not dict:
                c.fail("HTTP_ALERT", "原告警格式无效。", 409)
            ref, plugin = str(alert.get("alertRef", "")), str(alert.get("pluginId", ""))
            mid = str(alert.get("messageId", ""))
            if plugin not in PLUGIN_IDS:
                c.fail("HTTP_ALERT_RULE", "原输出包含未启用规则，不当正常结果。", 409)
            if ref in RULE_REFS and plugin != ref.split("-")[0]:
                c.fail("HTTP_ALERT_RULE", "pluginId与alertRef不对应。", 409)
            if mid not in by_message:
                c.fail("HTTP_ALERT_MESSAGE", "告警缺少确切原消息关联，未按URL猜测。", 409)
            if ref not in RULE_REFS:
                if plugin != "10038":
                    c.fail("HTTP_ALERT_RULE", "原告警子类型未知。", 409)
                outside.append({"raw_pointer": f"/alerts/{index}", "alert_ref": ref,
                                "reason": "10038其他子类型在本轮展示范围外，原件保留。"})
                continue
            entry = by_message[mid]
            applicable = {s["pointer"] for m in plan["methods"] if m["alert_ref"] == ref for s in m["sources"]}
            pointer = f"/log/entries/{entry}/response/headers"
            if pointer not in applicable:
                outside.append({"raw_pointer": f"/alerts/{index}", "alert_ref": ref,
                                "reason": "平台适用性条件不足，未补成新候选。"})
                continue
            observations.append({"id": "ho-" + c.digest(c.encoded([source["id"], index, ref, mid]))[:32],
                "engine": DESCRIPTOR.id, "engine_version": DESCRIPTOR.version, "method": PROFILE,
                "rule_package": DESCRIPTOR.rule_pack, "adapter_version": DESCRIPTOR.adapter_version,
                "title": RULE_LABELS[ref],
                "alert_ref": ref, "plugin_id": plugin, "source_id": source["id"],
                "source_sha256": source["har_sha256"], "target_version": source["target_version"],
                "source_kind": source["source_kind"], "source_pointer": pointer, "message_id": mid,
                "raw_pointer": f"/alerts/{index}", "raw_risk": alert.get("risk"),
                "raw_confidence": alert.get("confidence"), "classification": "configuration_candidate",
                "conclusion": "待复核配置候选" if source["headers_complete"] else "头部完整性未知，无法判定",
                "limitations": list(GAPS), "source_location_type": "http_message", "source_line": None})
        coverage = []
        for method in plan["methods"]:
            count = sum(o["alert_ref"] == method["alert_ref"] for o in observations)
            coverage.append({"alert_ref": method["alert_ref"], "applicable_entries": method["applicable_entry_count"],
                             "observation_count": count,
                             "state": "candidate_observed" if count else
                                      "not_reported_with_gaps" if method["applicable"] else "not_applicable",
                             "negative_confirmation": False, "gaps": method["gaps"]})
        return {"schema": DESCRIPTOR.output_schema, "engine": DESCRIPTOR.public(),
                "source_id": source["id"], "source_sha256": source["har_sha256"],
                "plan_sha256": plan["sha256"], "observations": observations, "coverage": coverage,
                "entry_map": entry_map, "outside_scope": outside, "limitations": list(GAPS),
                "conclusion": "只形成有范围的配置候选；不确认漏洞或整体安全",
                "formal_evaluation": False}

