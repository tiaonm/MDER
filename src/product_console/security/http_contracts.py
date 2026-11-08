# 封闭的脱敏响应头材料契约；声明完整性、实际纳入和不覆盖范围不能混作现场验证。
"""Closed header-only HAR intake. No filesystem, network or engine execution."""
import base64
from datetime import datetime
import re
from . import contracts as c
from .adapters.osv import strict_json
from .http_versions import ORIGIN, PROFILE, MATERIAL_PROFILE, RULE_REFS, RULE_LABELS

MAX_HAR = 20 * 1024 * 1024
BODY_LIMIT = 29 * 1024 * 1024
ALLOWED_HEADERS = {"content-type", "content-security-policy", "x-content-type-options", "set-cookie"}
HEAD_FIELDS = {"name", "value"}
REDACTED_CSP = "[redacted-present]"
REQUEST_FIELDS = {"method", "url", "httpVersion", "headers", "queryString", "cookies", "headersSize", "bodySize"}
RESPONSE_FIELDS = {"status", "statusText", "httpVersion", "headers", "cookies", "content",
                   "redirectURL", "headersSize", "bodySize"}
GAPS = ["仅含已提交的GET /响应头，不覆盖其他路由、角色、浏览器行为或服务端状态。",
        "原始正文/请求头/凭据不接入；空正文可能影响规则，不把零告警当完整阴性。",
        "采集时间/版本/头完整性为提交者声明，不是平台现场独立观察。",
        "CSP值与Cookie名称/值已投影，不能评价策略有效性或认证Cookie身份。"]
CAPTURE_GAPS = ["仅在本地目标容器网络空间采集一次GET /，不声明Windows宿主端口可用；不覆盖其他路径、参数、角色、资源或浏览器行为。",
        "响应正文仅限量读取并计算摘要，不保存或提交给规则；空正文可能影响规则，零告警不当完整阴性。",
        "时间、状态、实际Node/应用版本与目标容器身份由平台观察；不是独立网络旁路复核。",
        "CSP值与Cookie名称/值已投影，不能评价策略有效性或认证Cookie身份；解析后的头部摘要不是线缆原始字节。"]


# 时间须有明确时区，原值保留，不把本地无时区文本猜成UTC。
def date(value):
    c.text(value, 50, "采集时间")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.utcoffset() is None:
            raise ValueError()
    except (ValueError, TypeError):
        c.fail("HTTP_DATE", "采集时间必须含明确时区。")
    return value


# 只接受白名单头及规范投影，Cookie别名与CSP存在性不允许夹带秘密原值。
def header(row):
    c.fields(row, HEAD_FIELDS)
    name, value = row["name"], row["value"]
    if type(name) is not str or name != name.lower() or name not in ALLOWED_HEADERS:
        c.fail("HTTP_HEADER", "只接收首批约定的响应头，不接入请求凭据或未知头。")
    if type(value) is not str or len(value) > 2048 or any(ord(x) < 32 for x in value):
        c.fail("HTTP_HEADER", "响应头长度或字符不符合投影契约。")
    if name == "content-type":
        if value not in {"text/html", "application/json", "text/plain", "application/octet-stream"}:
            c.fail("HTTP_MIME", "内容类型须由浏览器规范化为本版类型。")
    elif name == "content-security-policy" and value not in {REDACTED_CSP, ""}:
        c.fail("HTTP_REDACTION", "CSP只保留存在性，不接入策略中的秘密或地址。")
    elif name == "x-content-type-options" and value not in {"nosniff", "[redacted-present]"}:
        c.fail("HTTP_REDACTION", "内容类型保护头须先按本版投影。")
    elif name == "set-cookie":
        if not re.fullmatch(r"cookie_[0-9]{1,3}=redacted(?:; (?:HttpOnly|Secure|SameSite=(?:Strict|Lax|None)|Path=/))*", value):
            c.fail("HTTP_REDACTION", "Cookie只接收别名、脱敏值与约定属性。")
    return row


# JSON重复键、未知字段及超界材料拒绝；仅固定GET /头投影，空正文与0耗时是占位而非真实测量。
# 逐消息核大小类型、单值头重复和内容投影一致性，不自动兼容完整HAR。
def load_har(raw):
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_HAR:
        c.fail("HTTP_SIZE", "HTTP材料须为1字节至20MiB。")
    try:
        har = strict_json(raw)
    except (ValueError, UnicodeError, RecursionError):
        c.fail("HTTP_JSON", "JSON格式、重复字段、深度或数值不合法。")
    c.fields(har, {"log"})
    log = har["log"]
    c.fields(log, {"version", "creator", "entries"})
    if log["version"] != "1.2" or log["creator"] != {"name": "platform-header-projection", "version": "1"}:
        c.fail("HTTP_HAR", "只接收浏览器生成的v1脱敏头部投影，不猜测兼容完整HAR。")
    entries = log["entries"]
    if type(entries) is not list or not 1 <= len(entries) <= 200:
        c.fail("HTTP_ENTRIES", "需要1至200条范围内消息。")
    normalized = []
    for index, item in enumerate(entries):
        c.fields(item, {"startedDateTime", "time", "request", "response", "cache", "timings"})
        c.fields(item["timings"], {"send", "wait", "receive"})
        if (type(item["cache"]) is not dict or item["cache"] != {}
                or any(type(v) is not int or v != 0 for v in item["timings"].values())):
            c.fail("HTTP_TIMINGS", "本版不接入缓存/性能测量，只接受明确的投影字段。")
        date(item["startedDateTime"])
        if type(item["time"]) is not int or item["time"] != 0:
            c.fail("HTTP_TIME", "投影不包含耗时测量，只接受明确的0占位，不作为性能证据。")
        req, res = item["request"], item["response"]
        c.fields(req, REQUEST_FIELDS)
        c.fields(res, RESPONSE_FIELDS)
        if any(type(row[key]) is not int for row in (req, res) for key in ("headersSize", "bodySize")):
            c.fail("HTTP_SIZE_TYPE", "消息字节字段必须为整数，不能使用布尔值。")
        if (req["method"] != "GET" or req["url"] != ORIGIN + "/" or req["httpVersion"] != "HTTP/1.1"
                or req["headers"] != [] or req["queryString"] != [] or req["cookies"] != []
                or req["headersSize"] != -1 or req["bodySize"] != 0):
            c.fail("HTTP_SCOPE", "首批只接收固定origin的GET /；请求头、参数和正文不得混入。")
        if (type(res["status"]) is not int or not 100 <= res["status"] <= 599
                or res["statusText"] != "" or res["httpVersion"] != "HTTP/1.1"
                or res["cookies"] != [] or res["redirectURL"] != ""
                or res["headersSize"] != -1 or res["bodySize"] != 0):
            c.fail("HTTP_RESPONSE", "响应状态或投影字段不合法；不接入重定向目的地。")
        headers = res["headers"]
        if type(headers) is not list or len(headers) > 100:
            c.fail("HTTP_HEADERS", "响应头数量超限。")
        for row in headers:
            header(row)
        if len(c.encoded(headers)) > 64 * 1024:
            c.fail("HTTP_HEADERS", "单条消息头部超64KiB。")
        names = [h["name"] for h in headers]
        if any(names.count(n) > 1 for n in set(names) - {"set-cookie"}):
            c.fail("HTTP_DUPLICATE_HEADER", "首版不合并重复的单值响应头。")
        content = res["content"]
        c.fields(content, {"size", "mimeType", "text"})
        if type(content["size"]) is not int:
            c.fail("HTTP_SIZE_TYPE", "正文投影大小必须为整数。")
        mimes = [h["value"] for h in headers if h["name"] == "content-type"]
        if content != {"size": 0, "mimeType": mimes[0] if mimes else "application/octet-stream", "text": ""}:
            c.fail("HTTP_BODY", "本版不接入响应正文，必须明确为空投影。")
        normalized.append({"index": index, "pointer": f"/log/entries/{index}",
                           "entry_sha256": c.digest(c.encoded(item)),
                           "mime_type": content["mimeType"], "status": res["status"],
                           "header_names": names})
    return har, normalized


# 导入者不能自称platform_capture；原计数等于纳入加排除，版本／时间／完整性仍是提交者声明。
def intake(payload):
    c.fields(payload, {"schema", "name", "target_version", "source_kind", "collector", "captured_at",
                       "headers_complete", "redaction_confirmed", "local_original_sha256",
                       "original_entry_count", "excluded_entry_count", "har_base64"})
    c.schema(payload["schema"], "security-http-intake/v1")
    name = c.text(payload["name"], 160, "材料名称")
    version = c.text(payload["target_version"], 160, "目标版本声明")
    collector = c.text(payload["collector"], 160, "采集来源说明")
    if type(payload["source_kind"]) is not str or payload["source_kind"] not in {"operator_import", "calibration"}:
        c.fail("HTTP_SOURCE_KIND", "导入接口不接受自称platform_capture；现场来源只能由固定采集器产生。")
    if type(payload["headers_complete"]) is not bool or payload["redaction_confirmed"] is not True:
        c.fail("HTTP_ATTESTATION", "请明确头完整性与脱敏确认；布尔值不能用文字替代。")
    if payload["local_original_sha256"] is not None:
        c.sha(payload["local_original_sha256"])
    for key in ("original_entry_count", "excluded_entry_count"):
        if type(payload[key]) is not int or not 0 <= payload[key] <= 100000:
            c.fail("HTTP_SCOPE_COUNT", "原材料与排除计数无效。")
    if type(payload["har_base64"]) is not str or len(payload["har_base64"]) > 28 * 1024 * 1024:
        c.fail("HTTP_BASE64", "材料编码超限。")
    try:
        raw = base64.b64decode(payload["har_base64"], validate=True)
    except (ValueError, TypeError):
        c.fail("HTTP_BASE64", "材料编码不合法。")
    har, inventory = load_har(raw)
    if payload["original_entry_count"] != len(inventory) + payload["excluded_entry_count"]:
        c.fail("HTTP_SCOPE_COUNT", "纳入与排除计数不闭合。")
    source = {k: v for k, v in payload.items() if k not in {"schema", "har_base64"}}
    source.update(name=name, target_version=version, collector=collector, captured_at=date(payload["captured_at"]),
                  schema="security-http-source/v1", method=PROFILE, origin=ORIGIN,
                  har_sha256=c.digest(raw), bytes=len(raw), entry_count=len(inventory),
                  inventory=inventory, provenance="提交者声明；不是平台独立现场采集",
                  body_omitted=True, limitations=list(GAPS))
    return source, raw, har


# 按状态、MIME及Cookie存在性选适用方法；平台头部规则单独标生产者，计划可执行条件不是已经满足。
def plan(source):
    from .http_header_checks import identity, RULE_ID
    methods = []
    for ref in RULE_REFS:
        applicable = []
        for item in source["inventory"]:
            if ref == "10021" and item["status"] != 200:
                continue
            if ref == "10010" and "set-cookie" not in item["header_names"]:
                continue
            if ref == "10038-1" and item["mime_type"] != "text/html":
                continue
            applicable.append({"pointer": item["pointer"] + "/response/headers",
                               "entry_sha256": item["entry_sha256"]})
        local=ref=="10021"
        methods.append({"alert_ref": ref, "name": RULE_LABELS[ref],
                        "engine": "platform-http-headers" if local else "zap-http-passive",
                        "engine_version": "1.0.0" if local else "2.17.0",
                        "rule_id": RULE_ID if local else ref,
                        "rule_package": "platform-http-headers/1.0.0" if local else "pscanrules/77", "applicable": bool(applicable),
                        "sources": applicable,
                        "reason": {"10021": "ZAP10021会跳过空正文；由平台独立规则判定200响应头的nosniff配置事实，不伪造正文。",
                                   "10038-1": "HTML响应适合观察CSP头是否存在。",
                                   "10010": "含Set-Cookie才适合观察HttpOnly属性。"}[ref],
                        "expected_basis": "平台HTTP-HEADER-XCTO-001 v1.0.0及原头投影；10021仅为关联分类，不是ZAP告警。" if local
                                          else "固定ZAP规则及该条响应头；只产生配置候选，不作漏洞确认。",
                        "conditions": ["固定制品与实际隔离身份具备", "用户明确确认本次材料和计划"],
                        "gaps": list(source.get('limitations',GAPS)) + ([] if source["headers_complete"] else ["提交者未声明响应头完整，缺失类候选无法判定。"]),
                        "applicable_entry_count": len(applicable)})
    value = {"schema": "security-http-plan/v2", "source_id": source["id"],
             "header_verifier": identity(),
             "har_sha256": source["har_sha256"], "methods": methods,
             "origin": ORIGIN, "method": MATERIAL_PROFILE, "requests_to_target": 0,
             "scope": "用户明确选择的脱敏头部投影，不是完整原始HAR或全站覆盖"}
    if source.get('source_kind')=='platform_capture':value['collection']=source['collection']
    if source.get('target_revision'):value['target_revision']=source['target_revision']
    return {**value, "sha256": c.digest(c.encoded(value))}

