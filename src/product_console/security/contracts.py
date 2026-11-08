# 安全侧基础契约与数据验证函数；校验通过只说明结构/范围符合要求，不授权执行。
# 兼容旧上传时保持其原策略与摘要形状，不把新版字段倒填进旧原件。
"""Bounded, closed public contracts. No HTTP, database or process operations."""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from copy import deepcopy
from dataclasses import dataclass
from typing import Callable, Protocol

from .. import local_projects as legacy_paths
from ..store import StoreError
from . import intake_policy

LIMITS = {"files": 5000, "file_bytes": 2 * 1024 * 1024,
          "total_bytes": 100 * 1024 * 1024, "batch_bytes": 4 * 1024 * 1024,
          "body_bytes": 6 * 1024 * 1024, "manifest_bytes": 2 * 1024 * 1024,
          "exclusions": 5000, "uploads": 10, "snapshots": 50,
          "workspace_bytes": 500 * 1024 * 1024, "path_depth": 20, "directories": 20000,
          "environment_roots": 256}
ASSET_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".mp4", ".woff", ".woff2",
                  ".ttf", ".eot", ".pdf", ".zip", ".gz", ".tar", ".7z", ".exe", ".dll", ".so",
                  ".pyc", ".sqlite3", ".sqlite", ".db")
SHA = re.compile(r"^[0-9a-f]{64}$")
IDS = {kind: re.compile(r"^" + prefix + r"-[0-9a-f]{32}$")
       for kind, prefix in (("upload", "su"), ("snapshot", "ss"), ("plan", "sp"))}


# 统一加SECURITY_前缀并使用StoreError，让调用方保留业务码、有限说明与HTTP状态。
def fail(code, message, status=400):
    raise StoreError("SECURITY_" + code, message, status)


# 规范排序、紧凑UTF-8并拒绝NaN；本函数没有尾部换行，摘要需沿具体契约调用。
def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


# 只对调用方给定字节求摘要，不推断其来源、真实性或漏洞语义。
def digest(raw):
    return hashlib.sha256(raw).hexdigest()


# 要求原生dict且键集合精确相等；缺字段和未知字段都拒绝，不猜别名。
def fields(value, expected):
    if type(value) is not dict or set(value) != set(expected):
        fail("FIELDS", "字段缺失或含未知字段，请使用对应版本接口。")


# 契约版本必须精确匹配，不以相近版本或解析成功作为降级兼容。
def schema(value, expected):
    if value != expected:
        fail("SCHEMA", "不支持此契约版本，没有猜测或降级读取。")


# 核类型/上界/控制字符及按empty标志的非空要求，返回首尾去空白文本。
def text(value, maximum, label, *, empty=False):
    if (type(value) is not str or len(value) > maximum
            or any(ord(c) < 32 for c in value) or (not empty and not value.strip())):
        fail("TEXT", label + "的类型、长度或字符不符合要求。")
    return value.strip()


# 按指定记录类别的固定前缀和小写十六进制长度验证ID，不回落查询其他类别。
def identifier(value, kind):
    if type(value) is not str or not IDS[kind].fullmatch(value):
        fail("ID", "安全项目记录标识无效。")
    return value


# 只接受64位小写十六进制；这只是摘要形状验证，不证明对应文件存在。
def sha(value):
    if type(value) is not str or not SHA.fullmatch(value):
        fail("DIGEST", "需要小写SHA256摘要。")
    return value


# 在复用安全路径片段规则之外再核NFC、长度、深度和原值不变；不继承旧导入的文件数限制。
def relative_path(value):
    if type(value) is not str or len(value) > 240 or value != unicodedata.normalize("NFC", value):
        fail("PATH", "文件路径无效或未规范化。")
    # Reuse path rules, never the old snapshot's fixed file count or execution.
    result = legacy_paths.safe_path(value)
    if result != value or any(ord(c) < 32 for c in value) or len(value.split("/")) > LIMITS["path_depth"]:
        fail("PATH", "请使用规范的项目相对路径。")
    return result


# 按来源绑定的旧/新策略分别判断排除项；未知策略拒绝，避免旧快照被静默升级。
def exclusion_reason(path, *, version=intake_policy.VERSION, environment_roots=()):
    if version == intake_policy.LEGACY_VERSION:
        blocked = legacy_paths.excluded(path) or path.lower().endswith(ASSET_SUFFIXES)
    elif version == intake_policy.VERSION:
        blocked = intake_policy.excluded(path, ASSET_SUFFIXES, environment_roots)
    else:
        fail("INTAKE_POLICY", "不支持此导入策略，没有猜测升级。")
    return "导入策略排除此目录、文件或凭据材料" if blocked else None


# 返回策略副本；只有提供root/workspace时才叠加本地容量限制，不改变全局LIMITS。
def policy(root=None,workspace=None):
    limits=deepcopy(LIMITS)
    capacity=None
    if root is not None and workspace is not None:
        from .intake_capacity import effective
        capacity=effective(root,workspace)
        limits['uploads']=capacity['upload_limit']
    result={"schema": intake_policy.VERSION, "limits": limits,
            **intake_policy.rules(ASSET_SUFFIXES),
            "source_execution": False, "engine_execution": False,
            "scope": "仅浏览器选择并实际提交的文件；不证明未选择目录完整。"}
    if capacity is not None:result['source_capacity']=capacity
    return result


# 按v1/v2/v3精确接收上传字段；新策略保留环境根，v3还绑定校准集身份。
# 纳入和排除清单共同核路径、大小写、前缀碰撞及目录数；纳入文件另核大小/总量。
# source_sha256绑定排序文件条目，selection_sha256另绑定包含排除/策略的选择范围。
def manifest(payload):
    version = payload.get("schema") if type(payload) is dict else None
    if type(version) is not str or version not in {"security-upload-request/v1", "security-upload-request/v2", "security-upload-request/v3"}:
        fail("SCHEMA", "不支持此上传契约；旧上传不自动更改范围。")
    calibration = version == "security-upload-request/v3"
    current = version in {"security-upload-request/v2", "security-upload-request/v3"}
    fields(payload, {"schema", "name", "version_label", "files", "excluded"} | ({"policy_version"} if current else set())
           | ({"calibration"} if calibration else set()))
    if calibration:
        fields(payload["calibration"], {"dataset_id", "dataset_sha256"})
        if type(payload["calibration"]["dataset_id"]) is not str or not re.fullmatch(r"[a-z0-9-]{1,80}", payload["calibration"]["dataset_id"]):
            fail("CALIBRATION_ID", "对照集身份无效。")
        sha(payload["calibration"]["dataset_sha256"])
    policy_version = intake_policy.VERSION if current else intake_policy.LEGACY_VERSION
    if current:
        schema(payload["policy_version"], intake_policy.VERSION)
    name = text(payload["name"], 160, "项目名称")
    version = text(payload["version_label"], 160, "来源版本", empty=True)
    rows, omitted = payload["files"], payload["excluded"]
    if type(rows) is not list or not 1 <= len(rows) <= LIMITS["files"]:
        fail("FILE_COUNT", "请选择1至5000个符合策略的文件。")
    if type(omitted) is not list or len(omitted) > LIMITS["exclusions"]:
        fail("EXCLUSIONS", "排除清单数量超限。")
    paths = []
    for item in rows:
        fields(item, {"path", "bytes", "sha256"})
        paths.append(relative_path(item["path"]))
    for item in omitted:
        fields(item, {"path", "reason"})
        paths.append(relative_path(item["path"]))
    roots = []
    if current:
        try:
            roots = intake_policy.recognized_environment_roots(paths)
        except ValueError as exc:
            fail("VIRTUAL_ENVIRONMENT_ROOT", "虚拟环境标记不满足导入范围：" + str(exc) + "；请选择项目源码目录。")
    entries, exclusions, seen, total = [], [], set(), 0
    for item in rows:
        fields(item, {"path", "bytes", "sha256"})
        path = relative_path(item["path"])
        if path.casefold() in seen or exclusion_reason(path, version=policy_version, environment_roots=roots):
            fail("FILE_POLICY", "文件重复、大小写冲突或违反导入策略。")
        if type(item["bytes"]) is not int or not 0 <= item["bytes"] <= LIMITS["file_bytes"]:
            fail("FILE_SIZE", "文件大小超限。")
        seen.add(path.casefold())
        total += item["bytes"]
        entries.append({"path": path, "bytes": item["bytes"], "sha256": sha(item["sha256"])})
    for item in omitted:
        fields(item, {"path", "reason"})
        path = relative_path(item["path"])
        if path.casefold() in seen:
            fail("FILE_COLLISION", "纳入和排除清单存在重复路径。")
        seen.add(path.casefold())
        exclusions.append({"path": path, "reason": text(item["reason"], 180, "排除理由")})
    parents = set()
    for path in seen:
        parents.update("/".join(path.split("/")[:i]) for i in range(1, len(path.split("/"))))
        if any("/".join(path.split("/")[:i]) in seen for i in range(1, len(path.split("/")))):
            fail("FILE_COLLISION", "文件路径与目录前缀冲突。")
    if len(parents) > LIMITS["directories"]:
        fail("DIRECTORY_COUNT", "目录层级集合超过本轮预算。")
    if total > LIMITS["total_bytes"]:
        fail("TOTAL_SIZE", "项目源文件总量超过100MiB。")
    entries.sort(key=lambda item: item["path"])
    exclusions.sort(key=lambda item: item["path"])
    result = {"name": name, "version_label": version, "files": entries, "excluded": exclusions,
              "total_bytes": total, "source_sha256": digest(encoded(entries))}
    if current:
        result.update(intake_policy_version=policy_version, environment_roots=roots)
    if calibration:
        result["calibration"] = deepcopy(payload["calibration"])
    result["selection_sha256"] = digest(encoded(selection_scope(result)))
    return result


# 返回参与选择摘要的精确字段；旧v1只保留files/excluded，新版必须有策略/环境根及适用校准绑定。
def selection_scope(value):
    scope = {"files": value["files"], "excluded": value["excluded"]}
    version = value.get("intake_policy_version")
    if version is None:
        if value.get("schema", "").endswith(("/v2", "/v3")):
            fail("POLICY_BINDING", "新版来源缺少策略身份。", 409)
        return scope  # preserve the exact v1 digest and old request replay
    if version != intake_policy.VERSION or type(value.get("environment_roots")) is not list:
        fail("POLICY_BINDING", "来源策略或虚拟环境范围不支持。", 409)
    scope.update(policy_version=version, environment_roots=value["environment_roots"])
    if "calibration" in value:
        scope["calibration"] = deepcopy(value["calibration"])
    elif value.get("schema", "").endswith("/v3"):
        fail("CALIBRATION_BINDING", "校准来源缺少对照集身份。", 409)
    return scope


# 冻结引擎/适配器/规则包/输出契约元数据；登记描述不等于runner已实现或方法已验收。
@dataclass(frozen=True)
class EngineDescriptor:
    id: str
    method: str
    name: str
    version: str
    adapter_version: str
    rule_pack: str | None
    output_schema: str

    # 生成字段字典供目录展示，不在此处探测工具、加载插件或赋予执行权限。
    def public(self):
        return dict(self.__dict__)


# 只定义受控运行时调用的inspect/prepare/parse协议，不能由导入源码选择任意插件。
class EngineAdapter(Protocol):
    """Only the runtime may execute a prepared spec; no source-selected plugin."""
    descriptor: EngineDescriptor

    # 约定返回材料适用性/缺口，不因为识别成功就直接执行引擎。
    def inspect(self, context: dict) -> dict: ...
    # 约定由固定请求与上下文形成执行规格；实际授权和资源边界属于runner。
    def prepare(self, request: dict, context: dict) -> dict: ...
    # 约定解释已采集工件；工具结论仍须按平台注册证据门处理。
    def parse(self, artifacts: dict) -> dict: ...


# 执行后端的动作/观察/停止/采集接口；协议声明本身不提供任何实现成绩。
class ExecutionBackend(Protocol):
    # 按已准入的规格启动受控动作，身份与预算不能仅由被测源码自报。
    def execute(self, specification: dict) -> dict: ...
    # 按本次资源身份获取事实，不能把无响应直接解释为不存在。
    def observe(self, identity: dict) -> dict: ...
    # 发出停止意图与确认实际退出分开；ACK不能当作已停止。
    def request_stop(self, identity: dict) -> dict: ...
    # 采集和绑定本次原件，提交/来源/充分性仍由对应服务核验。
    def collect(self, identity: dict) -> dict: ...


Matcher = Callable[[dict], dict]
