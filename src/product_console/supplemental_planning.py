# 具名教程快照的三个补充用例计划；这是有限适配，不把固定源码行号规则宣传为任意项目通用。
"""Source-bound, immutable supplemental plans for one admitted quality profile."""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import re
import uuid

from . import local_projects as lp
from .project_environments import EnvironmentRepository, read_record, save_record
from .project_planning import PlanningRepository
from .store import StoreError
from .supplemental_suite import CASE_IDS, SUITE_BYTES, SUITE_PATH, SUITE_SHA256

IMPORT_ID = "local-cea63ffa428e5e89b3bb41cefeb654f7"
SOURCE_SHA = "1b36759f61c3a73f20f179d17db8e26ea8ad43af9d1a7987e9b4664512ebcf21"
PLAN_ID = re.compile(r"sp-[0-9a-f]{32}\Z")
CONFIRMATION_ID = re.compile(r"sc-[0-9a-f]{32}\Z")
FIELDS = {"import_id", "expected_project_version", "expected_source_sha256", "expected_plan_revision", "expected_environment_revision"}
RULE_VERSION = "tutorial-declared-behavior.v1"
LOADED_RULE_SHA = lp.digest(Path(__file__).read_bytes())
NOTICE = "本次确认采用三个补充场景；预期来自源码声明，不代表独立业务要求已核实或测试已通过。执行仍单独发起。"
LIMITATIONS = ["本轮仅支持当前具名导入快照的三个补充场景，不能外推任意项目。",
    "源码声明一致性不等于独立业务正确性；缺少业务方确认的需求与验收标准。",
    "三个新增用例不是功能覆盖分母；性能、兼容、其他业务流程及材料审查结论均不由此确定。"]


# 默认409表达当前来源／版本不满足，输入格式错误由调用方显式指定400。
def fail(code, message, status=409):
    raise StoreError(code, message, status)


# 对完整记录规范字节加SHA，摘要是完整性标识，不是独立签名。
def seal(value):
    return {**value, "sha256": lp.digest(lp.encoded(value))}


# 核记录时排除SHA自身，不把任意带sha256字段的对象当已验证。
def valid_seal(value):
    return type(value) is dict and value.get("sha256") == lp.digest(lp.encoded({k: v for k, v in value.items() if k != "sha256"}))


# 先核唯一导入ID、原源码SHA及22文件集合，再生成固定三场景；不读取其他项目凑适用。
# 嵌入套件和来源引文保持原样，预期是source_declaration而非已确认业务真值。
def content(root, record):
    if record["id"] != IMPORT_ID or record["source_sha256"] != SOURCE_SHA or record["file_count"] != 22:
        fail("SUPPLEMENTAL_SCOPE", "当前快照尚无已适配的补充规则；缺口保留，未生成或运行测试。")
    if lp.digest(Path(__file__).read_bytes()) != LOADED_RULE_SHA:
        fail("SUPPLEMENTAL_RULE_CHANGED", "规划规则已变化，请按冻结版本重新启动服务。")
    source = Path(root) / "runtime/d15/imports" / IMPORT_ID / "source"
    entries = {item["path"]: item for item in record["files"]}

    # 每段预期先核实际原字节SHA／大小及行范围，再摘录；不能用旧行号引用变更源码。
    def ref(name, start, end, role):
        raw = lp.ordinary(source / name).read_bytes()
        if lp.digest(raw) != entries[name]["sha256"] or len(raw) != entries[name]["bytes"]:
            fail("SUPPLEMENTAL_SOURCE_CHANGED", "预期来源与导入原件不一致，未生成补充计划。")
        lines = raw.decode("utf-8", "strict").splitlines()
        if not 1 <= start <= end <= len(lines):
            raise ValueError("SUPPLEMENTAL_REFERENCE_RANGE")
        return {"path": name, "sha256": lp.digest(raw), "line_start": start, "line_end": end,
                "quote": "\n".join(lines[start - 1:end]), "role": role}

    conditions = ["原22文件与导入清单一致；当前项目、原计划和环境版本仍匹配。",
        "复用已准备的Python/pytest镜像；仅临时数据库和测试客户端，无外部服务。",
        "先确认三个场景，再单独发起运行；沿环境时限、资源限制和清理规则。"]
    specs = [
        ("连接跨请求上下文独立并释放", "原测试核对一次上下文内复用和关闭；补充连续两次请求上下文之间的独立性。",
         "每个请求上下文内重复取连接得到同一对象；第二个请求上下文获得新连接；退出各上下文后其连接已关闭。",
         [("flaskr/db.py", 9, 13, "声明"), ("flaskr/db.py", 23, 30, "声明"),
          ("flaskr/db.py", 51, 55, "上下文收尾"), ("tests/test_db.py", 8, 16, "已有检查")]),
        ("初始化清空并重建临时数据表", "原命令测试替换初始化函数并核调用；补充真实初始化对已有临时数据的效果。",
         "已有夹具的用户和文章非空；初始化后两个表均存在且为空；测试临时数据随夹具清理。",
         [("flaskr/db.py", 33, 38, "声明"), ("flaskr/schema.sql", 1, 20, "数据结构"), ("tests/test_db.py", 19, 29, "已有检查")]),
        ("新文章关联当前作者", "原创建检查核文章总数；补充新建文章与当前登录作者的关联。",
         "按已有夹具正常登录后创建独特标题的文章，记录的author_id与当前用户一致。",
         [("flaskr/blog.py", 60, 63, "声明"), ("flaskr/blog.py", 75, 80, "作者关联"),
          ("tests/test_blog.py", 46, 54, "已有检查"), ("tests/test_auth.py", 43, 52, "身份夹具依据")]),
    ]
    cases = [{"id": case_id, "title": title, "reason": reason, "expected": expected,
              "source_refs": [ref(*item) for item in refs] + [ref("tests/conftest.py", 15, 32, "临时数据边界")],
              "conditions": conditions, "limitations": [LIMITATIONS[1]], "oracle_kind": "source_declaration"}
             for case_id, (title, reason, expected, refs) in zip(CASE_IDS, specs)]
    return {"rule_version": RULE_VERSION, "rule_sha256": LOADED_RULE_SHA, "cases": cases,
            "suite": {"path": SUITE_PATH, "sha256": SUITE_SHA256, "content": SUITE_BYTES.decode("utf-8")},
            "limitations": LIMITATIONS}


# 计划、确认、执行准入三步分开；创建或确认不启动测试。
class SupplementalRepository:
    # 只定位本profile独立记录目录，复用环境绑定检查。
    def __init__(self, root, store):
        self.root, self.store = Path(root).resolve(), store
        self.base = self.root / "runtime/d20/supplemental" / IMPORT_ID
        self.environments = EnvironmentRepository(root, store)

    # 未适配import_id直接拒绝，不能静默复用另一项目的补充规则。
    def source(self, import_id):
        if import_id != IMPORT_ID:
            fail("SUPPLEMENTAL_SCOPE", "当前项目尚未适配有来源的补充规则，不能生成或执行本轮用例。")
        record, subject = self.environments._subject(import_id)
        return record, subject

    # 要求当前画像及环境绑定仍有效，保存两份修订原文件SHA，不只记录版本数字。
    def current(self, import_id):
        record, subject = self.source(import_id)
        blueprint = content(self.root, record)
        planning = PlanningRepository(self.root, self.store).get(import_id)
        environment = self.environments.get(import_id)
        if (not planning["current"] or not planning["binding_current"] or not environment["config"]
                or not environment["binding_current"] or environment["config"]["test_path"] != "tests"
                or planning["current"]["environment_revision"] != environment["configuration_revision"]):
            fail("SUPPLEMENTAL_BINDING", "请先保存当前环境和对应画像计划，再生成补充测试。")
        binding = {"import_id": import_id, "project_id": subject["id"], "project_version": subject["row_version"],
            "source_sha256": record["source_sha256"], "plan_revision": planning["current_revision"],
            "environment_revision": environment["configuration_revision"]}
        for name, directory in (("plan", "d17/planning"), ("environment", "d16/environments")):
            path = self.root / "runtime" / directory / import_id / f'revision-{binding[name + "_revision"]:06d}.json'
            binding[name + "_sha256"] = lp.digest(lp.ordinary(path).read_bytes())
        return binding, blueprint

    # 逐份核边车、工作区、封闭字段及蓝图相等，确认必须回到真实计划；旧记录只读。
    def records(self):
        record, _ = self.source(IMPORT_ID)
        blueprint = content(self.root, record)
        plans, confirmations = [], []
        try:
            paths = sorted(lp.ordinary(self.base).glob("*.json"))
            if len(paths) > 40:
                raise ValueError("RECORD_LIMIT")
            for path in paths:
                value = read_record(path)
                if (set(value) != {"workspace", "key_sha256", "request_sha256", "record"}
                        or value["workspace"] != self.store.workspace
                        or any(type(value[k]) is not str or not re.fullmatch(r"[0-9a-f]{64}", value[k]) for k in ("key_sha256", "request_sha256"))):
                    raise ValueError("RECORD_BINDING")
                item = value["record"]
                if not valid_seal(item) or path.stem != item["id"] or type(item["created_at"]) is not str:
                    raise ValueError("RECORD_SEAL")
                if PLAN_ID.fullmatch(path.stem):
                    if (set(item) != {"schema", "id", "created_at", "binding", "sha256", *blueprint.keys()}
                            or item["schema"] != "supplemental-plan/v1"
                            or any(lp.encoded(item[k]) != lp.encoded(v) for k, v in blueprint.items())):
                        raise ValueError("PLAN_RULE_DISAGREEMENT")
                    self.validate_binding(item["binding"], record)
                    plans.append(value)
                elif CONFIRMATION_ID.fullmatch(path.stem):
                    confirmations.append(value)
                else:
                    raise ValueError("RECORD_ID")
            by_id = {v["record"]["id"]: v["record"] for v in plans}
            if len(plans) > 20 or len(confirmations) > 20:
                raise ValueError("RECORD_LIMIT")
            for value in confirmations:
                item = value["record"]
                plan = by_id[item["plan_id"]]
                if (set(item) != {"schema", "id", "plan_id", "plan_sha256", "created_at", "case_ids", "notice", "sha256"}
                        or item["schema"] != "supplemental-confirmation/v1" or item["plan_sha256"] != plan["sha256"]
                        or item["case_ids"] != list(CASE_IDS) or item["notice"] != NOTICE):
                    raise ValueError("CONFIRMATION_BINDING")
        except (ValueError, KeyError, TypeError, OSError, AttributeError, StoreError):
            fail("SUPPLEMENTAL_RECORD_CHANGED", "补充计划或确认记录无法完整核验，请保留原件核查。")
        return plans, confirmations

    # 重读计划／环境修订原件并核SHA和项目字段，登记文本相同不能替代来源字节闭合。
    def validate_binding(self, binding, record):
        fields = {"import_id", "project_id", "project_version", "source_sha256", "plan_revision", "plan_sha256", "environment_revision", "environment_sha256"}
        if (type(binding) is not dict or set(binding) != fields or binding["import_id"] != IMPORT_ID
                or binding["project_id"] != record["project_id"] or binding["source_sha256"] != SOURCE_SHA
                or any(type(binding[k]) is not int or binding[k] < 1 for k in ("project_version", "plan_revision", "environment_revision"))):
            raise ValueError("PLAN_BINDING")
        for name, directory in (("plan", "d17/planning"), ("environment", "d16/environments")):
            path = self.root / "runtime" / directory / IMPORT_ID / f'revision-{binding[name + "_revision"]:06d}.json'
            value = read_record(path)
            if (lp.digest(lp.ordinary(path).read_bytes()) != binding[name + "_sha256"]
                    or any(value[k] != binding[k] for k in ("project_id", "project_version", "source_sha256", "import_id"))):
                raise ValueError("PLAN_OR_ENVIRONMENT_CHANGED")

    # 列表保留历史计划，当前环境不足单独展示blocked_reason，不删除或改写旧内容。
    def list(self, import_id):
        self.source(import_id)
        with lp.LOCK:
            plans, confirmations = self.records()
            try:
                binding, _ = self.current(import_id)
                ready, reason = True, None
            except StoreError as exc:
                binding, ready, reason = None, False, exc.message
            return {"items": [{"plan": v["record"], "confirmations": [c["record"] for c in confirmations if c["record"]["plan_id"] == v["record"]["id"]]}
                              for v in reversed(plans)], "current_binding": binding, "ready": ready, "blocked_reason": reason}

    # 规范ID精确取计划及其确认，深拷贝输出，不靠最近一条确认猜归属。
    def detail(self, plan_id):
        if type(plan_id) is not str or not PLAN_ID.fullmatch(plan_id):
            fail("SUPPLEMENTAL_ID", "补充计划标识无效。", 400)
        with lp.LOCK:
            plans, confirmations = self.records()
            plan = next((v["record"] for v in plans if v["record"]["id"] == plan_id), None)
            if plan is None:
                fail("SUPPLEMENTAL_NOT_FOUND", "没有这个补充计划。", 404)
            return {"plan": deepcopy(plan), "confirmations": [deepcopy(v["record"]) for v in confirmations if v["record"]["plan_id"] == plan_id]}

    # 记录包装工作区、请求和幂等键摘要，以新文件方式追加，不覆盖旧计划。
    def save(self, item, key_sha, request_sha):
        save_record(self.base / (item["id"] + ".json"), {"workspace": self.store.workspace,
            "key_sha256": key_sha, "request_sha256": request_sha, "record": item})

    # 客户端只提交当前绑定，不可注入自写套件；最多20份计划，达到上限保旧记录并拒绝。
    def create(self, payload, key):
        if type(payload) is not dict or set(payload) != FIELDS:
            fail("SUPPLEMENTAL_FIELDS", "请提交导入项目及当前版本；平台依据已适配规则生成用例。", 400)
        for field in ("expected_project_version", "expected_plan_revision", "expected_environment_revision"):
            if type(payload[field]) is not int or payload[field] < 1:
                fail("SUPPLEMENTAL_VERSION", "版本须为正整数。", 400)
        self.source(payload["import_id"])
        key_sha, request_sha = self.environments._key(key, "supplemental-plan", payload)
        with lp.LOCK:
            plans, confirmations = self.records()
            replay = self.environments._replay(plans + confirmations, key_sha, request_sha)
            if replay:
                return {"plan": replay["record"], "created": False}
            binding, blueprint = self.current(payload["import_id"])
            if any(payload["expected_" + k] != binding[k] for k in ("project_version", "source_sha256", "plan_revision", "environment_revision")):
                fail("SUPPLEMENTAL_STALE", "项目、原计划或环境已变化，请刷新后重新生成。")
            if len(plans) >= 20:
                fail("SUPPLEMENTAL_LIMIT", "补充计划达到20份上界，请保留原件并安排维护。")
            item = seal({"schema": "supplemental-plan/v1", "id": "sp-" + uuid.uuid4().hex,
                "created_at": lp.utc(), "binding": binding, **blueprint})
            self.save(item, key_sha, request_sha)
            return {"plan": item, "created": True}

    # 确认绑定计划SHA和当前项目／计划／环境，单独追加确认；不代表用例通过或执行授权已完整。
    def confirm(self, plan_id, payload, key):
        if type(payload) is not dict or set(payload) != {"expected_plan_sha256"}:
            fail("SUPPLEMENTAL_CONFIRM_FIELDS", "请确认当前补充计划的摘要。", 400)
        key_sha, request_sha = self.environments._key(key, "supplemental-confirm:" + plan_id, payload)
        with lp.LOCK:
            plan = self.detail(plan_id)["plan"]
            plans, confirmations = self.records()
            replay = self.environments._replay(plans + confirmations, key_sha, request_sha)
            if replay:
                return {"confirmation": replay["record"], "created": False}
            current, _ = self.current(IMPORT_ID)
            if payload["expected_plan_sha256"] != plan["sha256"] or current != plan["binding"]:
                fail("SUPPLEMENTAL_STALE", "计划或目标版本已变化，请生成新的补充计划。")
            if len(confirmations) >= 20:
                fail("SUPPLEMENTAL_LIMIT", "确认记录达到20份上界，请保留原件并安排维护。")
            item = seal({"schema": "supplemental-confirmation/v1", "id": "sc-" + uuid.uuid4().hex,
                "plan_id": plan_id, "plan_sha256": plan["sha256"], "case_ids": list(CASE_IDS), "created_at": lp.utc(), "notice": NOTICE})
            self.save(item, key_sha, request_sha)
            return {"confirmation": item, "created": True}

    # 执行入口再核精确确认ID、当前绑定及套件SHA；这里只返回准入材料，不亲自执行。
    def admitted(self, plan_id, expected_sha, confirmation_id, binding):
        detail = self.detail(plan_id)
        plan = detail["plan"]
        confirmed = next((v for v in detail["confirmations"] if v["id"] == confirmation_id), None)
        current, _ = self.current(IMPORT_ID)
        if (plan["sha256"] != expected_sha or confirmed is None
                or current != plan["binding"] or type(binding) is not dict
                or any(binding.get(k) != v for k, v in plan["binding"].items())):
            fail("SUPPLEMENTAL_CONFIRMATION_REQUIRED", "需要匹配当前项目、计划和环境的补充方案及确认，未启动测试。")
        return plan, confirmed, {"plan_id": plan_id, "plan_sha256": plan["sha256"],
            "confirmation_id": confirmed["id"], "confirmation_sha256": confirmed["sha256"],
            "suite_sha256": SUITE_SHA256, "case_ids": list(CASE_IDS)}


# 仅提供列表、生成、详情与显式确认；返回201与200区分新建和幂等重放。
def supplemental_routes(handler, path, query, key):
    base = "/api/supplemental-tests"
    if path != base and not path.startswith(base + "/"):
        return False
    repo = SupplementalRepository(handler.server.root, handler.server.store)
    if path == base and handler.command == "GET":
        if set(query) != {"import_id"} or len(query["import_id"]) != 1:
            fail("SUPPLEMENTAL_QUERY", "请选择一个导入项目。", 400)
        handler.send_json(200, repo.list(query["import_id"][0]))
        return True
    if query:
        fail("SUPPLEMENTAL_QUERY", "该操作不接受额外查询参数。", 400)
    if path == base and handler.command == "POST":
        value = repo.create(handler.read_body(maximum=8192), key)
        handler.send_json(201 if value["created"] else 200, value)
        return True
    parts = path.removeprefix(base + "/").split("/")
    if len(parts) == 1 and handler.command == "GET":
        handler.send_json(200, repo.detail(parts[0]))
        return True
    if len(parts) == 2 and parts[1] == "confirm" and handler.command == "POST":
        value = repo.confirm(parts[0], handler.read_body(maximum=4096), key)
        handler.send_json(201 if value["created"] else 200, value)
        return True
    fail("SUPPLEMENTAL_ROUTE", "补充测试接口不存在。", 404)
