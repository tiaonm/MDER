# 导入项目的环境声明与只读条件账本：配置成功、镜像存在和项目真正可执行分别登记。
"""Versioned environment declarations and bounded, read-only condition checks.

Imported code is never loaded. Existing image contents and old target results
do not establish compatibility or execution readiness for an imported snapshot.
"""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import re
import uuid

from . import local_projects as lp
from .project_tests import IMAGE, frozen_inputs, probe_image
from .store import StoreError


PROFILE_ID = "prepared-python-pytest/v1"
PROFILE = {"id": PROFILE_ID, "name": "已准备的 Python / pytest 环境",
    "description": "使用本机已准备镜像核对条件；项目依赖与执行接线需分别验证。",
    "image_id": IMAGE, "test_method": "pytest",
    "limits": {"cpu": 1, "memory_mib": 512, "pids": 64, "network": "none", "read_only": True}}
EXECUTION_REASON = "本页保存环境配置与当时的条件核对；实际运行资格和结果请查看导入项目测试入口，执行前仍须核对本次依赖与隔离。"
CONFIG_SCHEMA = "d16-project-environment/v1"
CHECK_SCHEMA = "d16-environment-check/v1"
REVISION_NAME = re.compile(r"^revision-([0-9]{6})\.json$")
CHECK_NAME = re.compile(r"^check-[0-9a-f]{32}\.json$")
CONFIG_FIELDS = {"expected_source_sha256", "expected_project_version", "expected_revision",
                 "profile_id", "test_path", "timeout_seconds"}


# 统一产品错误码，保留输入错误与版本／原件冲突的不同HTTP语义。
def fail(code, message, status=400):
    raise StoreError(code, message, status)


# 正文与SHA边车分别以新文件写入，不覆盖历史；两文件不是原子对，半写会在回读时被拒绝。
def save_record(path, value):
    raw = lp.encoded(value)
    lp.save_new(path, raw)
    lp.save_new(Path(str(path) + ".sha256"), (lp.digest(raw) + "  " + path.name + "\n").encode("ascii"))


# 先核普通文件及边车的完整摘要／文件名，再解析正文；摘要一致不跳过后续语义验证。
def read_record(path):
    sidecar = lp.ordinary(Path(str(path) + ".sha256"))
    raw = lp.ordinary(path).read_bytes()
    if sidecar.read_text(encoding="ascii").strip() != lp.digest(raw) + "  " + path.name:
        raise ValueError("record digest")
    return lp.read_json(path)


# 只投影客户需要的配置字段，不暴露幂等键摘要、请求摘要及内部路径。
def public_config(value):
    if value is None:
        return None
    return {key: deepcopy(value[key]) for key in ("revision", "created_at", "project_id", "import_id",
        "project_version", "source_sha256", "profile_id", "image_id", "test_path", "timeout_seconds", "limits")}


# 核对结果保留当时的时间、配置绑定和未执行声明，不把它升级为当前就绪保证。
def public_check(value):
    if value is None:
        return None
    return {key: deepcopy(value[key]) for key in ("id", "checked_at", "configuration_revision",
        "configuration_sha256", "status", "checks", "source_execution", "execution_ready")}


# 配置是连续版本链，核对记录独立追加；实际执行由另外的导入测试入口负责。
class EnvironmentRepository:
    # 本仓库记录固定在runtime/d16，导入资料的校验复用LocalProjectRepository。
    def __init__(self, root, store):
        self.root, self.store = Path(root).resolve(), store
        self.base = self.root / "runtime/d16/environments"
        self.imports = lp.LocalProjectRepository(root, store)

    # 先验证导入标识，再核当前工作区及项目登记的source-sha256绑定。
    def _subject(self, import_id):
        self.imports._folder(import_id)  # Validate before any filesystem use.
        record = next((item for item in self.imports.items() if item["id"] == import_id), None)
        if record is None:
            fail("ENVIRONMENT_PROJECT_NOT_FOUND", "未找到当前工作区的导入项目。", 404)
        subject = next((item for item in self.store.subjects() if item["id"] == record["project_id"]), None)
        if not subject or subject["revision"] != "source-sha256:" + record["source_sha256"]:
            fail("ENVIRONMENT_PROJECT_CHANGED", "项目登记与导入版本不一致，请重新核对。", 409)
        return record, subject

    # 路径使用经导入仓库验证的标识，并拒绝非普通目录。
    def _folder(self, import_id):
        self.imports._folder(import_id)
        return lp.ordinary(self.base / import_id)

    # 逐版核字段类型、前驱摘要、连续序号、源码、profile及测试目录，不能只核SHA边车。
    # 七项条件与后三项blocked在此契约中固定；它是环境页的历史核对，不代表后来执行入口不存在。
    def _records(self, import_id, record):
        folder = self._folder(import_id)
        configs, checks = [], []
        try:
            previous = None
            for path in sorted(folder.glob("revision-*.json")):
                if not REVISION_NAME.fullmatch(path.name):
                    raise ValueError("revision name")
                value = read_record(path)
                expected_fields = {"schema", "revision", "previous_sha256", "workspace", "import_id", "project_id",
                    "project_version", "source_sha256", "created_at", "profile_id", "image_id", "test_path",
                    "timeout_seconds", "limits", "key_sha256", "request_sha256"}
                if (set(value) != expected_fields or type(value["revision"]) is not int
                        or type(value["project_version"]) is not int or value["project_version"] < 1
                        or value["project_id"] != record["project_id"] or value["source_sha256"] != record["source_sha256"]
                        or value["profile_id"] != PROFILE_ID or value["image_id"] != IMAGE
                        or lp.encoded(value["limits"]) != lp.encoded(PROFILE["limits"])
                        or type(value["timeout_seconds"]) is not int or not 10 <= value["timeout_seconds"] <= 300
                        or type(value["created_at"]) is not str
                        or not all(type(value[field]) is str and re.fullmatch(r"[0-9a-f]{64}", value[field])
                                   for field in ("key_sha256", "request_sha256"))):
                    raise ValueError("config fields")
                test_path = lp.safe_path(value["test_path"])
                if lp.excluded(test_path) or not any(item["path"].startswith(test_path + "/")
                        and item["path"].endswith(".py") for item in record["files"]):
                    raise ValueError("config path")
                if (value["schema"] != CONFIG_SCHEMA or value["revision"] != len(configs) + 1
                        or path.name != f'revision-{value["revision"]:06d}.json'
                        or value["previous_sha256"] != previous or value["workspace"] != self.store.workspace
                        or value["import_id"] != import_id):
                    raise ValueError("config binding")
                configs.append(value)
                previous = lp.digest(lp.encoded(value))
            by_revision = {value["revision"]: value for value in configs}
            for path in sorted(folder.glob("check-*.json")):
                if not CHECK_NAME.fullmatch(path.name):
                    raise ValueError("check name")
                value = read_record(path)
                expected_fields = {"schema", "id", "workspace", "import_id", "configuration_revision",
                    "configuration_sha256", "checked_at", "status", "checks", "source_execution",
                    "execution_ready", "key_sha256", "request_sha256"}
                if (set(value) != expected_fields or type(value["configuration_revision"]) is not int
                        or value["source_execution"] is not False or value["execution_ready"] is not False
                        or value["status"] != "blocked" or type(value["checks"]) is not list
                        or [item.get("id") for item in value["checks"]] != ["source", "configuration", "frozen_material", "image", "dependencies", "isolation", "adapter"]
                        or any(set(item) != {"id", "label", "status", "reason"}
                               or item["status"] not in {"passed", "blocked"}
                               or not all(type(item[field]) is str for field in ("id", "label", "status", "reason"))
                               for item in value["checks"])
                        or any(value["checks"][index]["status"] != "blocked" for index in (4, 5, 6))):
                    raise ValueError("check fields")
                config = by_revision[value["configuration_revision"]]
                if (value["schema"] != CHECK_SCHEMA or value["workspace"] != self.store.workspace
                        or value["import_id"] != import_id or path.stem != value["id"]
                        or value["configuration_sha256"] != lp.digest(lp.encoded(config))):
                    raise ValueError("check binding")
                checks.append(value)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, StoreError):
            fail("ENVIRONMENT_RECORD_CHANGED", "环境配置或核对记录无法完整校验，请保留原件核查。", 409)
        if len(configs) > 100 or len(checks) > 200:
            fail("ENVIRONMENT_HISTORY_LIMIT", "环境记录已达本轮上界，请保留原件并安排维护。", 409)
        return configs, checks

    # 只保存幂等键摘要，动作与请求内容共同指纹化；原键不进入公开配置。
    def _key(self, key, action, payload):
        if (type(key) is not str or not 8 <= len(key) <= 128
                or not all(c.isascii() and (c.isalnum() or c in "-_.:") for c in key)):
            fail("IDEMPOTENCY_REQUIRED", "环境操作需要有效的Idempotency-Key。")
        return lp.digest(key.encode("ascii")), lp.digest(lp.encoded([action, payload]))

    # 同键同内容返回原记录，同键异内容409；重放不重新核镜像也不伪造新的核对时间。
    def _replay(self, values, key_sha, request_sha):
        for value in values:
            if value["key_sha256"] == key_sha:
                if value["request_sha256"] != request_sha:
                    fail("IDEMPOTENCY_CONFLICT", "同一请求标识已有不同内容，未覆盖原记录。", 409)
                return value
        return None

    # 仅投影配置及匹配当前配置版本的最新核对；登记行版本变化时要求重新确认。
    def get(self, import_id):
        with lp.LOCK:
            record, subject = self._subject(import_id)
            configs, checks = self._records(import_id, record)
            config = configs[-1] if configs else None
            compatible = [value for value in checks if config and value["configuration_revision"] == config["revision"]]
            latest = max(compatible, key=lambda value: value["checked_at"], default=None)
            binding_current = bool(config and config["source_sha256"] == record["source_sha256"]
                                   and config["project_version"] == subject["row_version"])
            return {"configuration_revision": config["revision"] if config else 0,
                "project_version": subject["row_version"], "source_sha256": record["source_sha256"],
                "config": public_config(config), "latest_check": public_check(latest),
                "configuration_history": [public_config(value) for value in configs],
                "binding_current": binding_current,
                "environment_status": "not_configured" if not config else "configured" if binding_current else "needs_review",
                "execution_ready": False, "execution_reason": EXECUTION_REASON,
                "check_statement": "核对记录仅代表所示时间的观察；执行前须重新核对当前条件。"}

    # 持本地导入锁核源码、项目行版本与环境版本三重CAS，再追加配置；不安装依赖或运行源码。
    def configure(self, import_id, payload, key):
        if type(payload) is not dict or set(payload) != CONFIG_FIELDS:
            fail("ENVIRONMENT_FIELDS", "请仅提交项目版本、环境、相对测试目录和执行时限。")
        for field, minimum in (("expected_revision", 0), ("expected_project_version", 1), ("timeout_seconds", 10)):
            if type(payload[field]) is not int or payload[field] < minimum:
                fail("ENVIRONMENT_FIELD_TYPE", "配置版本、项目版本和执行时限须为有效整数。")
        if payload["timeout_seconds"] > 300 or payload["expected_revision"] > 100:
            fail("ENVIRONMENT_LIMIT", "执行时限仅支持10至300秒，配置修订不超过100版。")
        if payload["profile_id"] != PROFILE_ID:
            fail("ENVIRONMENT_PROFILE", "请选择本轮已登记的运行环境。")
        path = lp.safe_path(payload["test_path"])
        if lp.excluded(path):
            fail("ENVIRONMENT_TEST_PATH", "测试目录必须位于已导入的项目文件中。")
        key_sha, request_sha = self._key(key, "configure:" + import_id, payload)
        with lp.LOCK:
            record, subject = self._subject(import_id)
            configs, checks = self._records(import_id, record)
            replay = self._replay([*configs, *checks], key_sha, request_sha)
            if replay:
                return public_config(replay)
            current = configs[-1]["revision"] if configs else 0
            if (payload["expected_revision"] != current
                    or payload["expected_project_version"] != subject["row_version"]
                    or payload["expected_source_sha256"] != record["source_sha256"]):
                fail("ENVIRONMENT_VERSION_CONFLICT", "项目或环境配置已变化，请刷新后重新保存。", 409)
            if current >= 100:
                fail("ENVIRONMENT_HISTORY_LIMIT", "环境配置已达100版上界。", 409)
            if record["test_configuration"]["method"] != "pytest":
                fail("ENVIRONMENT_METHOD", "本轮环境仅支持已识别pytest的项目，其他方法仍待适配。", 409)
            if not any(item["path"].startswith(path + "/") and item["path"].endswith(".py") for item in record["files"]):
                fail("ENVIRONMENT_TEST_PATH", "所填测试目录中没有已导入的Python文件。", 409)
            value = {"schema": CONFIG_SCHEMA, "workspace": self.store.workspace,
                "import_id": import_id, "project_id": record["project_id"],
                "project_version": subject["row_version"], "source_sha256": record["source_sha256"],
                "revision": current + 1, "created_at": lp.utc(), "profile_id": PROFILE_ID,
                "image_id": IMAGE, "test_path": path, "timeout_seconds": payload["timeout_seconds"],
                "limits": deepcopy(PROFILE["limits"]), "key_sha256": key_sha, "request_sha256": request_sha,
                "previous_sha256": lp.digest(lp.encoded(configs[-1])) if configs else None}
            save_record(self._folder(import_id) / f'revision-{current + 1:06d}.json', value)
            return public_config(value)

    # 显式核对可查询固定镜像，但不会自动构建／下载；依赖、实际隔离和接线仍保留blocked。
    # 核对旧配置只重放旧回执，不能把旧结果自动用于新配置。
    def check(self, import_id, payload, key):
        if (type(payload) is not dict or set(payload) != {"expected_revision"}
                or type(payload["expected_revision"]) is not int or not 1 <= payload["expected_revision"] <= 100):
            fail("ENVIRONMENT_CHECK_FIELDS", "请指定已保存的环境配置版本。")
        key_sha, request_sha = self._key(key, "check:" + import_id, payload)
        with lp.LOCK:
            record, subject = self._subject(import_id)
            configs, prior_checks = self._records(import_id, record)
            replay = self._replay([*configs, *prior_checks], key_sha, request_sha)
            if replay:
                return public_check(replay)
            if (not configs or configs[-1]["revision"] != payload["expected_revision"]
                    or configs[-1]["source_sha256"] != record["source_sha256"]
                    or configs[-1]["project_version"] != subject["row_version"]):
                fail("ENVIRONMENT_VERSION_CONFLICT", "项目或配置版本已变化，请重新保存并核对。", 409)
            if len(prior_checks) >= 200:
                fail("ENVIRONMENT_HISTORY_LIMIT", "本项目环境核对已达200份上界。", 409)
            config = configs[-1]
            checks = [{"id": "source", "label": "导入原件与项目版本", "status": "passed",
                       "reason": "已核本工作区登记、完整文件集合及原字节摘要。"},
                      {"id": "configuration", "label": "环境配置", "status": "passed",
                       "reason": "已绑定本次源码、测试目录、具名环境及资源上界。"}]
            frozen_ok, image_ok = False, False
            try:
                frozen_inputs(self.root)
                frozen_ok = True
                checks.append({"id": "frozen_material", "label": "已准备环境的来源材料", "status": "passed",
                    "reason": "已核原准备记录和完整冻结文件；未将旧项目结果继承到本项目。"})
            except Exception:
                checks.append({"id": "frozen_material", "label": "已准备环境的来源材料", "status": "blocked",
                    "reason": "准备记录或冻结资料不可核；未启动项目。"})
            if frozen_ok:
                try:
                    probe_image(self.root)
                    image_ok = True
                except Exception:
                    pass
            checks.append({"id": "image", "label": "本机候选镜像", "status": "passed" if image_ok else "blocked",
                "reason": "已通过只读查询核对固定镜像ID。" if image_ok else "固定镜像或管理服务尚不可用；不会自动构建、下载或安装。"})
            for identifier, label, reason in (
                ("dependencies", "项目依赖兼容", "尚未核验本次项目声明与镜像依赖是否匹配。"),
                ("isolation", "本次运行的隔离条件", "尚未创建本次执行资源；只读根、无网络及资源限制须在运行时核验。"),
                ("adapter", "本次源码执行接线", "当前只完成环境配置；导入源码的测试执行入口将在后续步骤接通。")):
                checks.append({"id": identifier, "label": label, "status": "blocked", "reason": reason})
            value = {"schema": CHECK_SCHEMA, "id": "check-" + uuid.uuid4().hex,
                "workspace": self.store.workspace, "import_id": import_id,
                "configuration_revision": config["revision"], "configuration_sha256": lp.digest(lp.encoded(config)),
                "checked_at": lp.utc(), "status": "blocked", "checks": checks,
                "source_execution": False, "execution_ready": False,
                "key_sha256": key_sha, "request_sha256": request_sha}
            save_record(self._folder(import_id) / (value["id"] + ".json"), value)
            return public_check(value)


# GET只读目录或配置；POST才保存／核对，并与服务停止准入锁协调。
def project_environment_routes(handler, path, query):
    base = "/api/project-environments"
    if path != base and not path.startswith(base + "/"):
        return False
    if query:
        fail("ENVIRONMENT_QUERY", "环境接口不接受额外查询参数。")
    if path == base + "/catalog" and handler.command == "GET":
        handler.send_json(200, {"items": [deepcopy(PROFILE)]})
        return True
    parts = path.removeprefix(base + "/").split("/")
    if len(parts) not in (1, 2) or len(parts) == 2 and parts[1] != "check":
        fail("ENVIRONMENT_ROUTE", "环境配置接口不存在。", 404)
    repository = EnvironmentRepository(handler.server.root, handler.server.store)
    if len(parts) == 1 and handler.command == "GET":
        handler.send_json(200, repository.get(parts[0]))
        return True
    if handler.command == "POST":
        payload = handler.read_body(maximum=65536)
        with handler.server.execution_admission_lock:
            if handler.server.stopping:
                fail("STOPPING", "控制台正在停止，请稍后配置环境。", 503)
            operation = repository.configure if len(parts) == 1 else repository.check
            value = operation(parts[0], payload, handler.headers.get("Idempotency-Key"))
        handler.send_json(200, value)
        return True
    fail("ENVIRONMENT_ROUTE", "环境配置接口不存在。", 404)
