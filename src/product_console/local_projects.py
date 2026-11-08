# 浏览器提交的相对文件与字节构成本地项目快照；不能把客户端路径当宿主文件授权。
# 这里只识别已有配置和登记资料，不导入目标源码、不安装包、不启动测试或外发。
"""Bounded browser-selected project snapshots and read-only test discovery.

The client supplies relative files, never a host path. No imported source is
loaded as code, installed, launched, or sent to a remote service.
"""
from __future__ import annotations

import base64
import binascii
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import threading
import tomllib
import unicodedata
import uuid

from .store import StoreError, subject_fields


PROFILE = "d15-local-project-import/v1"
SCHEMA = "d15-local-project-snapshot/v1"
LIMITS = {"files": 1000, "file_bytes": 1024 * 1024,
          "total_bytes": 10 * 1024 * 1024, "body_bytes": 16 * 1024 * 1024}
POLICY = {"schema": "d15-local-project-policy/v1", "limits": LIMITS,
    "excluded_directories": sorted({".git", ".hg", ".svn", "node_modules", "env", "venv", ".venv",
        "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox", ".nox", ".next",
        ".nuxt", "dist", "build", "coverage", ".coverage", "htmlcov", ".cache", ".ssh", ".aws", ".azure", ".config", ".env", ".secrets"}),
    "excluded_names": sorted({".env", ".npmrc", ".pypirc", ".netrc", ".git-credentials", "credentials",
        "credentials.json", "id_rsa", "id_ed25519", "id_dsa", "id_ecdsa", "authorized_keys", "known_hosts",
        ".envrc", "secrets", "secrets.json", "service-account.json", "service_account.json",
        ".ds_store", "thumbs.db", "desktop.ini"}),
    "excluded_suffixes": [".pem", ".key", ".pfx", ".p12", ".keystore", ".kdbx", ".crt", ".der"],
    "excluded_prefixes": [".env."], "source_execution": False, "remote_transmission": False}
IMPORT_ID = re.compile(r"^local-[0-9a-f]{32}$")
DEVICE = re.compile(r"^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)", re.I)
LOCK = threading.RLock()


# 新快照和失败记录使用明确UTC时间，不把文件修改时间猜作导入发生时间。
def utc():
    return datetime.now(timezone.utc).isoformat()


# 稳定排序且拒绝NaN，尾部换行也属于本模块的摘要字节，不能和其他canonical函数随意混用。
def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


# 对真实字节求SHA256，文件、清单与请求的摘要分别由调用方绑定。
def digest(raw):
    return hashlib.sha256(raw).hexdigest()


# 借StoreError把导入错误送往统一HTTP映射，不把错误当空快照继续。
def fail(code, message, status=400):
    raise StoreError(code, message, status)


# 逐级lstat拒绝符号链接和Windows重解析点，连尚未创建目标的父目录也核；不跟随链接读写。
def ordinary(path):
    path = Path(path).absolute()
    for part in [*reversed(path.parents), path]:
        try:
            metadata = part.lstat()
        except FileNotFoundError:
            continue
        if part.is_symlink() or getattr(metadata, "st_file_attributes", 0) & 0x400:
            fail("LOCAL_PROJECT_LINK_DENIED", "项目导入目录不接受链接或重解析路径。", 409)
    return path


# 路径核验后独占创建并flush/fsync，原文件存在就失败；用于不可覆盖的快照和证据原件。
def save_new(path, raw):
    ordinary(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as output:
        output.write(raw if isinstance(raw, bytes) else encoded(raw))
        output.flush()
        os.fsync(output.fileno())


# 核普通路径后读取JSON，拒绝重复键及NaN等非有限值，不执行文件内容。
def read_json(path):
    # 逐对保留重复字段检测机会，避免JSON后值覆盖改变旧原件含义。
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise ValueError("duplicate")
            value[key] = item
        return value
    ordinary(path)
    return json.loads(path.read_bytes(), object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite")))


# 要求规范项目相对路径；拒绝盘符、回退、NFC差异、设备名和Windows歧义文件名。
def safe_path(value):
    if not isinstance(value, str) or not value or len(value) > 240 or "\\" in value:
        fail("LOCAL_PROJECT_PATH", "文件必须使用有效的项目相对路径。")
    if value.startswith("/") or any(ord(char) < 32 or ord(char) == 127 for char in value):
        fail("LOCAL_PROJECT_PATH", "文件必须使用有效的项目相对路径。")
    parts = value.split("/")
    for part in parts:
        if (not part or part in {".", ".."} or part != unicodedata.normalize("NFC", part)
                or len(part) > 100 or part.endswith((".", " ")) or any(c in '<>:"|?*' for c in part)
                or DEVICE.match(part)):
            fail("LOCAL_PROJECT_PATH", "文件名包含不支持的路径片段。")
    return value


# 按大小写折叠的路径分段、文件名/前缀/后缀排除依赖、缓存和秘密材料。
def excluded(path):
    parts = path.casefold().split("/")
    name = parts[-1]
    return (any(part in POLICY["excluded_directories"] for part in parts)
            or name in POLICY["excluded_names"]
            or any(name.startswith(prefix) for prefix in POLICY["excluded_prefixes"])
            or any(name.endswith(suffix) for suffix in POLICY["excluded_suffixes"]))


# 闭合接收名称和文件清单，验证规范base64、单件/总量及大小写冲突；不静默丢弃违规成员。
# 全体路径还核文件/目录前缀碰撞，返回排序后的原始字节映射供稳定清单和摘要使用。
def validate(payload):
    if type(payload) is not dict or set(payload) != {"name", "files"}:
        fail("LOCAL_PROJECT_FIELDS", "请选择项目文件夹，并仅提交名称及相对文件清单。")
    name = payload["name"]
    if (type(name) is not str or not name.strip() or len(name) > 160
            or any(c in name for c in '/\\:') or any(ord(c) < 32 or ord(c) == 127 for c in name)):
        fail("LOCAL_PROJECT_NAME", "请使用有效的项目名称。")
    name = name.strip()
    files = payload["files"]
    if type(files) is not list or not 1 <= len(files) <= LIMITS["files"]:
        fail("LOCAL_PROJECT_FILE_LIMIT", "请选择1至1000个有效项目文件。", 413)
    seen, contents, total = set(), {}, 0
    for item in files:
        if type(item) is not dict or set(item) != {"path", "content_base64"}:
            fail("LOCAL_PROJECT_FILE_FIELDS", "每个文件只接受相对路径与原始字节。")
        path = safe_path(item["path"])
        folded = path.casefold()
        if folded in seen:
            fail("LOCAL_PROJECT_DUPLICATE_PATH", "项目含重复或大小写冲突的文件路径。")
        seen.add(folded)
        if excluded(path):
            fail("LOCAL_PROJECT_EXCLUDED_FILE", "所选文件包含需排除的依赖、缓存或凭据文件，请重新选择。", 409)
        value = item["content_base64"]
        if type(value) is not str or len(value) > 4 * ((LIMITS["file_bytes"] + 2) // 3):
            fail("LOCAL_PROJECT_FILE_SIZE", "单个项目文件不能超过1MiB。", 413)
        try:
            raw = base64.b64decode(value, validate=True)
        except (ValueError, binascii.Error):
            fail("LOCAL_PROJECT_FILE_ENCODING", "文件字节编码无效。")
        if base64.b64encode(raw).decode("ascii") != value:
            fail("LOCAL_PROJECT_FILE_ENCODING", "文件字节编码不是规范base64。")
        total += len(raw)
        if len(raw) > LIMITS["file_bytes"]:
            fail("LOCAL_PROJECT_FILE_SIZE", "单个项目文件不能超过1MiB。", 413)
        if total > LIMITS["total_bytes"]:
            fail("LOCAL_PROJECT_TOTAL_SIZE", "项目最多10MiB，单文件最多1MiB。", 413)
        contents[path] = raw
    # A file cannot also be the parent directory of another file.
    for path in seen:
        if any("/".join(path.split("/")[:index]) in seen for index in range(1, len(path.split("/")))):
            fail("LOCAL_PROJECT_PATH_COLLISION", "项目文件与目录路径冲突。")
    return name, dict(sorted(contents.items())), total


# 只从文件扩展名和TOML/JSON配置提取技术栈及已有测试线索；不执行setup.py或包脚本。
# 识别pytest/test script仍返回needs_environment，不把发现配置记作已可运行或业务覆盖。
def discover(contents):
    """Parse data only. No source imports, package hooks or command evaluation."""
    technologies, methods, warnings = [], [], []
    names = set(contents)
    if any(name.endswith(".py") for name in names) or names & {"pyproject.toml", "requirements.txt", "setup.py", "setup.cfg"}:
        technologies.append("Python")
        if any(Path(name).name.startswith("test_") and name.endswith(".py") or Path(name).name.endswith("_test.py") for name in names):
            methods.append("pytest")
        if "pytest.ini" in names or "tox.ini" in names:
            methods.append("pytest")
        if "pyproject.toml" in names:
            try:
                config = tomllib.loads(contents["pyproject.toml"].decode("utf-8"))
                if "pytest" in config.get("tool", {}):
                    methods.append("pytest")
            except (UnicodeError, tomllib.TOMLDecodeError, TypeError, AttributeError):
                warnings.append("pyproject.toml无法解析；没有据此推断测试配置。")
    if "package.json" in names or any(Path(name).suffix in {".js", ".jsx", ".ts", ".tsx"} for name in names):
        technologies.append("JavaScript / TypeScript")
        if "package.json" in names:
            try:
                config = json.loads(contents["package.json"])
                scripts = config.get("scripts", {})
                if type(scripts) is dict and isinstance(scripts.get("test"), str) and scripts["test"].strip():
                    methods.append("package-test-script")
            except (ValueError, UnicodeError, TypeError, AttributeError):
                warnings.append("package.json无法解析；没有据此推断测试配置。")
    if "go.mod" in names or any(name.endswith(".go") for name in names):
        technologies.append("Go")
        if any(name.endswith("_test.go") for name in names):
            methods.append("go-test")
    if "Cargo.toml" in names or any(name.endswith(".rs") for name in names):
        technologies.append("Rust")
    if "pom.xml" in names or any(name.endswith(".java") for name in names):
        technologies.append("Java")
    methods = list(dict.fromkeys(methods))
    configuration = {"status": "needs_environment" if methods else "not_detected",
        "method": methods[0] if methods else None,
        "reason": ("已识别项目测试配置；尚未配置该项目的隔离依赖环境与执行适配，当前不会启动测试。" if methods else
                   "尚未识别可执行测试配置，请补充测试配置后接入隔离环境。")}
    return technologies, configuration, warnings


# 以Store工作区登记快照，文件原件先耐久保存，数据库资料注册随后完成；失败可留未登记快照。
class LocalProjectRepository:
    # 固定本根导入区，不接受请求传入任意宿主快照目录。
    def __init__(self, root, store):
        self.root, self.store = Path(root).resolve(), store
        self.base = self.root / "runtime/d15/imports"

    # 导入标识必须匹配local-UUID闭合格式，再核完整路径无重解析。
    def _folder(self, item_id):
        if not IMPORT_ID.fullmatch(item_id):
            fail("LOCAL_PROJECT_ID", "项目导入标识无效。")
        return ordinary(self.base / item_id)

    # 清单计数/总字节/摘要及实际source成员集合全部互认；多文件、少文件、换字节都拒绝。
    def _verify(self, folder, record):
        if (record["file_count"] != len(record["files"])
                or record["total_bytes"] != sum(entry["bytes"] for entry in record["files"])
                or record["source_sha256"] != digest(encoded(record["files"]))):
            fail("LOCAL_PROJECT_RECORD_CHANGED", "本地项目文件清单摘要不一致，未启动测试。", 409)
        expected = {entry["path"]: entry for entry in record["files"]}
        if len(expected) != len(record["files"]):
            fail("LOCAL_PROJECT_RECORD_CHANGED", "本地项目文件清单重复，未启动测试。", 409)
        source = folder / "source"
        actual = set()
        for parent, directories, filenames in os.walk(source, followlinks=False):
            for name in directories:
                ordinary(Path(parent) / name)
            for name in filenames:
                path = ordinary(Path(parent) / name)
                relative = path.relative_to(source).as_posix()
                actual.add(relative)
                entry = expected.get(relative)
                if (not entry or not path.is_file() or path.stat().st_size != entry["bytes"]
                        or digest(path.read_bytes()) != entry["sha256"]):
                    fail("LOCAL_PROJECT_SOURCE_CHANGED", "已导入的项目文件摘要不一致，原件保留且未启动测试。", 409)
        if actual != set(expected):
            fail("LOCAL_PROJECT_SOURCE_CHANGED", "已导入的项目文件集合不一致，原件保留且未启动测试。", 409)

    # 仅回看当前工作区本profile的登记，交叉核subject/intent/record和实际源字节；GET不重新导入。
    def items(self):
        values = []
        with LOCK:
            for subject in self.store.subjects():
                if subject["profile"] != PROFILE or not subject["target"].startswith("local-import:"):
                    continue
                item_id = subject["target"].removeprefix("local-import:")
                folder = self._folder(item_id)
                try:
                    record = read_json(folder / "record.json")
                    intent = read_json(folder / "intent.json")
                    if (record["id"] != item_id or record["project_id"] != subject["id"]
                            or subject["identity_ref"] != item_id
                            or subject["revision"] != "source-sha256:" + record["source_sha256"]
                            or intent["workspace"] != self.store.workspace
                            or intent["record_sha256"] != digest(encoded(record))):
                        raise ValueError("binding")
                    self._verify(folder, record)
                    values.append(record)
                except (OSError, ValueError, KeyError, TypeError):
                    fail("LOCAL_PROJECT_RECORD_CHANGED", "本地项目导入记录无法完整校验，请保留原件核查。", 409)
        return sorted(values, key=lambda value: value["created_at"], reverse=True)

    # 幂等键决定稳定导入/项目ID，原始内容决定请求指纹；同键不同内容不得覆盖。
    # 文件先落盘并复核，再由Store.command单事务注册；失败原件明确不证明数据库一定未提交。
    def create(self, payload, key):
        if not isinstance(key, str) or not 8 <= len(key) <= 128 or not all(c.isascii() and (c.isalnum() or c in "-_.:") for c in key):
            fail("IDEMPOTENCY_REQUIRED", "导入项目需要有效的Idempotency-Key。")
        name, contents, total = validate(payload)
        entries = [{"path": path, "bytes": len(raw), "sha256": digest(raw)} for path, raw in contents.items()]
        source_sha = digest(encoded(entries))
        request = {"name": name, "source_sha256": source_sha, "files": entries}
        request_sha = digest(encoded(request))
        item_id = "local-" + uuid.uuid5(uuid.NAMESPACE_URL, self.store.workspace + ":local-import:" + key).hex
        project_id = str(uuid.uuid5(uuid.NAMESPACE_URL, self.store.workspace + ":local-project:" + key))
        folder = self._folder(item_id)
        technologies, configuration, warnings = discover(contents)

        # 重放时复核原intent/record与全部文件，不写第二份；首次创建先封存原字节再注册subject。
        def operation(db):
            # Files are durable before the one DB transaction registers the
            # project. A DB failure leaves an explicit unregistered snapshot;
            # retrying the same key resumes that same immutable snapshot.
            if folder.exists():
                intent = read_json(folder / "intent.json")
                if intent["request_sha256"] != request_sha or intent["workspace"] != self.store.workspace:
                    fail("IDEMPOTENCY_CONFLICT", "同一导入标识已有不同内容，未覆盖原项目文件。", 409)
                record = read_json(folder / "record.json")
                if digest(encoded(record)) != intent["record_sha256"]:
                    fail("LOCAL_PROJECT_RECORD_CHANGED", "原导入记录摘要不一致，未覆盖原件。", 409)
                self._verify(folder, record)
            else:
                record = {"schema": SCHEMA, "id": item_id, "project_id": project_id, "name": name,
                    "created_at": utc(), "file_count": len(entries), "total_bytes": total,
                    "source_sha256": source_sha, "technologies": technologies, "files": entries,
                    "test_configuration": configuration, "configuration_warnings": warnings,
                    "source_execution": False, "security_executed": False}
                folder.mkdir(parents=True, exist_ok=False)
                save_new(folder / "intent.json", {"schema": "d15-import-intent/v1", "workspace": self.store.workspace,
                    "request_sha256": request_sha, "record_sha256": digest(encoded(record)), "created_at": record["created_at"]})
                for path, raw in contents.items():
                    save_new(folder / "source" / path, raw)
                save_new(folder / "record.json", record)
                self._verify(folder, record)
            fields = subject_fields({"kind": "project", "name": name, "revision": "source-sha256:" + source_sha,
                "target": "local-import:" + item_id, "profile": PROFILE, "identity_ref": item_id,
                "notes": "本地文件夹导入快照；已识别配置不等于已运行测试或完成安全检查。"})
            db.execute("INSERT INTO subjects(id,workspace,kind,name,revision,target,profile,identity_ref,notes,created_at,updated_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (project_id, self.store.workspace, *(fields[k] for k in ("kind", "name", "revision", "target", "profile", "identity_ref", "notes")), record["created_at"], record["created_at"]))
            return record

        with LOCK:
            try:
                record = self.store.command(key, "local-project.import", request, operation)
                self._verify(folder, record)
                receipt = folder / "registered.json"
                if not receipt.exists():
                    save_new(receipt, {"schema": "d15-import-registration/v1", "record_sha256": digest(encoded(record)),
                        "project_id": project_id, "registration_confirmed_at": utc(), "source_execution": False})
                return deepcopy(record)
            except BaseException as exc:
                if folder.exists():
                    try:
                        save_new(folder / ("failure-" + uuid.uuid4().hex + ".json"),
                            {"recorded_at": utc(), "failure_type": type(exc).__name__, "registration_confirmed": False,
                             "statement": "本次请求没有确认导入完成；不能据此推断数据库事务一定未提交。", "source_execution": False})
                    except Exception:
                        pass
                raise


# 只接受本地导入策略/列表/提交路径；提交在派发锁内核stopping后执行，仍不会启动目标。
def local_project_routes(handler, path, query):
    if path != "/api/local-projects" and not path.startswith("/api/local-projects/"):
        return False
    if query:
        fail("LOCAL_PROJECT_QUERY_DENIED", "本地项目接口不接受额外查询参数。")
    if path == "/api/local-projects/policy" and handler.command == "GET":
        handler.send_json(200, deepcopy(POLICY))
        return True
    repository = LocalProjectRepository(handler.server.root, handler.server.store)
    if path == "/api/local-projects":
        if handler.command == "GET":
            handler.send_json(200, {"items": repository.items()})
            return True
        if handler.command == "POST":
            payload = handler.read_body(maximum=LIMITS["body_bytes"])
            with handler.server.execution_admission_lock:
                if handler.server.stopping:
                    fail("STOPPING", "控制台正在停止，暂不能导入项目。", 503)
                record = repository.create(payload, handler.headers.get("Idempotency-Key"))
            handler.send_json(200, record)
            return True
    fail("LOCAL_PROJECT_ROUTE_NOT_FOUND", "本地项目导入接口不存在。", 404)
