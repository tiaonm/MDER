# 固定Flaskr原有测试的外部任务管理；与平台原生Run和安全检查分开计数，不支持任意命令或自动准备。
"""D14 fixed Flaskr upstream tests, separately recorded from native Runs.

Only the byte-verified D13 RC2 ``tests`` function is invoked. This module has
no preparation, installation, advisory, arbitrary command or remote target API.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import importlib.util
from io import BytesIO
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import threading
import uuid
import zipfile

from tools.delivery_guard import scan_archive_bytes, scan_public_zip
from tools.delivery_guard.shape_scan import _path_kinds
from .store import StoreError


PROJECT_ID = "4e5e3b05-7479-43c8-914e-af8f0024bfc3"
PROJECT_NAME = "Flaskr · Flask官方博客应用"
REVISION = "22d924701a6ae2e4cd01e9a15bbaf3946094af65"
REPOSITORY = "https://github.com/pallets/flask"
PROFILE_ID = "d13-flaskr-profile/v1"
IMAGE = "sha256:6bcceaedd6ec68634aa0ae376511192c98852870d39fa308e5bd944d662deed0"
SOURCE_SHA = "88f66bca40cb26ac4cecc4a52973d54531a353eb9a2c43e1c9e91596f973ed38"
PREPARED = "runtime/d13/preparation/20261026T123227Z-f4fe6ba7/prepared-rc2.json"
PREPARED_SHA = "01ae88d0be2427b481666066da13c3c9f969d1bdbca1a65797daf1a00a05a193"
BASELINE = "runtime/d13/baselines/d13-project-checks-0.1.0rc2.json"
BASELINE_SHA = "4dada7f3e16a35fe1a75d1df174afd80d5d5538f13f5c6300780d4901595ff7b"
RELEASE = "releases/d13-project-checks-0.1.0rc2"
ACTIVE = {"queued", "running", "execution_unknown"}
PUBLIC_FIELDS = ("id", "project_id", "project_name", "revision", "status", "created_at",
                 "started_at", "finished_at", "summary", "phase", "reason",
                 "report_url", "package_url", "logs_url")
JOB_ID = re.compile(r"^d14-[0-9a-f]{32}$")
LOG_NAMES = ("stdout.log", "stderr.log", "collection-stdout.log", "collection-stderr.log")


# 记录事实使用带UTC时区文本，不以界面本地时间替代原始时间。
def utc():
    return datetime.now(timezone.utc).isoformat()


# 日志事件与派生JSON使用确定表示并禁NaN，内容SHA按实际编码字节生成。
def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")


# 只对真实原字节做摘要，不从版本标签或文件名推断源码身份。
def digest(raw):
    return hashlib.sha256(raw).hexdigest()


# 递归隐藏字符串值中的已识别宿主路径；这是展示投影，不替代最终归档路径门或秘密扫描。
def safe_public(value):
    if isinstance(value, str):
        return "内部路径已隐藏" if _path_kinds(value) else value
    if isinstance(value, list):
        return [safe_public(item) for item in value]
    if isinstance(value, dict):
        return {key: safe_public(item) for key, item in value.items()}
    return value


# 拒绝重复键与非有限数，避免不同消费者对同一持久记录有不同解释。
def read_json(path):
    # 对象键逐项去重，重复不是后值覆盖前值，而是整个记录不可接受。
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("D14_DUPLICATE_JSON_FIELD")
            result[key] = value
        return result
    return json.loads(Path(path).read_bytes(), object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("D14_NONFINITE_JSON")))


# 独占新建并fsync文件内容；旧事件、原件及客户包一律不能覆盖。
def save_new(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as output:
        output.write(value if isinstance(value, bytes) else encoded(value))
        output.flush()
        os.fsync(output.fileno())


# 排序收集相对路径到实际SHA的完整集合；新增、删除或变更任何文件都会改变集合。
def inventory(folder):
    result = {}
    for path in sorted(folder.rglob("*")):
        if path.is_symlink():
            raise ValueError("D14_LINK_DENIED")
        if path.is_file():
            result[path.relative_to(folder).as_posix()] = digest(path.read_bytes())
    return result


# 在加载可执行生产者前同时核冻结目录、工作副本、发布ZIP、准备记录和22份源码。
# 三份YAML及原JUnit解析器也各自核SHA，不能只核版本字符串或少量入口文件。
def frozen_inputs(root):
    """Verify complete frozen bytes before loading any executable producer code."""
    root = Path(root).resolve()
    baseline_raw = (root / BASELINE).read_bytes()
    if digest(baseline_raw) != BASELINE_SHA:
        raise ValueError("D14_D13_BASELINE_CHANGED")
    baseline = read_json(root / BASELINE)
    expected = baseline["files"]
    if (baseline["schema"] != "d13-release-baseline/v1" or baseline["version"] != "0.1.0rc2"
            or baseline["release_root"] != RELEASE or baseline["file_count"] != 6
            or (root / (BASELINE + ".sha256")).read_text(encoding="ascii").strip()
            != BASELINE_SHA + "  " + Path(BASELINE).name
            or inventory(root / RELEASE) != expected
            or inventory(root / "tools/d13_project_checks") != {
                name.removeprefix("tools/d13_project_checks/"): sha for name, sha in expected.items()}):
        raise ValueError("D14_D13_COMPLETE_RELEASE_CHANGED")
    archive_raw = (root / baseline["archive"]).read_bytes()
    if digest(archive_raw) != baseline["archive_sha256"]:
        raise ValueError("D14_D13_RELEASE_ARCHIVE_CHANGED")
    with zipfile.ZipFile(BytesIO(archive_raw)) as archive:
        names = [item.filename for item in archive.infolist() if not item.is_dir()]
        if len(names) != len(set(names)) or set(names) != set(expected):
            raise ValueError("D14_D13_RELEASE_ARCHIVE_MEMBERS_CHANGED")
        if any(digest(archive.read(name)) != sha for name, sha in expected.items()):
            raise ValueError("D14_D13_RELEASE_ARCHIVE_BYTES_CHANGED")
    here = root / RELEASE / "tools/d13_project_checks"
    profile = read_json(here / "profile.json")
    prepared_raw = (root / PREPARED).read_bytes()
    prepared = read_json(root / PREPARED)
    if (digest(prepared_raw) != PREPARED_SHA or prepared["image_id"] != IMAGE
            or prepared["source_revision"] != REVISION or prepared["source_sha256"] != SOURCE_SHA
            or prepared["profile_sha256"] != digest((here / "profile.json").read_bytes())
            or prepared["container_entry_sha256"] != digest((here / "container_entry.py").read_bytes())
            or profile["schema"] != PROFILE_ID or profile["repository"] != REPOSITORY
            or profile["revision"] != REVISION or profile["subdirectory"] != "examples/tutorial"
            or profile["test_path"] != "tests" or profile["target_title"] != PROJECT_NAME):
        raise ValueError("D14_FIXED_PREPARATION_BINDING_CHANGED")
    source = (root / prepared["source_root"]).resolve()
    if (source != (root / Path(PREPARED).parent / "context/source").resolve()
            or inventory(source) != prepared["source_files"] or len(prepared["source_files"]) != 22
            or digest(encoded(prepared["source_files"])) != SOURCE_SHA):
        raise ValueError("D14_FIXED_SOURCE_CHANGED")
    for name, sha in profile["project_config_sha256"].items():
        if digest((root / "project-configs/d13-flaskr" / name).read_bytes()) != sha:
            raise ValueError("D14_PROJECT_DECLARATION_CHANGED")
    parser = root / "releases/platform-0.4.0rc7/src/quality_platform/d4_junit.py"
    if digest(parser.read_bytes()) != profile["junit_parser_sha256"]:
        raise ValueError("D14_FROZEN_JUNIT_PARSER_CHANGED")
    return here, profile, prepared, source


# 只能加载已经字节核验的D13固定生产者，使用新模块名避免跨任务模块状态串用。
def load_runner(root):
    here, profile, prepared, source = frozen_inputs(root)
    spec = importlib.util.spec_from_file_location("d14_frozen_d13_rc2_" + uuid.uuid4().hex, here / "run.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    # This repeats the original producer's check against its own HERE as well.
    module.verify_tool(Path(root))
    return module, profile, prepared, source


# 只查询指定本地镜像，不启动Docker Desktop、不构建／拉取／安装；不可用就阻断。
def probe_image(root):
    # Read-only inspection; never starts Docker Desktop, builds, pulls or installs.
    frozen_inputs(root)
    executable = Path(r"D:\Docker\Desktop\resources\bin\docker.exe")
    if not executable.is_file():
        raise ValueError("D14_PREPARED_IMAGE_UNAVAILABLE")
    result = subprocess.run([str(executable), "image", "inspect", IMAGE], stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, check=False,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if result.returncode or json.loads(result.stdout)[0]["Id"] != IMAGE:
        raise ValueError("D14_PREPARED_IMAGE_UNAVAILABLE")


# 按序核事件schema、前驱SHA与任务ID，缺失或断链不得补成空历史。
def _event_state(folder):
    events = sorted((folder / "events").glob("*.json"))
    if not events:
        raise ValueError("D14_JOB_EVENTS_MISSING")
    previous = None
    latest = None
    for index, path in enumerate(events):
        event = read_json(path)
        if (event["schema"] != "d14-project-test-event/v1" or event["sequence"] != index
                or event["previous_sha256"] != previous or event["job"]["id"] != folder.name):
            raise ValueError("D14_JOB_EVENT_CHAIN_CHANGED")
        latest = event["job"]
        previous = digest(path.read_bytes())
    return latest, len(events), previous


# 供服务退出路径离线核责任；坏目录、损坏事件或活动／未知任务均保守返回仍有责任。
def has_retained_responsibility(root):
    """Also used by lifecycle when HTTP has disappeared; corruption fails closed."""
    base = Path(root) / "runtime/d14/jobs"
    if not base.exists():
        return False
    try:
        for folder in base.iterdir():
            if not folder.is_dir() or not JOB_ID.fullmatch(folder.name) or folder.is_symlink():
                return True
            job, _, _ = _event_state(folder)
            if job.get("status") in ACTIVE:
                return True
    except (OSError, ValueError, KeyError, TypeError):
        return True
    return False


# 读取固定生产者清理回执的四项事实；本函数本身不执行Docker或独立OS核验。
def _cleaned(folder):
    try:
        receipt = read_json(folder / "original/tests/container-receipt.json")
        return (receipt["cleanup_state"] == "cleaned" and receipt["removed"] is True
                and receipt["exit_confirmed"] is True and receipt["actual_pid_after_exit"] == 0)
    except (OSError, ValueError, KeyError, TypeError):
        return False


# 用原JUnit与退出事实重算观察，再与已存观察、计数和清理回执互核后封装。
# 客户包只复制目标源码／JUnit／日志，管理原件留内部并以明确内部引用摘要说明，不伪造包内链接。
def publish_quality(root, folder, job, runner, quality, prepared):
    """Small quality-only customer package; management originals stay internal."""
    xml = (folder / "original/tests/junit.xml").read_bytes()
    observed = runner.junit_observer(root).observe_pytest(quality["exit_code"], xml,
                                                        exit_reason=quality["exit_reason"])
    if read_json(folder / "original/tests/observation.json") != observed:
        raise ValueError("D14_JUNIT_ORIGINAL_DISAGREEMENT")
    counts = (observed["junit"] or {}).get("counts", {})
    summary = {key: counts.get(key, 0) for key in ("passed", "failed", "errors", "skipped")}
    summary["total"] = sum(summary.values())
    status = {"observed_consistent": "passed", "test_failures": "failed",
              "no_tests": "not_executed", "all_skipped": "not_executed"}.get(observed["tool_status"], "error")
    if summary != quality["counts"] or status != quality["status"] or not _cleaned(folder):
        raise ValueError("D14_QUALITY_OR_CLEANUP_ORIGINAL_DISAGREEMENT")
    payload = {}
    provenance = []
    for name, sha in prepared["source_files"].items():
        relative = "original/source/" + name
        raw = (folder / relative).read_bytes()
        if digest(raw) != sha:
            raise ValueError("D14_EXECUTED_SOURCE_COPY_CHANGED")
        payload[relative] = raw
    for name in ("junit.xml", *LOG_NAMES):
        relative = "original/tests/" + name
        payload[relative] = (folder / relative).read_bytes()
    for name, raw in payload.items():
        provenance.append({"path": name, "kind": "copy", "source_ref": name, "source_sha256": digest(raw)})
    binding = {"schema": "d14-source-summary/v1", "derived": True,
               "source_ref": "internal/original/inputs/source-binding.json", "source_sha256": PREPARED_SHA,
               "source_reference_policy": "internal/仅标识内部留存原件及摘要，不是客户包内文件或下载链接。",
               "project": PROJECT_NAME, "repository": REPOSITORY, "revision": REVISION,
               "subdirectory": "examples/tutorial", "source_inventory_sha256": SOURCE_SHA,
               "files": prepared["source_files"], "image_id": IMAGE}
    payload["source-summary.json"] = encoded(binding)
    execution = {"schema": "d14-quality-summary/v1", "derived": True,
                 "source_reference_policy": "internal/仅标识内部留存原件及摘要，不是客户包内文件或下载链接。",
                 "source_refs": ["original/tests/junit.xml", "internal/original/tests/observation.json",
                                 "internal/original/tests/container-receipt.json", "internal/quality-result.json"],
                 "source_digests": {name: digest((folder / name.removeprefix("internal/")).read_bytes())
                                    for name in ("internal/original/tests/observation.json",
                                                 "internal/original/tests/container-receipt.json", "internal/quality-result.json")},
                 "job_id": job["id"], "project_id": job["project_id"], "revision": REVISION,
                 "method": "upstream-pytest", "status": status, "counts": summary,
                 "exit_code": quality["exit_code"], "exit_reason": quality["exit_reason"],
                 "started_at": job["started_at"], "finished_at": utc(),
                 "cleanup_state": "cleaned", "security": "not_executed",
                 "native_platform_run": False, "formal_verdict": None,
                 "statement": "本批仅运行项目原有pytest；没有执行安全检查，历史安全结果不适用于本批。"}
    payload["quality-summary.json"] = encoded(execution)
    lines = ["# Flaskr 项目测试报告", "", "本批由前端发起，仅运行固定项目原有pytest。安全检查本次未执行，历史安全结果不作为本批结果。", "",
             f"源码：Pallets Flask 3.1.3 / examples/tutorial；提交 `{REVISION}`。",
             f"源码清单SHA256：`{SOURCE_SHA}`；22份原文件，原测试未改。", "",
             f"测试状态：{status}；{summary['passed']}通过、{summary['failed']}失败、{summary['errors']}错误、{summary['skipped']}跳过，共{summary['total']}条JUnit记录。", "",
             "[JUnit](original/tests/junit.xml) · [测试stdout](original/tests/stdout.log) · [测试stderr](original/tests/stderr.log) · [收集日志](original/tests/collection-stdout.log)", "",
             "[源码版本摘要](source-summary.json) · [结果来源摘要](quality-summary.json) · [来源清单](provenance.json) · [文件清单](manifest.json)", "",
             "容器已确认退出并移除；完整容器和宿主管理原件内部保留，客户包只提供标明来源的摘要。", "",
             "这是限定外部项目测试任务，未创建平台原生Run或正式Evaluation。测试通过不表示项目整体质量或安全；生产部署、任意项目和独立复核未覆盖。", ""]
    payload["report.md"] = "\n".join(lines).encode("utf-8")
    payload["logs.txt"] = b"".join(("\n=== " + name + " ===\n").encode("ascii") + payload["original/tests/" + name]
                                   for name in LOG_NAMES)
    payload["provenance.json"] = encoded({"schema": "d14-quality-provenance/v1", "derived": True,
                                           "copies": provenance,
                                           "derived_documents": ["source-summary.json", "quality-summary.json", "report.md", "logs.txt", "manifest.json"],
                                           "excluded": ["container inspect", "host commands and paths", "lifecycle management", "installation metadata"],
                                           "security_executed": False})
    payload["manifest.json"] = encoded({"schema": "d14-customer-manifest/v1", "files": [
        {"path": name, "bytes": len(raw), "sha256": digest(raw)} for name, raw in sorted(payload.items())]})
    # All files here are UTF-8 text. Also refuse host paths in non-JSON logs/XML.
    # 此包各成员均为UTF-8文本，除ZIP JSON路径门外还核日志／XML里的宿主路径。
    if any(_path_kinds(raw.decode("utf-8", errors="strict")) for raw in payload.values()):
        raise ValueError("D14_CUSTOMER_HOST_PATH_DENIED")
    output = BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, raw in sorted(payload.items()):
            archive.writestr(name, raw)
    raw_archive = output.getvalue()
    scan = scan_archive_bytes(raw_archive)
    if not scan["portability_passed"]:
        raise ValueError("D14_CUSTOMER_ZIP_PATH_GATE_BLOCKED")
    archive_path = folder / "customer.zip"
    save_new(archive_path, raw_archive)
    checked = scan_public_zip(archive_path)
    if not checked["portability_passed"] or checked["archive_sha256"] != digest(raw_archive):
        raise ValueError("D14_CUSTOMER_ZIP_CURRENT_BYTES_CHANGED")
    # 落盘后再次扫描实际ZIP并核同SHA；扫描回执独立保存，不在扫完后再追加客户包成员。
    save_new(folder / "customer-portability.json", checked)
    return {"archive_sha256": digest(raw_archive), "manifest_sha256": digest(payload["manifest.json"]),
            "report_sha256": digest(payload["report.md"]), "logs_sha256": digest(payload["logs.txt"])}


# 一个本地服务实例管理有限固定任务，活动与execution_unknown保留占用，不由页面关闭释放。
class ProjectTestManager:
    # 独立RLock、任务及线程表；恢复读取可能追加旧活动任务的未知事件，不自动重启业务。
    def __init__(self, root, store):
        self.root, self.store = Path(root).resolve(), store
        self.base = self.root / "runtime/d14/jobs"
        self.lock = threading.RLock()
        self.jobs = {}
        self.corrupt = False
        self.threads = {}
        self._load()

    # 旧queued／running在重启后转execution_unknown；记录坏了置corrupt，不能当无活动继续启动。
    def _load(self):
        if not self.base.exists():
            return
        for folder in self.base.iterdir():
            try:
                if not folder.is_dir() or folder.is_symlink() or not JOB_ID.fullmatch(folder.name):
                    raise ValueError("D14_JOB_FOLDER_INVALID")
                job, _, _ = _event_state(folder)
                if job["workspace"] != self.store.workspace:
                    raise ValueError("D14_JOB_WORKSPACE_CHANGED")
                self.jobs[job["id"]] = job
                if job["status"] in {"queued", "running"}:
                    self._update(job["id"], status="execution_unknown", phase="restart_review_required",
                                 reason="服务重启前的任务未获得完成确认；保留责任，需核查原件。")
            except (OSError, ValueError, KeyError, TypeError):
                self.corrupt = True

    # 先按原事件链追加耐久新事件，再更新内存缓存；不覆盖原任务状态文件。
    def _update(self, job_id, **changes):
        job = deepcopy(self.jobs[job_id])
        job.update(changes)
        folder = self.base / job_id
        if (folder / "events").exists():
            _, sequence, previous = _event_state(folder)
        else:
            sequence, previous = 0, None
        event = {"schema": "d14-project-test-event/v1", "sequence": sequence,
                 "previous_sha256": previous, "recorded_at": utc(), "job": job}
        save_new(folder / "events" / (f"{sequence:08d}.json"), event)
        self.jobs[job_id] = job

    # corrupt本身也阻止新任务，不能仅因找不到正常job就认为空闲。
    def has_active(self):
        with self.lock:
            return self.corrupt or any(job["status"] in ACTIVE for job in self.jobs.values())

    # 公开字段白名单与深拷贝隔离内部键、封存及路径；结果尚缺时保留None。
    def public(self, job):
        return safe_public(deepcopy({name: job.get(name) for name in PUBLIC_FIELDS}))

    # 按创建时间列任务投影，不触发新运行或把历史成功移给当前目标。
    def list(self):
        with self.lock:
            return [self.public(job) for job in sorted(self.jobs.values(), key=lambda item: item["created_at"], reverse=True)]

    # 只在当前管理器已知任务里精确读取，不按路径或最近ID猜任务。
    def detail(self, job_id):
        with self.lock:
            if job_id not in self.jobs:
                raise StoreError("PROJECT_TEST_NOT_FOUND", "没有这个项目测试任务。", 404)
            return self.public(self.jobs[job_id])

    # 工作区、项目、仓库、源码提交和profile必须全匹配；expected row_version另核以防旧页面提交。
    def _subject(self, row, version=None):
        workspace = digest(str(self.root).casefold().encode("utf-8"))
        expected = {"id": PROJECT_ID, "workspace": workspace, "kind": "project", "name": PROJECT_NAME,
                    "revision": REVISION, "target": REPOSITORY, "profile": PROFILE_ID}
        if self.store.workspace != workspace or not row or any(row.get(key) != value for key, value in expected.items()):
            raise StoreError("PROJECT_TEST_UNSUPPORTED", "当前仅支持已登记的固定Flaskr项目及源码版本。", 409)
        if version is not None and row["row_version"] != version:
            raise StoreError("PROJECT_VERSION_CONFLICT", "项目登记版本已变化，请刷新后重新发起。", 409)
        return row

    # 就绪查询只核固定制品／镜像及当前责任，expected_tests=24是该目标声明，不是本次执行通过数。
    def catalog(self):
        items = []
        ready, reason = True, None
        try:
            probe_image(self.root)
        except Exception:
            ready, reason = False, "固定执行器、源码或已准备镜像未就绪；不会自动准备环境。"
        if self.has_active():
            ready, reason = False, "已有项目测试活动或状态待确认，须先完成核查。"
        for row in self.store.subjects():
            try:
                self._subject(row)
                supported = True
            except StoreError:
                supported = False
            items.append({"project_id": row["id"], "project_version": row["row_version"],
                          "project_name": PROJECT_NAME if supported else row["name"],
                          "revision": REVISION if supported else row["revision"], "profile_id": PROFILE_ID if supported else None,
                          "ready": supported and ready,
                          "blocked_reason": reason if supported else "此项目尚未接入可执行测试方法。",
                          "expected_tests": 24 if supported else None})
        return safe_public({"items": items, "supported_methods": ["upstream-pytest"]})

    # 同工作区幂等键先匹配请求摘要；共享锁稳定登记行，持久写queued后才启动后台线程。
    # 线程起不来记明确未启动错误；已经存在未知责任时不另起一个任务顶替。
    def admit(self, payload, key):
        if (type(payload) is not dict or set(payload) != {"project_id", "expected_project_version"}
                or type(payload["project_id"]) is not str
                or type(payload["expected_project_version"]) is not int or payload["expected_project_version"] < 1):
            raise StoreError("PROJECT_TEST_FIELDS", "请选择项目及其当前登记版本；不接受其他测试输入。")
        if not isinstance(key, str) or not 8 <= len(key) <= 128 or not all(c.isascii() and (c.isalnum() or c in "-_.:") for c in key):
            raise StoreError("IDEMPOTENCY_REQUIRED", "发起测试需要有效的Idempotency-Key。")
        request_sha = digest(encoded(payload))
        key_sha = digest((self.store.workspace + ":" + key).encode("utf-8"))
        with self.lock:
            for job in self.jobs.values():
                if job["key_sha256"] == key_sha:
                    if job["request_sha256"] != request_sha:
                        raise StoreError("IDEMPOTENCY_CONFLICT", "同一幂等键已用于不同内容。", 409)
                    return self.public(job), False
            if self.has_active():
                raise StoreError("PROJECT_TEST_ACTIVE", "已有项目测试活动或状态待确认，不能重复发起。", 409)
            # Share-lock binds admission to the real registered row and its CAS.
            with self.store.connect() as db:
                row = db.execute("SELECT * FROM subjects WHERE id=%s AND workspace=%s FOR SHARE",
                                 (payload["project_id"], self.store.workspace)).fetchone()
                self._subject(row, payload["expected_project_version"])
                try:
                    probe_image(self.root)
                except Exception:
                    raise StoreError("PROJECT_TEST_NOT_READY", "固定执行器、源码或已准备镜像未就绪；没有启动测试。", 409) from None
                job_id = "d14-" + uuid.uuid4().hex
                job = {"id": job_id, "workspace": self.store.workspace,
                       "project_id": PROJECT_ID, "project_version": row["row_version"],
                       "project_name": PROJECT_NAME, "revision": REVISION, "status": "queued",
                       "created_at": utc(), "started_at": None, "finished_at": None, "summary": None,
                       "phase": "queued", "reason": None, "report_url": None, "package_url": None, "logs_url": None,
                       "key_sha256": key_sha, "request_sha256": request_sha, "seal": None}
                self.jobs[job_id] = job
                try:
                    self._update(job_id)
                except BaseException:
                    self.corrupt = True
                    raise
            thread = threading.Thread(target=self._run, args=(job_id,), name=job_id, daemon=True)
            self.threads[job_id] = thread
            try:
                thread.start()
            except BaseException:
                self._update(job_id, status="error", phase="worker_not_started", finished_at=utc(),
                             reason="后台测试线程未启动；没有执行项目测试。")
                raise StoreError("PROJECT_TEST_WORKER_UNAVAILABLE", "后台测试线程未启动；没有执行项目测试。", 503) from None
            return self.public(self.jobs[job_id]), True

    # 再次核输入／镜像并复制原件后只调用固定tests函数；封包与测试结果分别留事实。
    # 进入生产者后缺清理确认就保execution_unknown，耐久写失败置corrupt，不能误释放任务。
    def _run(self, job_id):
        folder = self.base / job_id
        tests_entered = False
        try:
            with self.lock:
                self._update(job_id, status="running", started_at=utc(), phase="verifying_fixed_inputs")
            runner, profile, prepared, source = load_runner(self.root)
            probe_image(self.root)
            shutil.copytree(source, folder / "original/source")
            save_new(folder / "original/inputs/source-binding.json", (self.root / PREPARED).read_bytes())
            save_new(folder / "original/inputs/executor-baseline.json", (self.root / BASELINE).read_bytes())
            save_new(folder / "original/inputs/profile.json", (self.root / RELEASE / "tools/d13_project_checks/profile.json").read_bytes())
            with self.lock:
                self._update(job_id, phase="upstream_pytest")
            # 调用生产者前先标可能已进入执行，异常路径不能因没收到返回值就假定目标从未启动。
            tests_entered = True
            quality, _ = runner.tests(self.root, folder, prepared, profile)
            save_new(folder / "quality-result.json", quality)
            with self.lock:
                self._update(job_id, summary=quality["counts"], phase="sealing_quality_report")
            seal = publish_quality(self.root, folder, self.jobs[job_id], runner, quality, prepared)
            status = {"passed": "completed", "failed": "failed"}.get(quality["status"], "error")
            reason = None if status == "completed" else ("项目原有测试报告失败。" if status == "failed" else
                     "测试未获得有效通过结果；请查看JUnit与日志中的原始事实。")
            with self.lock:
                prefix = "/api/project-tests/" + job_id
                self._update(job_id, status=status, finished_at=utc(), phase="finished", reason=reason, seal=seal,
                             report_url=prefix + "/report", package_url=prefix + "/package", logs_url=prefix + "/logs")
        except BaseException as exc:
            unknown = tests_entered and not _cleaned(folder)
            try:
                save_new(folder / ("failure-" + uuid.uuid4().hex + ".json"),
                         {"recorded_at": utc(), "failure_type": type(exc).__name__, "failure_message": str(exc)[:4096],
                          "tests_entered": tests_entered, "responsibility_retained": unknown})
                with self.lock:
                    self._update(job_id, status="execution_unknown" if unknown else "error", finished_at=utc(),
                                 phase="responsibility_retained" if unknown else ("report_error" if tests_entered else "pre_execution_error"),
                                 reason=("执行或收尾状态未确认；保留原件和责任，禁止自动重试。" if unknown else
                                         "测试或报告处理出现错误；已执行事实与原件保留，未标记通过。"))
            except BaseException:
                # A durable write failure must never release an active task.
                self.corrupt = True

    # 下载时再核当前ZIP SHA、路径门、manifest精确文件集及逐成员大小／SHA，不盲信创建时徽章。
    def download(self, job_id, kind):
        with self.lock:
            if not JOB_ID.fullmatch(job_id) or job_id not in self.jobs:
                raise StoreError("PROJECT_TEST_NOT_FOUND", "没有这个项目测试任务。", 404)
            folder = self.base / job_id
            try:
                current, _, _ = _event_state(folder)
                seal = current.get("seal")
                if not seal:
                    raise StoreError("PROJECT_TEST_REPORT_NOT_READY", "本任务尚无已封存的客户报告。", 409)
                raw = (folder / "customer.zip").read_bytes()
                if digest(raw) != seal["archive_sha256"]:
                    raise ValueError("D14_CUSTOMER_ARCHIVE_CHANGED")
                scan = scan_archive_bytes(raw)
                if not scan["portability_passed"]:
                    raise ValueError("D14_CUSTOMER_ARCHIVE_PATH_GATE")
                with zipfile.ZipFile(BytesIO(raw)) as archive:
                    manifest_raw = archive.read("manifest.json")
                    if digest(manifest_raw) != seal["manifest_sha256"]:
                        raise ValueError("D14_CUSTOMER_MANIFEST_CHANGED")
                    manifest = json.loads(manifest_raw)
                    expected = {entry["path"]: entry for entry in manifest["files"]}
                    if len(expected) != len(manifest["files"]) or set(archive.namelist()) != set(expected) | {"manifest.json"}:
                        raise ValueError("D14_CUSTOMER_FILE_SET_CHANGED")
                    for name, entry in expected.items():
                        body = archive.read(name)
                        if digest(body) != entry["sha256"] or len(body) != entry["bytes"]:
                            raise ValueError("D14_CUSTOMER_MEMBER_CHANGED")
                    if (digest(archive.read("report.md")) != seal["report_sha256"]
                            or digest(archive.read("logs.txt")) != seal["logs_sha256"]):
                        raise ValueError("D14_CUSTOMER_ROOT_DOCUMENT_CHANGED")
                    return raw if kind == "package" else archive.read({"report": "report.md", "logs": "logs.txt"}[kind])
            except StoreError:
                raise
            except Exception:
                raise StoreError("PROJECT_TEST_PACKAGE_CHANGED", "当前报告或证据摘要校验失败，已阻断下载；内部原件保留。", 409) from None


# 锁内惰性创建管理器，恢复只核旧事件及未知责任，不自动续跑旧项目。
def manager_for(server):
    with server.project_test_manager_lock:
        if server.project_test_manager is None:
            server.project_test_manager = ProjectTestManager(server.root, server.store)
        return server.project_test_manager


# 只开放固定目录、列表、显式创建及已封存下载；创建与服务停止准入锁串行，GET不创建新业务任务。
def project_test_routes(handler, path, query):
    if path != "/api/project-tests" and not path.startswith("/api/project-tests/"):
        return False
    if query:
        raise StoreError("PROJECT_TEST_QUERY_DENIED", "项目测试接口不接受额外查询输入。")
    manager = manager_for(handler.server)
    if path == "/api/project-tests/catalog" and handler.command == "GET":
        handler.send_json(200, manager.catalog())
        return True
    if path == "/api/project-tests":
        if handler.command == "GET":
            handler.send_json(200, {"items": manager.list()})
            return True
        if handler.command == "POST":
            payload = handler.read_body()
            with handler.server.execution_admission_lock:
                if handler.server.stopping:
                    raise StoreError("STOPPING", "控制台正在停止，不能创建新任务。", 503)
                job, created = manager.admit(payload, handler.headers.get("Idempotency-Key"))
            handler.send_json(202 if created else 200, job)
            return True
    parts = path.strip("/").split("/")
    if len(parts) in (3, 4) and handler.command == "GET":
        if len(parts) == 3:
            handler.send_json(200, manager.detail(parts[2]))
            return True
        if parts[3] in {"report", "package", "logs"}:
            kind = parts[3]
            raw = manager.download(parts[2], kind)
            handler.send_bytes(200, raw, {"report": "text/markdown; charset=utf-8", "logs": "text/plain; charset=utf-8", "package": "application/zip"}[kind],
                               filename={"report": "flaskr-test-report.md", "logs": "flaskr-test-logs.txt", "package": "flaskr-test-evidence.zip"}[kind])
            return True
    raise StoreError("PROJECT_TEST_ROUTE_NOT_FOUND", "项目测试接口不存在。", 404)
