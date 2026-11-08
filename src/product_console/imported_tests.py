# 导入质量任务协调层：固定快照准入、追加状态、取消排序和客户投影分别留痕；不把旧测试成绩当本次结果。
"""One registered imported snapshot, with new quality jobs and durable ownership."""
from __future__ import annotations

import base64
from copy import deepcopy
from io import BytesIO
import json
from pathlib import Path
import re
import subprocess
import threading
import time
import uuid
import zipfile

from . import __version__, local_projects as lp
from .project_environments import EnvironmentRepository, read_record, save_record
from .project_planning import PlanningRepository
from .project_tests import IMAGE, probe_image, has_retained_responsibility as old_responsibility
from .execution_activation import require_execution
from .store import StoreError
from .supplemental_planning import SupplementalRepository, valid_seal
from .supplemental_suite import SUITE_BYTES, SUITE_PATH, SUITE_SHA256, CASE_IDS
from tools.delivery_guard import scan_archive_bytes
from tools.delivery_guard.shape_scan import _path_kinds


IMPORT_ID = "local-cea63ffa428e5e89b3bb41cefeb654f7"
SOURCE_SHA = "1b36759f61c3a73f20f179d17db8e26ea8ad43af9d1a7987e9b4664512ebcf21"
PROFILE = "d18-imported-pytest/v1"
JOB_ID = re.compile(r"^d18-[0-9a-f]{32}$")
ACTIVE = {"queued", "running", "cancel_requested", "execution_unknown"}
TERMINAL = {"completed", "failed", "error", "cancelled"}
FIELDS = {"import_id", "expected_project_version", "expected_source_sha256", "expected_plan_revision", "expected_environment_revision"}
SUPPLEMENTAL_FIELDS = {"supplemental_plan_id", "expected_supplemental_sha256", "confirmation_id"}
PUBLIC = ("id", "import_id", "project_id", "project_name", "source_sha256", "plan_revision", "environment_revision",
          "status", "phase", "reason", "created_at", "started_at", "finished_at", "summary", "cleanup",
          "report_url", "logs_url", "junit_url", "package_url", "cancel_requested_at", "cancel_outcome")


# 沿产品错误类型返回具名原因和状态码，保留拒绝与执行错误的区别。
def fail(code, message, status=400):
    raise StoreError(code, message, status)


# 递归隐藏公开字段中的宿主路径，原始内部记录不在此回写。
def _safe_public(value):
    if isinstance(value, str):
        return "内部路径已隐藏" if _path_kinds(value) else value
    if isinstance(value, list):
        return [_safe_public(item) for item in value]
    if isinstance(value, dict):
        return {key: _safe_public(item) for key, item in value.items()}
    return value


# 从连续编号及前件摘要链恢复最新任务；缺页、未知字段或状态非法均拒绝采信。
def event_state(folder):
    previous, latest = None, None
    paths = sorted((lp.ordinary(folder / "events")).glob("*.json"))
    if not paths or len(paths) > 200:
        raise ValueError("EVENT_COUNT")
    for index, path in enumerate(paths):
        event = read_record(path)
        if (path.name != f"{index:06d}.json" or set(event) != {"schema", "sequence", "previous_sha256", "recorded_at", "job"}
                or event["schema"] != "d18-quality-event/v1" or type(event["sequence"]) is not int
                or event["sequence"] != index or event["previous_sha256"] != previous
                or event["job"]["id"] != folder.name or event["job"]["status"] not in ACTIVE | TERMINAL):
            raise ValueError("EVENT_BINDING")
        latest = event["job"]
        previous = lp.digest(lp.encoded(event))
    return latest, len(paths), previous


# 终态还须独立核原结果与容器回执；completed要求真实非空成功统计，不能只信状态字符串。
# not_created有回执时须证明从未尝试创建；无回执时不能存在管理操作目录。
def _terminal_cleanup(folder, job):
    cleanup = job.get("cleanup")
    if (type(cleanup) is not dict or cleanup.get("responsibility_retained") is not False
            or cleanup.get("cleanup_state") not in {"cleaned", "not_created"}):
        return False
    if cleanup["cleanup_state"] == "not_created":
        receipt_path = folder / "original/tests/container-receipt.json"
        if receipt_path.exists():
            try:
                receipt = lp.read_json(receipt_path)
                return (receipt["created_attempted"] is False and receipt["management_helper_unknown"] is False
                    and receipt["responsibility_retained"] is False and receipt["cleanup_state"] == "not_created")
            except (OSError, ValueError, KeyError, TypeError):
                return False
        return not (folder / "original/tests/management").exists()
    try:
        outcome = lp.read_json(folder / "quality-result.json")
        receipt = lp.read_json(folder / "original/tests/container-receipt.json")
        keys = ("cleanup_state", "exit_confirmed", "removed", "responsibility_retained")
        if (lp.encoded(cleanup) != lp.encoded({key: outcome["cleanup"].get(key) for key in keys})
                or lp.encoded(cleanup) != lp.encoded({key: receipt.get(key) for key in keys})
                or lp.encoded(job.get("summary")) != lp.encoded(outcome.get("summary"))):
            return False
        summary = job.get("summary")
        if summary is not None and (type(summary) is not dict or set(summary) != {"passed", "failed", "errors", "skipped", "total"}
                or any(type(value) is not int or value < 0 for value in summary.values())
                or summary["total"] != sum(summary[key] for key in ("passed", "failed", "errors", "skipped"))):
            return False
        if job["status"] == "completed" and (outcome["status"] != "completed" or summary is None
                or summary["passed"] == 0 or summary["failed"] != 0 or summary["errors"] != 0):
            return False
        if "supplemental" in job["binding"]:
            if job.get("supplemental_summary") != outcome.get("supplemental_summary"):
                return False
            supplemental_payload(folder, job, outcome)
        return (job.get("result_sha256") == lp.digest((folder / "quality-result.json").read_bytes())
            and outcome["cleanup"]["cleanup_state"] == "cleaned"
            and outcome["cleanup"]["exit_confirmed"] is True and outcome["cleanup"]["removed"] is True
            and type(outcome["cleanup"]["actual_pid_after_exit"]) is int and outcome["cleanup"]["actual_pid_after_exit"] == 0
            and receipt.get("cleanup_state") == "cleaned" and receipt.get("exit_confirmed") is True
            and receipt.get("removed") is True and type(receipt.get("actual_pid_after_exit")) is int and receipt.get("actual_pid_after_exit") == 0)
    except (OSError, ValueError, KeyError, TypeError):
        return False


# 目录异常、事件不可读或终态收尾不闭合都保留责任；异常不按无活动处理。
def has_retained_responsibility(root):
    base = lp.ordinary(Path(root) / "runtime/d18/jobs")
    if not base.exists():
        return False
    try:
        for folder in base.iterdir():
            lp.ordinary(folder)
            if not folder.is_dir() or not JOB_ID.fullmatch(folder.name):
                return True
            job, _, _ = event_state(folder)
            if job["status"] in ACTIVE or not _terminal_cleanup(folder, job):
                return True
    except (OSError, ValueError, KeyError, TypeError, StoreError):
        return True
    return False


# 补充计划、采用确认和生成测试各自核原字节与绑定，生成文件不混入22个原项目文件。
# 有补充统计时须从原JUnit重算，completed还要求三个具名补充场景全部成功。
def supplemental_payload(folder, job, result):
    """Keep generated tests and selections distinct from imported originals."""
    binding = job["binding"]["supplemental"]
    plan_raw = lp.ordinary(folder / "original/inputs/supplemental-plan.json").read_bytes()
    confirmation_raw = lp.ordinary(folder / "original/inputs/supplemental-confirmation.json").read_bytes()
    plan, confirmation = json.loads(plan_raw), json.loads(confirmation_raw)
    if plan_raw != lp.encoded(plan) or confirmation_raw != lp.encoded(confirmation):
        raise ValueError("SUPPLEMENTAL_ORIGINAL_BYTES_CHANGED")
    suite = lp.ordinary(folder / "original/supplemental" / SUITE_PATH).read_bytes()
    if (not valid_seal(plan) or not valid_seal(confirmation) or plan["id"] != binding["plan_id"]
            or plan["sha256"] != binding["plan_sha256"] or confirmation["id"] != binding["confirmation_id"]
            or confirmation["sha256"] != binding["confirmation_sha256"] or confirmation["plan_id"] != plan["id"]
            or confirmation["plan_sha256"] != plan["sha256"] or confirmation["case_ids"] != list(CASE_IDS)
            or suite != SUITE_BYTES or lp.digest(suite) != binding["suite_sha256"]
            or plan["suite"] != {"path": SUITE_PATH, "sha256": SUITE_SHA256, "content": suite.decode("utf-8")}
            or any(job["binding"][k] != v for k, v in plan["binding"].items())):
        raise ValueError("SUPPLEMENTAL_ORIGINALS_CHANGED")
    if result.get("supplemental_summary") is not None:
        from .imported_test_runtime import supplemental_junit
        if supplemental_junit(lp.ordinary(folder / "original/tests/junit.xml").read_bytes()) != result["supplemental_summary"]:
            raise ValueError("SUPPLEMENTAL_RESULT_DISAGREES")
    if result["status"] == "completed" and result.get("supplemental_summary") != {
            "passed": 3, "failed": 0, "errors": 0, "skipped": 0, "total": 3}:
        raise ValueError("SUPPLEMENTAL_RESULT_MISSING")
    return {"supplemental-plan.json": plan_raw, "supplemental-confirmation.json": confirmation_raw,
            "generated/" + SUITE_PATH: suite}


# 只新增目标材料投影：核源清单与实际源集合，收集允许交付的日志／JUnit，管理原件内部留存。
# 包先核实际ZIP可移植性再独占保存，内部原件引用只是来源说明，不冒充包内可打开链接。
def publish(folder, job, result):
    """A new target-only projection; raw management observations remain internal."""
    payload = {}
    receipt = lp.read_json(folder / "original/tests/container-receipt.json")
    # 运行器为缺失资料留下的空占位不交付为真实日志／JUnit，按明确unavailable集合排除。
    unavailable = set(receipt.get("artifact_unavailable", []))
    source_entries = lp.read_json(folder / "original/inputs/source-files.json")
    if lp.digest(lp.encoded(source_entries)) != job["source_sha256"]:
        raise ValueError("PUBLIC_SOURCE_MANIFEST_CHANGED")
    actual_source = {path.relative_to(folder / "original/source").as_posix(): lp.digest(lp.ordinary(path).read_bytes())
        for path in (folder / "original/source").rglob("*") if path.is_file()}
    if actual_source != {entry["path"]: entry["sha256"] for entry in source_entries}:
        raise ValueError("PUBLIC_SOURCE_BYTES_CHANGED")
    for root in (folder / "original/source", folder / "original/tests"):
        for path in sorted(root.glob("**/*")):
            if path.is_file() and (root.name == "source" or path.parent == root and path.name not in unavailable and path.name in {
                    "stdout.log", "stderr.log", "collection-stdout.log", "collection-stderr.log", "junit.xml"}):
                lp.ordinary(path)
                payload[path.relative_to(folder).as_posix()] = path.read_bytes()
    payload["binding-summary.json"] = lp.encoded({"schema": "d18-public-binding/v1", "derived": True,
        "job_id": job["id"], "project_id": job["project_id"], "import_id": job["import_id"],
        "source_sha256": job["source_sha256"], "plan_revision": job["plan_revision"],
        "plan_sha256": job["binding"]["plan_sha256"], "environment_revision": job["environment_revision"],
        "environment_sha256": job["binding"]["environment_sha256"], "image_id": IMAGE,
        "original_refs": ["internal/original/inputs/binding.json", "internal/original/tests/container-receipt.json"],
        "statement": "internal引用仅标识内部原件；本批单独运行导入快照，不继承历史成绩。"})
    payload["quality-summary.json"] = lp.encoded({"schema": "d18-public-quality/v1", "derived": True,
        "job_id": job["id"], "status": result["status"], "summary": result.get("summary"),
        "cleanup": {key: result["cleanup"].get(key) for key in ("cleanup_state", "exit_confirmed", "removed", "responsibility_retained")},
        "native_platform_run": False, "formal_verdict": None,
        "artifact_unavailable": sorted(unavailable),
        "limitations": ["仅本次导入快照和所绑定原测试；候选补充场景未执行。", "JUnit记录数不等于独立业务覆盖率，结果不外推其他版本或环境。"]})
    payload["plan-snapshot.json"] = (folder / "original/inputs/plan.json").read_bytes()
    logs = [name for name in ("collection-stdout.log", "collection-stderr.log", "stdout.log", "stderr.log")
            if "original/tests/" + name in payload]
    payload["logs.txt"] = b"".join(("\n=== " + name + " ===\n").encode("ascii") + payload["original/tests/" + name] for name in logs)
    counts = result.get("summary")
    count_line = (f"JUnit记录：{counts['passed']}通过、{counts['failed']}失败、{counts['errors']}错误、{counts['skipped']}跳过，共{counts['total']}条。"
                  if counts is not None else "未获得可用于统计的本次JUnit结果；不补造用例或成功数。")
    lines = ["# 导入项目测试报告", "", "本次按已保存计划运行导入时的原字节快照，未使用镜像中的旧示例源码或历史成绩。", "",
        f"项目：{job['project_name']}；任务：`{job['id']}`。", f"源清单摘要：`{job['source_sha256']}`。",
        f"计划 v{job['plan_revision']}；环境配置 v{job['environment_revision']}；状态：{result['status']}。", "", count_line, "",
        "[本次日志](logs.txt) · [本次结果摘要](quality-summary.json) · [源/计划/环境绑定](binding-summary.json) · [原计划](plan-snapshot.json)", ""]
    if "original/tests/junit.xml" in payload:
        lines += ["[原始JUnit](original/tests/junit.xml)", ""]
    cleanup_line = ("原执行资源已确认退出并普通移除，完整身份、实际隔离配置和管理回执内部留存。"
        if result["cleanup"]["cleanup_state"] == "cleaned" else "本次未创建执行资源；准备或取消经过见本次结果与内部原件。")
    lines += [cleanup_line, "",
        "本次只执行原测试；计划中的其他候选方向仍待规则确认。报告为本轮质量任务的观察，不是正式能力认可或独立人工复核。", ""]
    if "supplemental" in job["binding"]:
        payload.update(supplemental_payload(folder, job, result))
        overview = json.loads(payload["quality-summary.json"])
        overview["supplemental_summary"] = result.get("supplemental_summary")
        overview["limitations"] = ["本次按确认的三个补充场景和原测试运行；预期来自源码声明，独立业务规则仍待确认。",
                                   "JUnit记录数不是业务覆盖率；原22文件与平台生成文件分开保存。"]
        payload["quality-summary.json"] = lp.encoded(overview)
        public_binding = json.loads(payload["binding-summary.json"])
        public_binding["supplemental"] = job["binding"]["supplemental"]
        payload["binding-summary.json"] = lp.encoded(public_binding)
        lines[2] = "本次运行导入原字节快照的原有测试，以及已确认的三个平台补充场景；平台生成文件单独保存。"
        lines[-2] = "补充场景只核源码声明一致性；独立业务要求及更多能力仍有缺口，结果不是完整业务覆盖或独立人工复核。"
        extra = result.get("supplemental_summary")
        lines += ["## 补充场景与采用依据", "",
                  "[补充计划与来源](supplemental-plan.json) · [采用确认](supplemental-confirmation.json) · [平台生成测试](generated/" + SUITE_PATH + ")", ""]
        if extra:
            lines += [f"新增场景：{extra['passed']}通过、{extra['failed']}失败、{extra['errors']}错误、{extra['skipped']}跳过，共{extra['total']}条。", ""]
            if counts:
                # 补充与原有用例分别列分母；分项相减若出现负数即拒绝，不修齐成看似合理的数字。
                original = {key: counts[key] - extra[key] for key in counts}
                if any(value < 0 for value in original.values()):
                    raise ValueError("SUPPLEMENTAL_COUNTS_DISAGREE")
                overview["original_summary"] = original
                payload["quality-summary.json"] = lp.encoded(overview)
                lines += [f"原有用例：{original['passed']}通过、{original['failed']}失败、{original['errors']}错误、{original['skipped']}跳过，共{original['total']}条。", ""]
        else:
            lines += ["本次尚无足够JUnit事实统计新增场景，未补造通过数。", ""]
        plan_value = json.loads(payload["supplemental-plan.json"])
        for case in plan_value["cases"]:
            lines += ["### " + case["title"], "", "原因：" + case["reason"], "", "预期：" + case["expected"], ""]
            for ref in case["source_refs"]:
                lines += [f"- [{ref['path']} 第{ref['line_start']}–{ref['line_end']}行](original/source/{ref['path']})；SHA256 `{ref['sha256']}`。"]
            lines += [""]
    payload["report.md"] = "\n".join(lines).encode("utf-8")
    # JSON strings must be inspected after decoding by the archive scanner
    # below. A code line such as "if value:" followed by an encoded newline
    # otherwise looks like a one-letter Windows drive in the raw JSON bytes.
    if any(_path_kinds(raw.decode("utf-8", errors="strict")) for name, raw in payload.items() if not name.endswith(".json")):
        raise ValueError("CUSTOMER_HOST_PATH_DENIED")
    manifest = {"schema": "d18-customer-manifest/v1", "files": [
        {"path": name, "bytes": len(raw), "sha256": lp.digest(raw)} for name, raw in sorted(payload.items())]}
    payload["manifest.json"] = lp.encoded(manifest)
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
        for name, raw in sorted(payload.items()):
            bundle.writestr(name, raw)
    raw = buffer.getvalue()
    if not scan_archive_bytes(raw)["portability_passed"]:
        raise ValueError("CUSTOMER_PACKAGE_PATH_GATE")
    lp.save_new(folder / "customer.zip", raw)
    return {"archive_sha256": lp.digest(raw), "manifest_sha256": lp.digest(payload["manifest.json"]),
            "files": {name: lp.digest(body) for name, body in payload.items()}}


# 仅比较同一协调进程单调时钟的取消／结束观察次序；业务原结果保留为独立文件。
# 取消先锁存且资源已核清才改展示状态，unknown不能因取消请求被降成已停止。
def resolve_cancel(result, job):
    """Compare only observations ordered in this coordinator process."""
    value = deepcopy(result)
    requested = job.get("cancel_requested_order")
    if requested is None:
        return value, None
    completed = result.get("completion_observed_order")
    if type(completed) in (int, float) and completed < requested:
        return value, "completion_observed_before_request"
    if result["status"] != "execution_unknown" and result["cleanup"]["responsibility_retained"] is False:
        value.update(status="cancelled", reason="停止请求先于执行结束确认，已核实停止与收尾；原始测试观察另行保留。")
        return value, "cancel_latched_before_completion_observation"
    return value, "responsibility_retained"


# 内存视图由耐久事件恢复；服务重启不自动接着跑旧业务，也不自动解除未知责任。
class ImportedTestManager:
    # 恢复时核工作区和终态收尾；旧queued／running／cancel_requested追加unknown事件，因此初始化不是纯只读。
    def __init__(self, root, store):
        self.root, self.store = Path(root).resolve(), store
        self.base = self.root / "runtime/d18/jobs"
        self.lock = threading.RLock()
        self.jobs, self.events, self.threads = {}, {}, {}
        self.corrupt = False
        if self.base.exists():
            for folder in self.base.iterdir():
                try:
                    lp.ordinary(folder)
                    if not folder.is_dir() or not JOB_ID.fullmatch(folder.name):
                        raise ValueError("JOB_FOLDER")
                    job, _, _ = event_state(folder)
                    if job["workspace"] != store.workspace or job["status"] in TERMINAL and not _terminal_cleanup(folder, job):
                        raise ValueError("JOB_BINDING_OR_CLEANUP")
                    self.jobs[job["id"]] = job
                    if job["status"] in {"queued", "running", "cancel_requested"}:
                        self._update(job["id"], status="execution_unknown", phase="restart_review_required",
                            reason="服务重新启动前的任务尚未确认结束；原件和收尾责任保留。")
                except (OSError, ValueError, KeyError, TypeError, StoreError):
                    self.corrupt = True

    # 复制任务后追加带前件摘要的新事件，成功落盘才替换内存；任何写失败锁存corrupt。
    def _update(self, job_id, **changes):
        job = deepcopy(self.jobs[job_id])
        job.update(changes)
        folder = self.base / job_id
        if (folder / "events").exists():
            _, sequence, previous = event_state(folder)
        else:
            sequence, previous = 0, None
        value = {"schema": "d18-quality-event/v1", "sequence": sequence, "previous_sha256": previous,
                 "recorded_at": lp.utc(), "job": job}
        try:
            save_record(folder / "events" / f"{sequence:06d}.json", value)
            self.jobs[job_id] = job
        except BaseException:
            self.corrupt = True
            raise

    # unknown和corrupt同样阻止新任务，不只检查仍在运行的线程。
    def has_active(self):
        with self.lock:
            return self.corrupt or any(value["status"] in ACTIVE for value in self.jobs.values())

    # 公开字段白名单深拷贝并隐藏路径，不把内部绑定、封存字段或幂等摘要原样暴露。
    def public(self, value):
        output = {key: deepcopy(value.get(key)) for key in PUBLIC}
        for key in ("supplemental_plan_id", "supplemental_summary"):
            if value.get(key) is not None:
                output[key] = deepcopy(value[key])
        return _safe_public(output)

    # 在锁内按创建时间列公开快照，读取不派发执行。
    def list(self):
        with self.lock:
            return [self.public(value) for value in sorted(self.jobs.values(), key=lambda item: item["created_at"], reverse=True)]

    # 只返回本管理器已恢复的具名任务，不按外部路径找目录。
    def detail(self, job_id):
        with self.lock:
            if job_id not in self.jobs:
                fail("IMPORTED_TEST_NOT_FOUND", "没有这个导入项目测试任务。", 404)
            return self.public(self.jobs[job_id])

    # 仅允许批准的22文件tutorial快照；重新核当前计划／环境绑定、执行基线及已准备镜像，不安装依赖。
    # 绑定保留计划文件、环境文件和worker原字节摘要，不能从版本显示名推定同一实现。
    def inputs(self, import_id):
        if import_id != IMPORT_ID:
            fail("IMPORTED_TEST_SCOPE", "本轮只接通已批准的tutorial导入快照，其他项目仍需执行适配。", 409)
        env_repo = EnvironmentRepository(self.root, self.store)
        record, subject = env_repo._subject(import_id)
        if record["source_sha256"] != SOURCE_SHA or record["file_count"] != 22:
            fail("IMPORTED_TEST_SOURCE", "当前快照不在本轮执行范围，未启动测试。", 409)
        plan = PlanningRepository(self.root, self.store).get(import_id)
        environment = env_repo.get(import_id)
        if (not plan["current"] or not plan["binding_current"] or not environment["config"] or not environment["binding_current"]
                or plan["current"]["environment_revision"] != environment["configuration_revision"]
                or environment["config"]["test_path"] != "tests"):
            fail("IMPORTED_TEST_BINDING", "请先为当前项目保存有效环境，并形成绑定该环境的最新计划。", 409)
        require_execution(self.root)
        try:
            probe_image(self.root)
        except (OSError, ValueError, KeyError, IndexError, TypeError, subprocess.TimeoutExpired):
            fail("IMPORTED_TEST_ENVIRONMENT_UNAVAILABLE", "已准备的运行环境当前不可用，请恢复本机执行环境后刷新；未启动测试。", 409)
        config = environment["config"]
        plan_path = self.root / "runtime/d17/planning" / import_id / f'revision-{plan["current_revision"]:06d}.json'
        env_path = self.root / "runtime/d16/environments" / import_id / f'revision-{environment["configuration_revision"]:06d}.json'
        worker = lp.ordinary(self.root / "tools/d18_imported_tests/worker.py")
        binding = {"import_id": import_id, "project_id": subject["id"], "project_version": subject["row_version"],
            "source_sha256": record["source_sha256"], "plan_revision": plan["current_revision"],
            "plan_sha256": lp.digest(plan_path.read_bytes()), "environment_revision": environment["configuration_revision"],
            "environment_sha256": lp.digest(env_path.read_bytes()), "test_path": config["test_path"],
            "timeout_seconds": config["timeout_seconds"], "image_id": IMAGE, "worker_sha256": lp.digest(worker.read_bytes())}
        return record, subject, plan["current"], binding

    # 逐导入记录探测当前前置，ready不触发执行；旧质量任务责任也会阻止准入。
    def catalog(self):
        values = []
        for record in EnvironmentRepository(self.root, self.store).imports.items():
            row = {"import_id": record["id"], "project_id": record["project_id"], "project_name": record["name"],
                "project_version": None, "source_sha256": record["source_sha256"], "plan_revision": None,
                "environment_revision": None, "ready": False, "blocked_reason": None}
            try:
                _, subject, _, binding = self.inputs(record["id"])
                row.update(project_version=subject["row_version"], plan_revision=binding["plan_revision"],
                    environment_revision=binding["environment_revision"])
                if self.has_active() or old_responsibility(self.root):
                    row["blocked_reason"] = "已有质量任务活动或责任待核，暂不能发起。"
                else:
                    row["ready"] = True
            except StoreError as exc:
                row["blocked_reason"] = exc.message
            except Exception:
                row["blocked_reason"] = "固定环境或版本条件暂不可核，未启动测试。"
            values.append(row)
        return {"items": _safe_public(values)}

    # 封闭输入和精确版本先核，再在管理锁／导入锁下处理幂等与责任互斥，之后重核实际输入。
    # queued事件先落盘再启线程；启线程失败明确未创建资源，不重试旧业务。
    def admit(self, payload, key):
        if type(payload) is not dict or set(payload) not in (FIELDS, FIELDS | SUPPLEMENTAL_FIELDS):
            fail("IMPORTED_TEST_FIELDS", "请提交当前导入项目、源文件、计划和环境版本，不接受其他执行输入。")
        if type(payload["import_id"]) is not str or type(payload["expected_source_sha256"]) is not str:
            fail("IMPORTED_TEST_FIELDS", "导入项目和源摘要格式无效。")
        for field in ("expected_project_version", "expected_plan_revision", "expected_environment_revision"):
            if type(payload[field]) is not int or payload[field] < 1:
                fail("IMPORTED_TEST_VERSION", "项目、计划和环境版本须为正整数。")
        key_sha, request_sha = EnvironmentRepository(self.root, self.store)._key(key, "imported-test", payload)
        with self.lock, lp.LOCK:
            for job in self.jobs.values():
                if job["key_sha256"] == key_sha:
                    if job["request_sha256"] != request_sha:
                        fail("IDEMPOTENCY_CONFLICT", "同一请求标识已有不同内容。", 409)
                    return self.public(job), False
            if self.has_active() or old_responsibility(self.root):
                fail("IMPORTED_TEST_ACTIVE", "已有质量任务活动或责任待核，不能重复发起。", 409)
            record, subject, plan, binding = self.inputs(payload["import_id"])
            if any(payload[field] != binding[name] for field, name in (("expected_project_version", "project_version"),
                    ("expected_source_sha256", "source_sha256"), ("expected_plan_revision", "plan_revision"),
                    ("expected_environment_revision", "environment_revision"))):
                fail("IMPORTED_TEST_VERSION_CONFLICT", "项目、源码、计划或环境已变化，请刷新后重新发起。", 409)
            supplemental = None
            if "supplemental_plan_id" in payload:
                supplement, confirmation, supplement_binding = SupplementalRepository(self.root, self.store).admitted(
                    payload["supplemental_plan_id"], payload["expected_supplemental_sha256"], payload["confirmation_id"], binding)
                binding["supplemental"] = supplement_binding
                supplemental = (supplement, confirmation)
            source = self.root / "runtime/d15/imports" / record["id"] / "source"
            files = [{**item, "content_base64": base64.b64encode(lp.ordinary(source / item["path"]).read_bytes()).decode("ascii")} for item in record["files"]]
            job_id = "d18-" + uuid.uuid4().hex
            job = {"id": job_id, "workspace": self.store.workspace, "import_id": record["id"],
                "project_id": subject["id"], "project_name": record["name"], "source_sha256": binding["source_sha256"],
                "plan_revision": binding["plan_revision"], "environment_revision": binding["environment_revision"],
                "binding": binding, "producer_version": __version__, "status": "queued", "phase": "queued",
                "reason": None, "created_at": lp.utc(), "started_at": None, "finished_at": None, "summary": None,
                "cleanup": None, "report_url": None, "logs_url": None, "junit_url": None, "package_url": None,
                "key_sha256": key_sha, "request_sha256": request_sha, "seal": None, "result_sha256": None}
            job.update(cancel_requested_at=None, cancel_requested_order=None, cancel_outcome=None)
            if supplemental:
                job.update(supplemental_plan_id=supplemental[0]["id"], supplemental_summary=None)
            self.jobs[job_id] = job
            self.events[job_id] = threading.Event()
            self._update(job_id)
            args = (job_id, files, plan, supplemental) if supplemental else (job_id, files, plan)
            thread = threading.Thread(target=self._run, args=args, name=job_id, daemon=True)
            self.threads[job_id] = thread
            try:
                thread.start()
            except BaseException:
                self._update(job_id, status="error", phase="worker_not_started", finished_at=lp.utc(), reason="任务线程未启动，没有运行项目。",
                    cleanup={"cleanup_state": "not_created", "exit_confirmed": True, "removed": True, "responsibility_retained": False})
                fail("IMPORTED_TEST_WORKER", "任务线程未启动，没有运行项目。", 503)
            return self.public(self.jobs[job_id]), True

    # 先封存本次源／计划／补充确认，再进入受控运行；原运行回执与取消裁决结果分别存。
    # 未知或保留责任时禁止发布，已停止但报告失败记error并保留观察，不把报告故障改成业务通过。
    def _run(self, job_id, files, plan, supplemental=None):
        folder = self.base / job_id
        entered = False
        try:
            with self.lock:
                stopping = self.events[job_id].is_set()
                self._update(job_id, status="cancel_requested" if stopping else "running",
                    phase="normal_stop_requested" if stopping else "checking_environment_and_running", started_at=lp.utc())
                binding = deepcopy(self.jobs[job_id]["binding"])
            lp.save_new(folder / "original/inputs/binding.json", binding)
            lp.save_new(folder / "original/inputs/plan.json", plan)
            if supplemental:
                lp.save_new(folder / "original/inputs/supplemental-plan.json", supplemental[0])
                lp.save_new(folder / "original/inputs/supplemental-confirmation.json", supplemental[1])
                lp.save_new(folder / "original/supplemental" / SUITE_PATH, SUITE_BYTES)
            lp.save_new(folder / "original/inputs/source-files.json", [{key: item[key] for key in ("path", "bytes", "sha256")} for item in files])
            for item in files:
                raw = base64.b64decode(item["content_base64"], validate=True)
                if lp.digest(raw) != item["sha256"]:
                    raise ValueError("ADMITTED_SOURCE_CHANGED")
                lp.save_new(folder / "original/source" / item["path"], raw)
            from .imported_test_runtime import execute
            entered = True
            raw_result = execute(self.root, folder, binding, files, self.events[job_id])
            lp.save_new(folder / "runtime-result.json", raw_result)
            with self.lock:
                result, cancel_outcome = resolve_cancel(raw_result, self.jobs[job_id])
            lp.save_new(folder / "quality-result.json", result)
            cleanup = {key: result["cleanup"].get(key) for key in ("cleanup_state", "exit_confirmed", "removed", "responsibility_retained")}
            with self.lock:
                self._update(job_id, phase="saving_report", summary=result.get("summary"), cleanup=cleanup,
                    result_sha256=lp.digest((folder / "quality-result.json").read_bytes()), cancel_outcome=cancel_outcome,
                    **({"supplemental_summary": result.get("supplemental_summary")} if supplemental else {}))
            if result["status"] == "execution_unknown" or cleanup["responsibility_retained"]:
                with self.lock:
                    self._update(job_id, status="execution_unknown", phase="responsibility_retained", reason=result.get("reason") or "原执行资源尚未核清，保留责任。")
                return
            seal = publish(folder, self.jobs[job_id], result)
            prefix = "/api/imported-tests/" + job_id
            with self.lock:
                final_result, final_cancel_outcome = resolve_cancel(result, self.jobs[job_id])
                reason = final_result.get("reason")
                if final_cancel_outcome == "completion_observed_before_request":
                    reason = "执行结束已先确认，本次停止请求未改变已结束执行。" if reason is None else reason
                self._update(job_id, status=final_result["status"], phase="finished", finished_at=lp.utc(), reason=reason, seal=seal,
                    cancel_outcome=final_cancel_outcome,
                    report_url=prefix + "/report", logs_url=prefix + "/logs", package_url=prefix + "/package",
                    junit_url=prefix + "/junit" if "original/tests/junit.xml" in seal["files"] else None)
        except BaseException as exc:
            try:
                lp.save_new(folder / ("failure-" + uuid.uuid4().hex + ".json"), {"recorded_at": lp.utc(),
                    "failure_type": type(exc).__name__, "runtime_entered": entered, "message": str(exc)[:1000]})
                with self.lock:
                    current_cleanup = self.jobs[job_id].get("cleanup")
                    retained = entered and not current_cleanup or bool(current_cleanup and current_cleanup["responsibility_retained"])
                    changes = {"status": "execution_unknown" if retained else "error", "phase": "responsibility_retained" if retained else "report_or_preparation_error",
                        "finished_at": None if retained else lp.utc(), "reason": "执行或收尾未核清，保留原件与责任。" if retained else "准备或报告处理失败，原始观察保留。"}
                    if not entered:
                        changes["cleanup"] = {"cleanup_state": "not_created", "exit_confirmed": True, "removed": True, "responsibility_retained": False}
                    self._update(job_id, **changes)
            except BaseException:
                self.corrupt = True

    # 首次取消先耐久记录时刻和单调次序再置Event；重复请求不改第一次锁存事实。
    def cancel(self, job_id, payload, key):
        if type(payload) is not dict or payload:
            fail("IMPORTED_TEST_CANCEL_FIELDS", "取消请求只接受空正文。")
        EnvironmentRepository(self.root, self.store)._key(key, "cancel:" + job_id, payload)
        with self.lock:
            if job_id not in self.jobs:
                fail("IMPORTED_TEST_NOT_FOUND", "没有这个导入项目测试任务。", 404)
            if self.jobs[job_id]["status"] in {"queued", "running", "cancel_requested"}:
                if self.jobs[job_id]["status"] != "cancel_requested":
                    self._update(job_id, status="cancel_requested", phase="normal_stop_requested", cancel_requested_at=lp.utc(),
                        cancel_requested_order=time.monotonic(), reason="已请求正常停止；实际退出及清理仍需确认。")
                self.events[job_id].set()
            return self.public(self.jobs[job_id])

    # 下载重核整包、精确成员集合及逐成员摘要；任何不符暂停提供材料，不在现场修补旧包。
    def download(self, job_id, kind):
        with self.lock:
            if not JOB_ID.fullmatch(job_id) or job_id not in self.jobs:
                fail("IMPORTED_TEST_NOT_FOUND", "没有这个导入项目测试任务。", 404)
            job = self.jobs[job_id]
            if not job.get("seal"):
                fail("IMPORTED_TEST_REPORT_NOT_READY", "本次资料尚未封存，请先查看任务状态。", 409)
            try:
                raw = lp.ordinary(self.base / job_id / "customer.zip").read_bytes()
                seal = job["seal"]
                if lp.digest(raw) != seal["archive_sha256"] or not scan_archive_bytes(raw)["portability_passed"]:
                    raise ValueError("PACKAGE_CHANGED")
                with zipfile.ZipFile(BytesIO(raw)) as bundle:
                    if len(bundle.namelist()) != len(set(bundle.namelist())) or set(bundle.namelist()) != set(seal["files"]):
                        raise ValueError("MEMBERS_CHANGED")
                    if any(lp.digest(bundle.read(name)) != digest for name, digest in seal["files"].items()):
                        raise ValueError("MEMBER_CHANGED")
                    return raw if kind == "package" else bundle.read({"report": "report.md", "logs": "logs.txt", "junit": "original/tests/junit.xml"}[kind])
            except Exception:
                fail("IMPORTED_TEST_PACKAGE_CHANGED", "报告或原件摘要校验未通过，已暂停下载并保留内部材料。", 409)


# 每个服务实例在专用锁下只创建一个管理器，恢复责任不会因重复构造被跳过。
def manager_for(server):
    with server.imported_test_manager_lock:
        if server.imported_test_manager is None:
            server.imported_test_manager = ImportedTestManager(server.root, server.store)
        return server.imported_test_manager


# 只接本接口且拒绝附加查询参数；创建与服务停止／其他执行器共用准入锁，取消和下载独立处理。
def imported_test_routes(handler, path, query):
    base = "/api/imported-tests"
    if path != base and not path.startswith(base + "/"):
        return False
    if query:
        fail("IMPORTED_TEST_QUERY", "导入项目测试接口不接受额外查询参数。")
    manager = manager_for(handler.server)
    if path == base + "/catalog" and handler.command == "GET":
        handler.send_json(200, manager.catalog())
        return True
    if path == base:
        if handler.command == "GET":
            handler.send_json(200, {"items": manager.list()})
            return True
        if handler.command == "POST":
            payload = handler.read_body(maximum=65536)
            with handler.server.execution_admission_lock:
                if handler.server.stopping:
                    fail("STOPPING", "控制台正在停止，不能创建新任务。", 503)
                from .project_tests import manager_for as old_manager
                from .execution_routes import manager_for as native_manager
                if old_manager(handler.server).has_active() or native_manager(handler.server).has_active():
                    fail("OTHER_EXECUTION_ACTIVE", "已有任务活动或责任待核，暂不能发起新测试。", 409)
                job, created = manager.admit(payload, handler.headers.get("Idempotency-Key"))
            handler.send_json(202 if created else 200, job)
            return True
    parts = path.removeprefix(base + "/").split("/")
    if len(parts) == 1 and handler.command == "GET":
        handler.send_json(200, manager.detail(parts[0]))
        return True
    if len(parts) == 2:
        if parts[1] == "cancel" and handler.command == "POST":
            handler.send_json(200, manager.cancel(parts[0], handler.read_body(maximum=4096), handler.headers.get("Idempotency-Key")))
            return True
        if parts[1] in {"report", "logs", "junit", "package"} and handler.command == "GET":
            kind = parts[1]
            raw = manager.download(parts[0], kind)
            mime, filename = {"report": ("text/markdown; charset=utf-8", "imported-test-report.md"),
                "logs": ("text/plain; charset=utf-8", "imported-test-logs.txt"), "junit": ("application/xml; charset=utf-8", "junit.xml"),
                "package": ("application/zip", "imported-test-evidence.zip")}[kind]
            handler.send_bytes(200, raw, mime, filename=filename)
            return True
    fail("IMPORTED_TEST_ROUTE", "导入项目测试接口不存在。", 404)
