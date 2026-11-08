# 跟进用证据只读投影：JUnit观察、平台报告问题及材料声明缺口分别保留，来源不完整不得参与确定比较。
"""Read-only evidence projections for issue follow-up and bounded run comparison.

These projections never update a source job, material plan, or its verdict.
They deliberately keep declaration gaps separate from observed task failures.
"""
from __future__ import annotations

import base64
from copy import deepcopy
from datetime import datetime
from io import BytesIO
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET
import zipfile

from . import imported_tests as it, imported_test_runtime as rt, local_projects as lp
from .material_review_plans import MaterialReviewPlanRepository
from .project_environments import EnvironmentRepository, read_record
from .project_planning import PlanningRepository
from .store import StoreError
from .supplemental_planning import SupplementalRepository
from tools.delivery_guard import scan_archive_bytes

LIMITATIONS = ["问题说明与对比是原记录的派生观察，不改写旧结果。",
    "记录修复说明不等于修复已核实；新运行与材料补充应另有原件。",
    "同一源码的复测不能证明目标源码已经修复；平台版本变化单独列示。",
    "已有用例通过不关闭独立业务依据、覆盖范围或材料真实性的缺口。"]
DIMENSIONS = (("project_id", "项目"), ("import_id", "导入快照"), ("source_sha256", "源码摘要"),
    ("project_version", "项目登记版本"), ("plan_revision", "原计划版本"), ("plan_sha256", "原计划摘要"),
    ("environment_revision", "环境版本"), ("environment_sha256", "环境摘要"),
    ("image_id", "执行镜像"), ("test_path", "测试目录"), ("timeout_seconds", "时限"),
    ("worker_sha256", "工作器摘要"), ("suite_sha256", "补充套件摘要"),
    ("supplemental_definition_sha256", "补充方案内容摘要"))
RUN_FIELDS = ("id", "created_at", "finished_at", "producer_version", "project_id", "import_id", "source_sha256",
    "project_version", "plan_revision", "plan_sha256", "environment_revision", "environment_sha256", "image_id",
    "worker_sha256", "suite_sha256", "supplemental_plan_id", "supplemental_plan_sha256", "supplemental_definition_sha256", "confirmation_id",
    "test_path", "timeout_seconds", "status", "phase", "summary", "cleanup",
    "report_available", "evidence_ready", "cases", "source_refs", "limitations", "diagnostics", "report_issue")


# 这里摘要的是规范派生对象，不是任一单独原文件的SHA。
def digest(value):
    return lp.digest(lp.encoded(value))


# 为派生问题／缺口加完整性封印，不回写其引用的生产者原件。
def sealed(value):
    return {**value, "sha256": digest(value)}


# 按明确输入关系派生稳定展示ID；不同任务／来源版本不能仅凭标题合并。
def _identifier(prefix, *parts):
    return prefix + digest(list(parts))[:32]


# 复用导入测试的公开路径投影，内部原件仍保留原字节。
def _safe(value):
    return it._safe_public(value)


# 读有界普通原文件并把相对根路径与原SHA登记到来源列表；文件缺失不补默认内容。
def _read(root, path, label, refs, maximum=2 * 1024 * 1024):
    path = lp.ordinary(Path(path))
    if not path.is_file() or path.stat().st_size > maximum:
        raise ValueError("EVIDENCE_FILE_MISSING_OR_LIMIT")
    raw = path.read_bytes()
    if len(raw) > maximum:
        raise ValueError("EVIDENCE_FILE_LIMIT")
    refs.append({"label": label, "path": path.relative_to(root).as_posix(), "sha256": lp.digest(raw)})
    return raw


# 统一使用拒绝重复键／非有限数的实际生产解析契约。
def _json(raw):
    return rt.strict_json(raw)


# 有界JUnit拒绝DTD／ENTITY，classname＋name须唯一且每case最多一种非通过结局。
# 空case集合不是零问题，视为缺可比较原件。
def _cases(raw):
    if not raw or len(raw) > 2 * 1024 * 1024 or b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
        raise ValueError("JUNIT_UNAVAILABLE_OR_UNSUPPORTED")
    try:
        tree = ET.fromstring(raw)
    except (ET.ParseError, ValueError) as exc:
        raise ValueError("JUNIT_INVALID") from exc
    if tree.tag not in {"testsuite", "testsuites"}:
        raise ValueError("JUNIT_ROOT")
    rows, identities = [], set()
    for item in tree.iter("testcase"):
        classname, name = item.get("classname"), item.get("name")
        if (not isinstance(classname, str) or not isinstance(name, str) or not name or not classname
                or max(len(classname), len(name)) > 1024 or len(rows) >= 4096):
            raise ValueError("JUNIT_CASE_IDENTITY")
        identity = (classname, name)
        if identity in identities:
            raise ValueError("JUNIT_DUPLICATE_CASE_IDENTITY")
        identities.add(identity)
        outcomes = [tag for tag in ("failure", "error", "skipped") for _ in item.findall(tag)]
        if len(outcomes) > 1:
            raise ValueError("JUNIT_AMBIGUOUS_CASE_OUTCOME")
        outcome = {"failure": "failed", "error": "errors", "skipped": "skipped"}.get(outcomes[0], "passed") if outcomes else "passed"
        rows.append({"key": _identifier("case-", *identity), "classname": _safe(classname), "name": _safe(name), "outcome": outcome})
    if not rows:
        raise ValueError("JUNIT_NO_CASES")
    return sorted(rows, key=lambda item: item["key"])


# 逐case按真实outcome重算四类与总数，不能直接信任已存汇总数字。
def _counts(rows):
    return {**{name: sum(row["outcome"] == name for row in rows) for name in ("passed", "failed", "errors", "skipped")}, "total": len(rows)}


# 有seal才接客户包，核实际ZIP及精确成员集，包内JUnit必须等于执行原件；无包不伪造链接。
def _archive(root, folder, job, xml, refs):
    if not job.get("seal"):
        if any(job.get(field) is not None for field in ("report_url", "logs_url", "junit_url", "package_url")):
            raise ValueError("REPORT_LINK_WITHOUT_SEAL")
        return False
    raw = _read(root, folder / "customer.zip", "客户结果包", refs, 16 * 1024 * 1024)
    seal = job["seal"]
    if lp.digest(raw) != seal["archive_sha256"] or not scan_archive_bytes(raw)["portability_passed"]:
        raise ValueError("REPORT_ARCHIVE_CHANGED")
    with zipfile.ZipFile(BytesIO(raw)) as archive:
        if len(archive.namelist()) != len(set(archive.namelist())) or set(archive.namelist()) != set(seal["files"]):
            raise ValueError("REPORT_MEMBERS_CHANGED")
        if any(lp.digest(archive.read(name)) != expected for name, expected in seal["files"].items()):
            raise ValueError("REPORT_MEMBER_CHANGED")
        if archive.read("original/tests/junit.xml") != xml or not archive.read("report.md"):
            raise ValueError("REPORT_ORIGINAL_DISAGREES")
    return True


# 仅读协调器已有任务，不创建管理器或续跑；原版worker、源码、计划／环境、原回执、日志及JUnit逐层核。
# 失败时清除未核的用例／汇总／清理投影，保留诊断，不用半截元数据支持通过或比较。
def read_run(root, folder, job, expected_workspace):
    """Read a coordinator's existing job; no manager construction or execution."""
    root, folder = Path(root).resolve(), Path(folder)
    refs, diagnostics = [], []
    binding = job.get("binding") if type(job.get("binding")) is dict else {}
    value = {key: deepcopy(job.get(key)) for key in ("id", "created_at", "finished_at", "producer_version", "project_id", "import_id",
        "source_sha256", "plan_revision", "environment_revision", "status", "phase", "summary", "cleanup")}
    for key in ("project_version", "plan_sha256", "environment_sha256", "image_id", "worker_sha256", "test_path", "timeout_seconds"):
        value[key] = binding.get(key)
    supplemental = binding.get("supplemental") if type(binding.get("supplemental")) is dict else {}
    value.update(suite_sha256=supplemental.get("suite_sha256"), report_available=False,
                 evidence_ready=False, cases=[], source_refs=refs, limitations=list(LIMITATIONS), diagnostics=diagnostics, report_issue=False)
    value.update(supplemental_plan_id=supplemental.get("plan_id"), supplemental_plan_sha256=supplemental.get("plan_sha256"), supplemental_definition_sha256=None,
                 confirmation_id=supplemental.get("confirmation_id"))
    try:
        if job.get("workspace") != expected_workspace or job.get("id") != folder.name or not it.JOB_ID.fullmatch(folder.name):
            raise ValueError("JOB_WORKSPACE_OR_IDENTITY")
        if "supplemental" in binding and type(binding["supplemental"]) is not dict:
            raise ValueError("SUPPLEMENTAL_BINDING_INVALID")
        events = sorted((folder / "events").glob("*.json"))
        if not events:
            raise ValueError("JOB_EVENTS_MISSING")
        _read(root, events[-1], "原任务状态", refs)
        if job.get("status") not in it.TERMINAL:
            raise ValueError("JOB_NOT_TERMINAL")
        raw_binding = _read(root, folder / "original/inputs/binding.json", "执行输入绑定", refs)
        if _json(raw_binding) != binding:
            raise ValueError("JOB_INPUT_BINDING_CHANGED")
        for key in ("project_id", "import_id", "source_sha256", "plan_revision", "environment_revision"):
            if job.get(key) != binding.get(key):
                raise ValueError("JOB_BINDING_DISAGREEMENT")
        version = job.get("producer_version")
        if type(version) is not str or not re.fullmatch(r"\d+\.\d+\.\d+rc\d+", version):
            raise ValueError("PRODUCER_VERSION_MISSING")
        candidates = sorted((root / "runtime").glob("d*/baselines/product-console-" + version + ".json"))
        if not candidates:
            raise ValueError("PRODUCER_BASELINE_MISSING")
        baseline_path = candidates[0]
        baseline_raw = _read(root, baseline_path, "执行版冻结基线", refs)
        checksum = lp.ordinary(Path(str(baseline_path) + ".sha256")).read_text(encoding="ascii").strip()
        if checksum != lp.digest(baseline_raw) + "  " + baseline_path.name:
            raise ValueError("PRODUCER_BASELINE_DIGEST")
        baseline = _json(baseline_raw)
        worker_path = "tools/d18_imported_tests/worker.py"
        release = root / "releases" / ("product-console-" + version)
        archived_worker = _read(root, release / worker_path, "执行版工作器原件", refs)
        if (baseline.get("version") != version or baseline["files"].get(worker_path) != binding["worker_sha256"]
                or lp.digest(archived_worker) != binding["worker_sha256"]):
            raise ValueError("FROZEN_WORKER_BINDING")
        source_raw = _read(root, folder / "original/inputs/source-files.json", "原源码清单", refs)
        entries = _json(source_raw)
        if lp.digest(lp.encoded(entries)) != binding["source_sha256"]:
            raise ValueError("SOURCE_INVENTORY_DISAGREEMENT")
        files = []
        for entry in entries:
            name = lp.safe_path(entry["path"])
            raw = _read(root, folder / "original/source" / name, "导入源码 " + name, refs, 1024 * 1024)
            files.append({**entry, "content_base64": base64.b64encode(raw).decode("ascii")})
        expected = rt.validate_input(binding, files)
        original_names = {path.relative_to(folder / "original/source").as_posix() for path in (folder / "original/source").rglob("*") if path.is_file()}
        if original_names != {entry["path"] for entry in entries}:
            raise ValueError("SOURCE_FILE_SET_CHANGED")
        plan_raw = _read(root, folder / "original/inputs/plan.json", "本次原计划快照", refs)
        plan = _json(plan_raw)
        canonical_plan = root / "runtime/d17/planning" / binding["import_id"] / f'revision-{binding["plan_revision"]:06d}.json'
        canonical_environment = root / "runtime/d16/environments" / binding["import_id"] / f'revision-{binding["environment_revision"]:06d}.json'
        for path, checksum, label in ((canonical_plan, binding["plan_sha256"], "原计划版本"), (canonical_environment, binding["environment_sha256"], "环境版本")):
            body = _read(root, path, label, refs)
            if lp.digest(body) != checksum:
                raise ValueError("PLAN_OR_ENVIRONMENT_SOURCE_CHANGED")
            saved = read_record(path)
            if any(saved.get(key) != binding.get(key) for key in ("project_id", "project_version", "source_sha256", "import_id")):
                raise ValueError("PLAN_OR_ENVIRONMENT_BINDING")
            if path == canonical_plan:
                from .project_planning import public
                if public(saved) != plan:
                    raise ValueError("PLAN_SNAPSHOT_DISAGREES")
        result_raw = _read(root, folder / "quality-result.json", "原质量观察", refs)
        if lp.digest(result_raw) != job.get("result_sha256"):
            raise ValueError("RESULT_ORIGINAL_CHANGED")
        result = _json(result_raw)
        if result.get("summary") != job.get("summary") or not it._terminal_cleanup(folder, job):
            raise ValueError("RESULT_OR_CLEANUP_DISAGREES")
        _read(root, folder / "original/tests/container-receipt.json", "执行与收尾回执", refs)
        worker_raw = _read(root, folder / "original/tests/worker-receipt.json", "工作器原回执", refs, 8 * 1024 * 1024)
        worker = _json(worker_raw)
        decoded = rt.validate_worker(worker, expected)
        if (not decoded["source_matches"] or worker["application_origin"] != "/tmp/project/flaskr/__init__.py"
                or not worker["dependency_ready"] or not worker["children_exit_confirmed"] or worker["error"] is not None
                or worker["stop_reason"] is not None or worker["collection"] is None or worker["collection"]["exit_code"] != 0
                or worker["test"] is None or worker["test"]["exit_code"] not in (0, 1)):
            raise ValueError("WORKER_OBSERVATION_NOT_COMPARABLE")
        xml = _read(root, folder / "original/tests/junit.xml", "本次JUnit原件", refs)
        if xml != decoded["junit"]:
            raise ValueError("JUNIT_WORKER_BYTES_DISAGREE")
        for filename, phase, channel in (("stdout.log", "test", "stdout"), ("stderr.log", "test", "stderr"),
                ("collection-stdout.log", "collection", "stdout"), ("collection-stderr.log", "collection", "stderr")):
            if _read(root, folder / "original/tests" / filename, "本次日志 " + filename, refs) != decoded[phase][channel]:
                raise ValueError("LOG_WORKER_BYTES_DISAGREE")
        rows = _cases(xml)
        counts = _counts(rows)
        if counts != job.get("summary") or (worker["test"]["exit_code"] == 0) != (counts["failed"] + counts["errors"] == 0):
            raise ValueError("JUNIT_COUNTS_OR_EXIT_DISAGREE")
        if "supplemental" in binding:
            payload = it.supplemental_payload(folder, job, result)
            saved_supplement = _json(payload["supplemental-plan.json"])
            value["supplemental_definition_sha256"] = digest({key: item for key, item in saved_supplement.items() if key not in {"id", "created_at", "sha256"}})
            for name, label in (("supplemental-plan.json", "补充计划原件"), ("supplemental-confirmation.json", "采用确认原件")):
                _read(root, folder / "original/inputs" / name, label, refs)
        report = _archive(root, folder, job, xml, refs)
        failures = sorted(folder.glob("failure-*.json"))
        if len(failures) > 20:
            raise ValueError("FAILURE_RECORD_LIMIT")
        report_failure = False
        for path in failures:
            failure = _json(_read(root, path, "原处理异常记录", refs))
            if failure.get("runtime_entered") is True and failure.get("message") in {"CUSTOMER_HOST_PATH_DENIED", "CUSTOMER_PACKAGE_PATH_GATE"}:
                report_failure = True
        value.update(cases=rows, report_available=report, evidence_ready=True,
            report_issue=(job["status"] == "error" and job.get("phase") == "report_or_preparation_error"
                and result.get("status") == "completed" and report_failure and not report))
        if job["status"] == "completed" and (result.get("status") != "completed" or not report):
            raise ValueError("COMPLETED_JOB_WITHOUT_REPORT")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, StoreError, zipfile.BadZipFile):
        # Partial raw metadata remains visible only as unverified history. It
        # cannot supply a case outcome, a report success, or a comparison.
        value.update(evidence_ready=False, cases=[], report_available=False, report_issue=False, summary=None, cleanup=None)
        diagnostics.append("原件、来源绑定、实际JUnit或收尾信息不完整/不一致，本条不得用于确认复测结果。")
    value = _safe({key: value.get(key) for key in RUN_FIELDS})
    # 该SHA绑定已核且公开化的整份来源投影；每个原文件的SHA仍在source_refs，不得混称。
    value["evidence_sha256"] = digest(value)
    return value


# 问题来源、预期／实际、范围及建议跟进分别保存；一个失败观察不推断完整业务影响。
def _issue(identity, *, kind, title, explanation, expected, actual, next_action, scope, refs, job_id=None):
    return sealed({"id": _identifier("fi-", *identity), "kind": kind, "title": title, "explanation": explanation,
        "expected": expected, "actual": actual, "next_action": next_action, "scope": scope,
        "source_refs": deepcopy(refs), "job_id": job_id})


# 缺口独立于失败，未盘点／未覆盖不能混算成0问题或已修复。
def _gap(identity, title, explanation, refs, next_action):
    return sealed({"id": _identifier("fg-", *identity), "title": title, "explanation": explanation,
                   "source_refs": deepcopy(refs), "next_action": next_action})


# 按工作区、项目和导入快照筛真实任务，区分测试失败、平台报告失败及执行责任问题。
# 已有计划／补充用例的历史限制仍作为缺口列出，实际用例通过不能替它们结案。
def _quality_catalog(root, store, subject, record):
    jobs, issues, gaps = [], [], []
    base = lp.ordinary(root / "runtime/d18/jobs")
    folders = list(base.iterdir()) if base.exists() else []
    if len(folders) > 200:
        raise StoreError("FOLLOWUP_JOB_LIMIT", "任务数量超出本轮回读上界，需要维护后再整理。", 409)
    for folder in folders:
        if not folder.is_dir() or not it.JOB_ID.fullmatch(folder.name):
            continue
        try:
            job, _, _ = it.event_state(folder)
        except (OSError, ValueError, KeyError, TypeError, StoreError):
            gaps.append(_gap((subject["id"], folder.name, "unassigned"), "任务原件存在待核项",
                "某份任务事件无法完整校验，无法可靠归属或读取结果；不据此补造通过。", [], "核对原任务事件和摘要后再整理。"))
            continue
        if job.get("workspace") != store.workspace or job.get("project_id") != subject["id"] or job.get("import_id") != record["id"]:
            continue
        run = read_run(root, folder, job, store.workspace)
        jobs.append(run)
        if not run["evidence_ready"]:
            gaps.append(_gap((subject["id"], run["id"], "evidence"), "任务事实尚不能用于复测对比",
                "本任务尚未结束或原件/绑定不完整；既有显示值不能代替本次可核验事实。", run["source_refs"], "先核清原任务及执行责任，再补全证据。"))
        if run["report_issue"]:
            issues.append(_issue((subject["id"], run["id"], "report"), kind="platform_report", title="测试已结束，报告生成未完成",
                explanation="本次测试观察与报告交付是两个事实：原JUnit记录通过，报告封包时受到路径校验拒绝。",
                expected="保留真实运行原件并生成通过交付校验的本次报告与结果包。",
                actual=f"本次{run['summary']['total']}条JUnit记录已核；原任务仍为error且无可用报告。",
                next_action="记录平台报告处理修订及其依据，并通过新的独立运行核对报告是否恢复；不要将其记为目标业务修复。",
                scope="平台报告处理；不说明目标业务存在缺陷。", refs=run["source_refs"], job_id=run["id"]))
        elif run["evidence_ready"] and any(case["outcome"] in {"failed", "errors"} for case in run["cases"]):
            for case in run["cases"]:
                if case["outcome"] not in {"failed", "errors"}:
                    continue
                issues.append(_issue((subject["id"], run["id"], case["key"]), kind="test_observation", title="用例出现失败或错误观察",
                    explanation="原JUnit记录了本项未通过；失败原因和业务影响仍需依据用例与实际日志核对。",
                    expected="按该版本已确认的测试预期执行并保留原件。", actual=case["classname"] + " · " + case["name"] + "：" + case["outcome"],
                    next_action="核对原用例预期、实际日志和输入；有修复时以新版本及新运行复测。",
                    scope="仅该任务及该用例的观察，不扩成完整业务结论。", refs=run["source_refs"], job_id=run["id"]))
        elif run["status"] in {"error", "cancelled", "execution_unknown"}:
            issues.append(_issue((subject["id"], run["id"], "execution"), kind="execution_followup", title="任务执行或处理仍需跟进",
                explanation="原任务记录未给出可交付的完整成功结果，需区分执行、报告和收尾原因。",
                expected="只有完整事实支持时才能确认本次执行和交付结果。", actual="原任务状态：" + str(run["status"]),
                next_action="核对原件和未完成条件，保留旧状态；需要再次执行时单独发起新任务。",
                scope="平台任务处理；不自动认定目标缺陷。", refs=run["source_refs"], job_id=run["id"]))
    try:
        planning = PlanningRepository(root, store).get(record["id"])
        selected = planning.get("current")
        if selected:
            path = root / "runtime/d17/planning" / record["id"] / f'revision-{selected["revision"]:06d}.json'
            refs = []
            _read(root, path, "历史画像与计划原件", refs)
            analysis = selected["analysis"]
            for scenario in analysis["plan"]["scenarios"]:
                unknowns = scenario.get("unknowns", [])
                if unknowns:
                    gaps.append(_gap((subject["id"], "planning", selected["revision"], scenario["id"]),
                        "原计划待核：" + scenario["title"], "保存计划时列出的缺口：" + "；".join(unknowns) + " 当前运行观察另列，原计划不回写为已覆盖。",
                        refs, "补充独立要求、适用性或实际覆盖依据；已有用例结果不自动关闭此项。"))
            for index, text in enumerate(analysis["plan"].get("common_gaps", [])):
                gaps.append(_gap((subject["id"], "planning-common", selected["revision"], index), "原计划共同缺口",
                    "保存计划时列出的缺口：" + text + " 当前运行观察另列，原计划不回写为已覆盖。", refs, "取得有来源的材料后另建计划修订，原缺口历史保留。"))
        else:
            gaps.append(_gap((subject["id"], "no-planning"), "尚无可读的项目画像计划", "未形成可用于整理覆盖缺口的当前计划。", [], "先形成有来源的项目画像和适用计划。"))
    except (OSError, ValueError, KeyError, TypeError, StoreError):
        gaps.append(_gap((subject["id"], "planning-unavailable"), "项目计划原件待核", "原画像计划无法完整读取，未将缺口补成已覆盖。", [], "恢复原件及对应冻结规则后再回读。"))
    if record["id"] == it.IMPORT_ID:
        try:
            saved = SupplementalRepository(root, store).list(record["id"])
            for item in saved["items"]:
                plan = item["plan"]
                refs = []
                path = root / "runtime/d20/supplemental" / record["id"] / (plan["id"] + ".json")
                _read(root, path, "补充计划原件", refs)
                for index, text in enumerate(plan["limitations"]):
                    gaps.append(_gap((subject["id"], plan["id"], index), "补充场景范围与覆盖缺口", text, refs, "确认新增业务依据和适用方法后另建方案；本次采用和通过不关闭原限制。"))
        except (OSError, ValueError, KeyError, TypeError, StoreError):
            gaps.append(_gap((subject["id"], "supplement-unavailable"), "补充计划原件待核", "补充计划或所需冻结规则无法完整核验，不能补为已覆盖。", [], "保留原计划及确认，核对对应版本。"))
    return sorted(jobs, key=lambda row: (str(row["created_at"] or ""), row["id"]), reverse=True), issues, gaps


# 材料候选及未提及方向只形成待核缺口，不据操作者取舍升级为目标已发现问题。
def _material_catalog(root, store, subject):
    issues, gaps = [], []
    repo = MaterialReviewPlanRepository(store, root)
    try:
        plans = repo.list(subject["id"])
    except (OSError, ValueError, KeyError, TypeError, StoreError):
        return [], [], [_gap((subject["id"], "material-unavailable"), "材料计划原件待核",
            "材料来源、计划或冻结分析规则无法完整复核，不能把缺资料当作没有问题。", [], "保留原材料和取舍记录，核对对应版本后再整理。")]
    for plan in plans:
        refs = [{"label": "材料候选计划（内容封印）", "path": "api/material-review-plans/" + plan["id"], "sha256": plan["integrity_sha256"]}]
        analysis = plan["analysis"]
        for candidate in analysis["candidates"]:
            source_refs = refs + [{"label": "提供者材料 " + source["material_id"],
                                  "path": "api/material-review-plans/" + plan["id"] + "#" + source["material_id"],
                                  "sha256": source["sha256"]} for source in candidate["source_refs"]]
            explanation = candidate["reason"] + " " + "；".join(candidate["gaps"])
            gaps.append(_gap((subject["id"], plan["id"], candidate["id"]), "材料待核：" + candidate["title"],
                explanation, source_refs, "；".join(candidate["questions"] + candidate["required_evidence"])))
        for index, text in enumerate(analysis["gaps"]):
            gaps.append(_gap((subject["id"], plan["id"], "common", index), "材料来源与范围缺口", text, refs, "另提交可追溯材料或核实记录，旧材料与缺口保留。"))
        for item in analysis["coverage"]:
            if item["status"] == "not_mentioned":
                gaps.append(_gap((subject["id"], plan["id"], "coverage", item["id"]), "材料未覆盖：" + item["title"], item["reason"], refs,
                    "确认该方向是否适用，并在适用时补充材料；未提及不能当作不适用或已通过。"))
    if not plans:
        gaps.append(_gap((subject["id"], "no-material-plan"), "尚无材料计划", "缺少可用于形成候选和缺口的材料计划。", [], "提交有来源的材料并生成候选计划。"))
    return [], issues, gaps


# 质量项目与独立资产分流，来源歧义或不支持适配保留缺口，不把历史入口关闭解释成无问题。
def build_catalog(root, store, subject_id):
    root = Path(root).resolve()
    subject = next((item for item in store.subjects() if item["id"] == subject_id), None)
    if subject is None:
        raise StoreError("FOLLOWUP_SUBJECT", "当前工作区没有这个项目或资产。", 404)
    public_subject = {key: subject[key] for key in ("id", "kind", "name", "row_version", "revision")}
    import_id = None
    if subject["kind"] == "asset_group":
        jobs, issues, gaps = _material_catalog(root, store, subject)
    else:
        try:
            records = EnvironmentRepository(root, store).imports.items()
        except (OSError, ValueError, KeyError, TypeError, StoreError):
            return sealed(_safe({"subject": public_subject, "import_id": None, "jobs": [], "issues": [],
                "gaps": [_gap((subject_id, "import-unavailable"), "导入来源原件待核", "无法完整回读导入来源；当前不提供通过结果或复测结论。", [],
                    "保留原导入记录，核对来源与绑定后再整理。")], "limitations": LIMITATIONS}))
        selected = [row for row in records if row["project_id"] == subject_id]
        if len(selected) > 1:
            raise StoreError("FOLLOWUP_IMPORT_AMBIGUOUS", "同一项目关联了多份导入快照，需明确范围后再对比。", 409)
        if selected and selected[0]["id"] == it.IMPORT_ID:
            import_id = selected[0]["id"]
            jobs, issues, gaps = _quality_catalog(root, store, subject, selected[0])
        else:
            jobs, issues = [], []
            gaps = [_gap((subject_id, "unsupported-source"), "当前来源尚未接入复测对比", "本轮仅接入已导入源码任务和独立材料计划，其他历史资料仍在原入口保留。", [], "按来源和版本完成实际任务适配后再比较。")]
    return sealed(_safe({"subject": public_subject, "import_id": import_id, "jobs": jobs,
        "issues": issues, "gaps": gaps, "limitations": LIMITATIONS}))


# 逐一比较源码、环境、计划、执行器、套件及用例身份集合，缺必需值不能靠None相等得到可比结论。
# 平台版本差异单列；报告恢复、观察一致和观察变化都不自动意味着目标代码已修复。
def compare_runs(left, right):
    dimensions = [{"key": key, "label": label, "before": left.get(key), "after": right.get(key), "equal": left.get(key) == right.get(key)} for key, label in DIMENSIONS]
    dimensions.append({"key": "producer_version", "label": "平台执行版本", "before": left.get("producer_version"), "after": right.get("producer_version"), "equal": left.get("producer_version") == right.get("producer_version")})
    dimensions.append({"key": "supplemental_plan_sha256", "label": "补充计划记录摘要", "before": left.get("supplemental_plan_sha256"), "after": right.get("supplemental_plan_sha256"), "equal": left.get("supplemental_plan_sha256") == right.get("supplemental_plan_sha256")})
    left_cases, right_cases = left.get("cases", []), right.get("cases", [])
    a, b = {row["key"]: row for row in left_cases}, {row["key"]: row for row in right_cases}
    shared = [{"key": key, "classname": a[key]["classname"], "name": a[key]["name"], "before": a[key]["outcome"], "after": b[key]["outcome"]} for key in sorted(a.keys() & b.keys())]
    cases = {"shared": shared, "added": [b[key] for key in sorted(b.keys() - a.keys())], "removed": [a[key] for key in sorted(a.keys() - b.keys())]}
    reasons = []
    if left.get("id") == right.get("id"):
        reasons.append("两侧是同一次任务，不构成新复测。")
    if not left.get("evidence_ready") or not right.get("evidence_ready"):
        reasons.append("至少一侧原件或结果尚不能完整核验。")
    try:
        if datetime.fromisoformat(right["created_at"]) <= datetime.fromisoformat(left["created_at"]):
            reasons.append("新运行的登记时间不晚于旧运行。")
    except (KeyError, TypeError, ValueError):
        reasons.append("任务时间不完整，无法固定前后顺序。")
    for key, label in DIMENSIONS:
        if left.get(key) != right.get(key) or (key not in {"suite_sha256", "supplemental_definition_sha256"} and (left.get(key) is None or right.get(key) is None)):
            reasons.append(label + "发生变化或缺失，本轮不能给出同条件复测结论。")
    for row in (left, right):
        if (row.get("status") not in it.TERMINAL or not row.get("producer_version") or not row.get("finished_at")
                or (bool(row.get("suite_sha256")) != bool(row.get("supplemental_plan_sha256")))
                or (bool(row.get("suite_sha256")) != bool(row.get("supplemental_definition_sha256")))):
            reasons.append("任务结束、执行版本或补充计划的字段缺失，不形成可比结论。")
            break
    if (not a or not b or len(a) != len(left_cases) or len(b) != len(right_cases) or a.keys() != b.keys()
            or any(a[key]["classname"] != b[key]["classname"] or a[key]["name"] != b[key]["name"] for key in a.keys() & b.keys())):
        reasons.append("用例身份集合存在新增、缺失、重复或不一致；不能把数量变化当作修复。")
    # 先收齐所有不可比原因，再允许具体比较分类；不能先看passed数改善就宣布修复。
    classification, title = "not_comparable", "当前条件不足以确认复测对比"
    explanation = "；".join(reasons)
    if not reasons:
        if left.get("report_issue") and not left.get("report_available") and right.get("status") == "completed" and right.get("report_available") and all(row["after"] == "passed" for row in shared):
            classification, title = "report_recovered", "后续运行的报告交付已恢复"
            explanation = "同一源码、环境及用例集合下，旧任务的报告未交付，新任务的报告可核验；只能说明平台报告流程恢复，不能说明目标业务缺陷已修复。"
        elif all(row["before"] == row["after"] for row in shared):
            classification, title = "same_outcomes", "同条件复测的用例观察保持一致"
            explanation = "两次独立运行的同一组用例结果一致；源码未变化，不能据此声称发生了目标源码修复。"
        else:
            classification, title = "outcomes_changed", "同条件复测观察存在变化"
            explanation = "相同源码与执行条件下出现了用例结果变化，需核对原因；变化本身不证明目标业务已经修复。"
    if left.get("producer_version") != right.get("producer_version"):
        explanation += " 平台执行版本不同，已单列展示；源码与平台版本不能混为同一版本。"
    if left.get("supplemental_plan_sha256") != right.get("supplemental_plan_sha256"):
        explanation += " 补充计划记录分别保留；是否为同一方案按去除记录标识、创建时间和封印后的完整内容核对。"
    summary = {"before": deepcopy(left.get("summary")), "after": deepcopy(right.get("summary")),
        "shared": len(shared), "added": len(cases["added"]), "removed": len(cases["removed"]),
        "changed": sum(row["before"] != row["after"] for row in shared),
        "report_before": bool(left.get("report_available")), "report_after": bool(right.get("report_available"))}
    return _safe({"classification": classification, "title": title, "explanation": explanation,
                  "dimensions": dimensions, "cases": cases, "summary": summary, "limitations": LIMITATIONS})
