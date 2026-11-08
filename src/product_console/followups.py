# 处理说明、复测意图及前后比较各自追加；用户写了修复说明不能改变原观察或自动关闭覆盖缺口。
"""Append-only handling notes, retest intents, and evidence-bound comparisons."""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime
from pathlib import Path
import re
import subprocess
import uuid

from . import local_projects as lp
from .followup_evidence import build_catalog, compare_runs
from .store import StoreError, timestamp
from tools.delivery_guard.shape_scan import _path_kinds

REPAIR = "followup_repair.v1"
COMPARISON = "followup_comparison.v1"
RETEST = "followup_retest.v1"
TYPES = {REPAIR: "fr", COMPARISON: "fc", RETEST: "ft"}
LIMIT = 50
NOTICE = "处理说明仅是操作者登记，不代表问题已修复；原结果、材料待确认项和覆盖缺口保持原样。"
COMPARISON_NOTICE = "比较仅解释所列两次运行及其证据，不修改旧结果，也不关闭未覆盖范围或材料待确认项。"
INTENT_NOTICE = "复测请求独立保存；实际是否创建、执行和清理，以关联的新任务记录为准。"


# 输入错误与当前来源冲突分码返回，缺事实不补成无问题。
def fail(code, message, status=409):
    raise StoreError(code, message, status)


# 对派生记录规范内容封印，不把无密钥SHA当独立签名。
def seal(value):
    return {**value, "sha256": lp.digest(lp.encoded(value))}


# 校验排除指定摘要字段后的完整载荷，用于区别记录封印与来源证据摘要。
def valid_seal(value, field="sha256"):
    return type(value) is dict and value.get(field) == lp.digest(lp.encoded({key: item for key, item in value.items() if key != field}))


# 记录有具名前缀时核完整32位hex ID，其余对象仅允许受限ASCII标识。
def identifier(value, prefix=None):
    pattern = prefix + r"-[0-9a-f]{32}" if prefix else r"[A-Za-z0-9_-]{1,128}"
    if type(value) is not str or not re.fullmatch(pattern, value):
        fail("FOLLOWUP_IDENTIFIER", "对象或记录标识格式无效。", 400)
    return value


# 处理说明需非空、有限且可严格编码UTF-8，不将说明内容解释为操作命令。
def text_field(value, maximum, label):
    if type(value) is not str or not value.strip() or len(value) > maximum or "\x00" in value:
        fail("FOLLOWUP_TEXT", label + "需要有效且有界的文本。", 400)
    try:
        value.encode("utf-8", "strict")
    except UnicodeError:
        fail("FOLLOWUP_TEXT", label + "需要有效文本。", 400)
    return value.strip()


# 字段集合封闭，并要求准确对象登记版本，防旧页面或多余字段改变处理意图。
def validate_input(payload, fields):
    if type(payload) is not dict or set(payload) != fields:
        fail("FOLLOWUP_FIELDS", "请仅提交当前对象、来源绑定和本次处理字段。", 400)
    identifier(payload["subject_id"])
    if type(payload["subject_version"]) is not int or payload["subject_version"] < 1:
        fail("FOLLOWUP_VERSION", "登记版本须为正整数。", 400)


# 产品层追加账本，原运行／材料计划及判定仍归原生产者，不由跟进记录修改。
class FollowupRepository:
    # 工作区由Store限定，根目录仅用于核既有原件和追加来源投影。
    def __init__(self, root, store):
        self.root, self.store = Path(root).resolve(), store

    # 按对象重新整理可核运行、观察问题与材料缺口，不凭已存处理说明补结论。
    def catalog(self, subject_id):
        return build_catalog(self.root, self.store, identifier(subject_id))

    # 只读当前工作区／对象的三种跟进回执，超量拒绝而不截断冒充完整历史。
    def _rows(self, db, subject_id, record_type=None):
        statement = "SELECT response FROM commands WHERE workspace=%s AND response->>'subject_id'=%s"
        values = [self.store.workspace, subject_id]
        if record_type:
            statement += " AND response->>'record_type'=%s"
            values.append(record_type)
        else:
            statement += " AND response->>'record_type' IN (%s,%s,%s)"
            values.extend(TYPES)
        statement += " ORDER BY response->>'created_at' DESC,response->>'id' DESC"
        rows = [row["response"] for row in db.execute(statement, tuple(values)).fetchall()]
        if len(rows) > LIMIT * (1 if record_type else len(TYPES)):
            fail("FOLLOWUP_LIMIT", "处理记录数量超出约定，请保留原件核查。")
        return rows

    # 写事务可锁对象登记行，当前row_version不符则拒绝使用过时范围。
    def _subject(self, db, subject_id, version=None, lock=False):
        if lock:
            db.execute("SELECT row_version FROM subjects WHERE workspace=%s AND id=%s FOR UPDATE", (self.store.workspace, subject_id))
        subject = self.store._subject(db, subject_id)
        if version is not None and subject["row_version"] != version:
            fail("FOLLOWUP_STALE_SUBJECT", "对象登记已变化，请刷新后重新核对来源。")
        return subject

    # 各类50份上限在对象锁保护下检查，不删除旧记录腾位。
    def _limit(self, db, subject_id, kind):
        if len(self._rows(db, subject_id, kind)) >= LIMIT:
            fail("FOLLOWUP_LIMIT", "本类记录达到50份上界，请保留原件并安排维护。")

    # 读回重核封闭字段、原通知、封印及比较重算；不能只因旧回执存在就信任其结论。
    def validate_record(self, item, subject_id):
        try:
            kind = item["record_type"]
            identifier(item["id"], TYPES[kind])
            common = {"record_type", "id", "created_at", "subject_id", "subject_version", "sha256", "notice"}
            extras = {REPAIR: {"issue", "change_kind", "description", "revision_ref"},
                COMPARISON: {"baseline", "candidate", "analysis", "analysis_version", "repair_id", "repair_sha256", "remaining_gaps"},
                RETEST: {"baseline", "repair_id", "repair_sha256", "derived_payload"}}[kind]
            if (set(item) != common | extras or not valid_seal(item) or item["subject_id"] != subject_id
                    or type(item["subject_version"]) is not int or item["subject_version"] < 1
                    or type(item["created_at"]) is not str or not item["created_at"]):
                raise ValueError("RECORD_BINDING")
            if kind == REPAIR:
                if (item["notice"] != NOTICE or item["change_kind"] not in {"platform", "target", "environment", "documentation"}
                        or not valid_seal(item["issue"])):
                    raise ValueError("REPAIR_FIELDS")
                text_field(item["description"], 4000, "处理说明")
                text_field(item["revision_ref"], 256, "版本引用")
            else:
                if item["baseline"]["project_id"] != subject_id or not valid_seal(item["baseline"], "evidence_sha256"):
                    raise ValueError("BASELINE_SUBJECT")
                if item["repair_id"] is not None:
                    identifier(item["repair_id"], "fr")
                if (item["repair_id"] is None) != (item["repair_sha256"] is None):
                    raise ValueError("REPAIR_BINDING")
                if kind == COMPARISON:
                    if (item["notice"] != COMPARISON_NOTICE or item["analysis_version"] != "run-comparison.v1"
                            or item["candidate"]["project_id"] != subject_id or not valid_seal(item["candidate"], "evidence_sha256")
                            or lp.encoded(item["analysis"]) != lp.encoded(compare_runs(item["baseline"], item["candidate"]))
                            or type(item["remaining_gaps"]) is not list or not all(valid_seal(gap) for gap in item["remaining_gaps"])):
                        raise ValueError("COMPARISON_SEMANTICS")
                elif item["notice"] != INTENT_NOTICE or item["derived_payload"] != self.derive_payload(item["baseline"]):
                    raise ValueError("RETEST_FIELDS")
        except (KeyError, ValueError, TypeError, AttributeError, StoreError):
            fail("FOLLOWUP_RECORD_CHANGED", "处理或比较记录无法完整核验，请保留原件核查。")
        return deepcopy(item)

    # 处理记录与比较／复测的repair_id、摘要及旧任务ID必须交叉闭合，不能跨任务借修复说明。
    def records(self, subject_id):
        identifier(subject_id)
        with self.store.connect() as db:
            self._subject(db, subject_id)
            values = self._rows(db, subject_id)
        rows = [self.validate_record(item, subject_id) for item in values]
        repairs = {item["id"]: item for item in rows if item["record_type"] == REPAIR}
        for item in rows:
            if item["record_type"] != REPAIR and item["repair_id"] is not None:
                repair = repairs.get(item["repair_id"])
                if (not repair or repair["sha256"] != item["repair_sha256"]
                        or repair["issue"].get("job_id") != item["baseline"]["id"]):
                    fail("FOLLOWUP_REPAIR_BINDING", "处理记录与所选旧任务不匹配。")
        return rows

    # 保存时来源与当前重读投影摘要分开；旧记录保留，但失去当前来源匹配时不再给当前已核徽章。
    @staticmethod
    def source_current(item, catalog):
        if item["record_type"] == REPAIR:
            return any(row["id"] == item["issue"]["id"] and row["sha256"] == item["issue"]["sha256"] for row in catalog["issues"] + catalog["gaps"])
        by_id = {job["id"]: job for job in catalog["jobs"]}
        keys = ("baseline", "candidate") if item["record_type"] == COMPARISON else ("baseline",)
        return all(by_id.get(item[key]["id"], {}).get("evidence_ready") is True
                   and by_id[item[key]["id"]].get("evidence_sha256") == item[key]["evidence_sha256"] for key in keys)

    # 只派生当前证据状态和报告链接，不回写原跟进记录。
    def view(self, item, catalog):
        return {**deepcopy(item), "evidence_current": self.source_current(item, catalog),
                **({"report_url": "/api/followups/comparisons/" + item["id"] + "/report"} if item["record_type"] == COMPARISON else {})}

    # 处理、比较、复测意图和当前运行资格分别返回，列表读取不自动发起新复测。
    def list(self, subject_id, availability=None, catalog=None):
        catalog = catalog if catalog is not None else self.catalog(subject_id)
        rows = self.records(subject_id)
        return {"catalog": catalog,
            "repairs": [self.view(item, catalog) for item in rows if item["record_type"] == REPAIR],
            "comparisons": [self.view(item, catalog) for item in rows if item["record_type"] == COMPARISON],
            "retests": [self.retest_link(item) for item in rows if item["record_type"] == RETEST],
            "retest_availability": availability or {"ready": False, "reason": "当前执行条件尚需核对。"}}

    # 处理说明绑定当前具名问题／缺口SHA；platform／target／environment／documentation类型不能混称目标修复。
    def repair(self, payload, key):
        validate_input(payload, {"subject_id", "subject_version", "issue_id", "expected_issue_sha256", "change_kind", "description", "revision_ref"})
        if type(payload["change_kind"]) is not str or payload["change_kind"] not in {"platform", "target", "environment", "documentation"}:
            fail("FOLLOWUP_CHANGE_KIND", "请选择处理类型。", 400)
        description = text_field(payload["description"], 4000, "处理说明")
        revision = text_field(payload["revision_ref"], 256, "版本引用")
        catalog = self.catalog(payload["subject_id"])
        issue = next((item for item in catalog["issues"] + catalog["gaps"] if item["id"] == payload["issue_id"]), None)
        if issue is None or issue["sha256"] != payload["expected_issue_sha256"]:
            fail("FOLLOWUP_STALE_ISSUE", "问题或缺口的来源已变化，请刷新后登记。")
        # 锁对象版本并核数量后，与幂等命令及审计同事务保存操作者说明。
        def operation(db):
            self._subject(db, payload["subject_id"], payload["subject_version"], lock=True)
            self._limit(db, payload["subject_id"], REPAIR)
            return seal({"record_type": REPAIR, "id": "fr-" + uuid.uuid4().hex, "created_at": timestamp(),
                "subject_id": payload["subject_id"], "subject_version": payload["subject_version"], "issue": issue,
                "change_kind": payload["change_kind"], "description": description, "revision_ref": revision, "notice": NOTICE})
        item = self.store.command(key, "followup.repair", payload, operation)
        return self.view(self.validate_record(item, payload["subject_id"]), self.catalog(payload["subject_id"]))

    # 选中的Run必须在当前对象来源目录且证据摘要相同，不按标题猜同一次任务。
    def _run(self, catalog, job_id, expected_sha):
        identifier(job_id, "d18")
        job = next((row for row in catalog["jobs"] if row["id"] == job_id), None)
        if job is None or job["evidence_sha256"] != expected_sha:
            fail("FOLLOWUP_STALE_RUN", "运行原件或选择已变化，请刷新后重新选择。")
        return job

    # 可不带修复说明；一旦带，就须来自这次baseline的原任务。
    def _repair_binding(self, subject_id, repair_id, baseline):
        if repair_id is None:
            return None
        identifier(repair_id, "fr")
        repair = next((item for item in self.records(subject_id) if item["id"] == repair_id and item["record_type"] == REPAIR), None)
        if not repair or repair["issue"].get("job_id") != baseline["id"]:
            fail("FOLLOWUP_REPAIR_BINDING", "所选处理记录不属于这次旧运行，请重新选择。")
        return repair

    # 要求两个不同且有明确先后的任务，当前来源重算比较后再追加记录；不会改旧Run状态。
    def compare(self, payload, key):
        validate_input(payload, {"subject_id", "subject_version", "baseline_job_id", "candidate_job_id", "expected_baseline_sha256", "expected_candidate_sha256", "repair_id"})
        catalog = self.catalog(payload["subject_id"])
        before = self._run(catalog, payload["baseline_job_id"], payload["expected_baseline_sha256"])
        after = self._run(catalog, payload["candidate_job_id"], payload["expected_candidate_sha256"])
        try:
            ordered = datetime.fromisoformat(after["created_at"]) > datetime.fromisoformat(before["created_at"])
        except (KeyError, TypeError, ValueError):
            ordered = False
        if before["id"] == after["id"] or not ordered:
            fail("FOLLOWUP_RUN_ORDER", "请选择不同任务，并让后续运行晚于旧运行。")
        repair = self._repair_binding(payload["subject_id"], payload["repair_id"], before)
        analysis = compare_runs(before, after)
        # 比较保存所用两侧来源、分析版本及当时未解决缺口，后续通过不能抹掉这些历史条件。
        def operation(db):
            self._subject(db, payload["subject_id"], payload["subject_version"], lock=True)
            self._limit(db, payload["subject_id"], COMPARISON)
            return seal({"record_type": COMPARISON, "id": "fc-" + uuid.uuid4().hex, "created_at": timestamp(),
                "subject_id": payload["subject_id"], "subject_version": payload["subject_version"],
                "baseline": before, "candidate": after, "analysis_version": "run-comparison.v1", "analysis": analysis,
                "repair_id": repair["id"] if repair else None, "repair_sha256": repair["sha256"] if repair else None,
                "remaining_gaps": catalog["gaps"], "notice": COMPARISON_NOTICE})
        item = self.store.command(key, "followup.compare", payload, operation)
        return self.view(self.validate_record(item, payload["subject_id"]), self.catalog(payload["subject_id"]))

    # 从旧运行绑定派生同条件输入，补充套件存在时还携准确计划及确认，不接受任意新命令。
    def derive_payload(self, baseline):
        payload = {"import_id": baseline["import_id"], "expected_project_version": baseline["project_version"],
            "expected_source_sha256": baseline["source_sha256"], "expected_plan_revision": baseline["plan_revision"],
            "expected_environment_revision": baseline["environment_revision"]}
        if baseline.get("suite_sha256"):
            payload.update(supplemental_plan_id=baseline["supplemental_plan_id"],
                expected_supplemental_sha256=baseline["supplemental_plan_sha256"], confirmation_id=baseline["confirmation_id"])
        return payload

    # 先耐久保存意图，再用由意图ID派生的稳定任务键准入；响应丢失重试也只能关联同一次新任务。
    # 当前源码／计划／镜像／执行器等有变化时，本窄入口不能默默当作同条件复测。
    def retest(self, payload, key, manager):
        validate_input(payload, {"subject_id", "subject_version", "baseline_job_id", "expected_baseline_sha256", "repair_id"})
        catalog = self.catalog(payload["subject_id"])
        baseline = self._run(catalog, payload["baseline_job_id"], payload["expected_baseline_sha256"])
        if not baseline["evidence_ready"] or baseline["status"] not in {"completed", "failed", "error", "cancelled"}:
            fail("FOLLOWUP_BASELINE_REQUIRED", "旧任务的原件与收尾尚未核清，不能据此创建新复测。")
        repair = self._repair_binding(payload["subject_id"], payload["repair_id"], baseline)
        derived = self.derive_payload(baseline)
        # 此事务只提交复测意图，不启动业务；失败提交不得留下已经偷偷派发的任务。
        def operation(db):
            self._subject(db, payload["subject_id"], payload["subject_version"], lock=True)
            self._limit(db, payload["subject_id"], RETEST)
            return seal({"record_type": RETEST, "id": "ft-" + uuid.uuid4().hex, "created_at": timestamp(),
                "subject_id": payload["subject_id"], "subject_version": payload["subject_version"], "baseline": baseline,
                "repair_id": repair["id"] if repair else None, "repair_sha256": repair["sha256"] if repair else None,
                "derived_payload": derived, "notice": INTENT_NOTICE})
        # Commit intent before admission. A network/commit failure cannot start
        # a task; retries after admission use this same durable task key.
        intent = self.validate_record(self.store.command(key, "followup.retest", payload, operation), payload["subject_id"])
        task_key = "d21-retest-" + intent["id"]
        key_sha = lp.digest(task_key.encode("ascii"))
        with manager.lock, lp.LOCK:
            existing = [job for job in manager.jobs.values() if job["key_sha256"] == key_sha]
            if not existing:
                binding = manager.inputs(derived["import_id"])[3]
                dimensions = ("import_id", "project_id", "project_version", "source_sha256", "plan_revision", "plan_sha256",
                              "environment_revision", "environment_sha256", "image_id", "worker_sha256", "test_path", "timeout_seconds")
                if any(binding.get(name) != baseline.get(name) for name in dimensions):
                    fail("FOLLOWUP_RETEST_CONDITIONS_CHANGED", "当前来源、计划、环境或执行器已变化，本轮不能直接沿用旧任务复测；原请求保留。")
            job, _ = manager.admit(intent["derived_payload"], task_key)
        return {"job": job, "link": intent}

    # 按耐久任务键回查关联，缺记录与事件不可读分别为not_created／link_unconfirmed，不能都补为空成功。
    def retest_link(self, intent):
        from .imported_tests import event_state
        expected_key = lp.digest(("d21-retest-" + intent["id"]).encode("ascii"))
        matches, unreadable = [], False
        for folder in lp.ordinary(self.root / "runtime/d18/jobs").glob("d18-*"):
            try:
                job, _, _ = event_state(folder)
            except (OSError, ValueError, KeyError, TypeError, StoreError):
                unreadable = True
                continue
            if job.get("workspace") == self.store.workspace and job.get("key_sha256") == expected_key:
                if (job.get("project_id") != intent["subject_id"] or job.get("import_id") != intent["baseline"]["import_id"]
                        or job.get("source_sha256") != intent["baseline"]["source_sha256"]
                        or job.get("request_sha256") != lp.digest(lp.encoded(["imported-test", intent["derived_payload"]]))
                        or job.get("created_at", "") < intent["created_at"]):
                    fail("FOLLOWUP_RETEST_BINDING", "复测请求与新任务的来源绑定不一致。")
                matches.append(job)
        if len(matches) > 1:
            fail("FOLLOWUP_RETEST_DUPLICATE", "同一复测请求出现多个任务，需要核查。")
        return {"intent": deepcopy(intent), "job_id": matches[0]["id"] if matches else None,
                "status": matches[0]["status"] if matches else "link_unconfirmed" if unreadable else "not_created"}

    # 精确取同工作区唯一比较记录，再核对应对象全部跟进来源。
    def comparison(self, record_id):
        identifier(record_id, "fc")
        with self.store.connect() as db:
            rows = db.execute("SELECT response FROM commands WHERE workspace=%s AND response->>'record_type'=%s AND response->>'id'=%s",
                (self.store.workspace, COMPARISON, record_id)).fetchall()
        if len(rows) != 1:
            fail("FOLLOWUP_NOT_FOUND", "没有这份比较记录。", 404)
        subject_id = rows[0]["response"]["subject_id"]
        item = next(row for row in self.records(subject_id) if row["id"] == record_id)
        return self.view(item, self.catalog(subject_id))

    # 渲染已存比较及当前来源可核状态，不重新执行；输出前再次查宿主路径，拒绝不适合交付的文本。
    def report(self, record_id):
        item = self.comparison(record_id)
        analysis = item["analysis"]
        lines = ["# 运行比较报告", "", analysis["title"], "", analysis["explanation"], "",
                 f"记录：{item['id']}；记录摘要：{item['sha256']}。", "", item["notice"], "",
                 "来源当前可核：" + ("是" if item["evidence_current"] else "否；本报告保留旧比较，但不代表当前来源已核实。"), "",
                 "## 前后条件", ""]
        if item["repair_id"]:
            repair = next(row for row in self.records(item["subject_id"]) if row["id"] == item["repair_id"])
            lines += ["处理记录：" + repair["id"] + "；摘要：" + repair["sha256"] + "。", "",
                      "操作者登记的版本引用：" + repair["revision_ref"], "",
                      "操作者处理说明：" + repair["description"], "", NOTICE, ""]
        for row in analysis["dimensions"]:
            lines.append(f"- {row['label']}：{row['before']} → {row['after']}；" + ("相同" if row["equal"] else "不同"))
        lines += ["", "## 逐项观察", ""]
        for row in analysis["cases"]["shared"]:
            lines.append(f"- {row['classname']} · {row['name']}：{row['before']} → {row['after']}")
        lines += ["", "新增项：" + str(analysis["cases"]["added"]), "移出项：" + str(analysis["cases"]["removed"]), "",
                  "## 保留的覆盖缺口", ""]
        for gap in item["remaining_gaps"]:
            lines += ["- " + gap["title"] + "：" + gap["explanation"]]
        lines += ["", "## 原件引用", ""]
        for label in ("baseline", "candidate"):
            job = item[label]
            lines += [f"- 任务 {job['id']}，来源证据摘要 {job['evidence_sha256']}。"]
            for ref in job["source_refs"]:
                lines += [f"  - {ref['label']}：{ref['path']}；SHA256 {ref['sha256']}。"]
        lines += ["", *analysis["limitations"], ""]
        raw = "\n".join(lines).encode("utf-8")
        if _path_kinds(raw.decode("utf-8")):
            fail("FOLLOWUP_REPORT_PATH", "比较原件含有不适合交付的本机路径，未生成下载报告。")
        return raw


# 只查询责任、固定版本与镜像，不构造运行管理器恢复旧任务；ready仍须派发时重核。
def retest_availability(root, store, catalog):
    """Read readiness without constructing a manager or recovering old jobs."""
    from .imported_tests import IMPORT_ID, SOURCE_SHA, has_retained_responsibility
    from .project_tests import probe_image, has_retained_responsibility as old_responsibility
    from .execution_activation import require_execution
    from .supplemental_planning import SupplementalRepository
    if catalog["import_id"] != IMPORT_ID:
        return {"ready": False, "reason": "当前对象没有已适配的项目复测入口；材料待确认项继续保留。"}
    try:
        if has_retained_responsibility(root) or old_responsibility(root):
            return {"ready": False, "reason": "已有质量任务活动或责任待核，请先核清原任务。"}
        binding, _ = SupplementalRepository(root, store).current(IMPORT_ID)
        if binding["project_id"] != catalog["subject"]["id"] or binding["source_sha256"] != SOURCE_SHA:
            fail("FOLLOWUP_CURRENT_BINDING", "项目版本和当前复测范围不一致。")
        require_execution(root)
        probe_image(root)
        return {"ready": True, "reason": "发起时仍会再次核对全部任务责任和所选基线的执行条件。"}
    except StoreError as exc:
        return {"ready": False, "reason": exc.message}
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired):
        return {"ready": False, "reason": "当前执行环境或冻结版本尚未就绪，未启动新复测。"}


# POST与停止准入锁协调，只有retests分支调用显式运行入口；修复说明和比较保存不会自行运行测试。
def followup_routes(handler, path, query, key):
    base = "/api/followups"
    if path != base and not path.startswith(base + "/"):
        return False
    repo = FollowupRepository(handler.server.root, handler.server.store)
    if path == base and handler.command == "GET":
        if set(query) != {"subject_id"} or len(query["subject_id"]) != 1:
            fail("FOLLOWUP_QUERY", "请选择一个项目或资产。", 400)
        subject_id = query["subject_id"][0]
        catalog = repo.catalog(subject_id)
        availability = retest_availability(handler.server.root, handler.server.store, catalog)
        handler.send_json(200, repo.list(subject_id, availability, catalog))
        return True
    if query:
        fail("FOLLOWUP_QUERY", "该操作不接受额外查询参数。", 400)
    if handler.command == "POST" and path in {base + "/repairs", base + "/comparisons", base + "/retests"}:
        payload = handler.read_body(maximum=16384)
        with handler.server.execution_admission_lock:
            if handler.server.stopping:
                fail("STOPPING", "控制台正在停止，请稍后操作。", 503)
            if path.endswith("/repairs"):
                result = repo.repair(payload, key)
            elif path.endswith("/comparisons"):
                result = repo.compare(payload, key)
            else:
                from .project_tests import manager_for as fixed_manager
                from .execution_routes import manager_for as native_manager
                from .imported_tests import manager_for
                if fixed_manager(handler.server).has_active() or native_manager(handler.server).has_active():
                    fail("OTHER_EXECUTION_ACTIVE", "已有任务活动或责任待核，暂不能发起新复测。")
                result = repo.retest(payload, key, manager_for(handler.server))
        handler.send_json(200, result)
        return True
    parts = path.removeprefix(base + "/").split("/")
    if len(parts) == 3 and parts[0] == "comparisons" and parts[2] == "report" and handler.command == "GET":
        handler.send_bytes(200, repo.report(parts[1]), "text/markdown; charset=utf-8", filename="run-comparison.md")
        return True
    fail("FOLLOWUP_ROUTE", "处理与复测接口不存在。", 404)
