# 联合交付只冻结明确选中的既有来源；两侧对象、版本、缺口和结论各自保留，不产生合并通过或新执行。
"""Explicit, immutable delivery snapshots across separate evidence domains."""
from __future__ import annotations

import base64
from copy import deepcopy
from io import BytesIO
import json
from pathlib import Path
import uuid
import zipfile

from . import __version__, local_projects as lp
from .followups import FollowupRepository, REPAIR, COMPARISON, seal, valid_seal, identifier, text_field
from .followup_evidence import compare_runs
from .material_review_plans import MaterialReviewPlanRepository, _hash_valid
from .store import StoreError, timestamp
from tools.delivery_guard import scan_archive_bytes

TYPE = "joint_delivery.v1"
SCHEMA = "joint-delivery-projection/v1"
LIMIT = 20
MAX_ARCHIVE = 32 * 1024 * 1024
CORE_FIELDS = {"record_type", "id", "title", "created_at", "producer_version", "projection"}
LIMITATIONS = [
    "本交付汇总所选来源，生成交付不代表重新执行测试或重新核验控制。",
    "不同对象并列展示，未建立同一目标、版本和环境绑定；不生成合并通过结论或总分。",
    "质量计数仅属于选定运行，历史运行和复测不累加为独立覆盖。",
    "材料及其取舍均不是控制有效的证明；处理说明不关闭原问题和覆盖缺口。",
    "包内保存所选允许交付的原件；管理回执及工作器等内部原件仅列摘要，不能据此宣称包内完成独立复核。",
]


# 统一返回交付错误，缺来源或绑定冲突不能变成空成功报告。
def fail(code, message, status=409):
    raise StoreError(code, message, status)


# 两侧选择字段闭合且至少一侧非空，精确核对象／运行／计划和可选比较或确认ID。
def selection_input(value):
    if type(value) is not dict or set(value) != {"quality", "material"} or not any(value.values()):
        fail("DELIVERY_SELECTION", "请明确选择至少一侧来源。", 400)
    fields = {"quality": {"subject_id", "job_id", "comparison_id"}, "material": {"subject_id", "plan_id", "confirmation_id"}}
    for side, required in fields.items():
        item = value[side]
        if item is None:
            continue
        if type(item) is not dict or set(item) != required:
            fail("DELIVERY_SELECTION", "来源选择字段不完整或包含未知字段。", 400)
        identifier(item["subject_id"])
        identifier(item["job_id"], "d18") if side == "quality" else identifier(item["plan_id"], "mp")
        optional = "comparison_id" if side == "quality" else "confirmation_id"
        if item[optional] is not None:
            identifier(item[optional], "fc" if side == "quality" else "mc")
    return deepcopy(value)


# 当前即使两侧都选，也仅声明不同对象并列；没有事实不能声称同目标联合验收。
def relation_for(selection):
    if selection["quality"] and selection["material"]:
        return {"kind": "separate_objects", "same_target_verified": False,
                "explanation": "质量项目与独立材料资产分别汇总；尚未建立同一目标、版本及环境绑定，不能据此作同目标联合结论。"}
    return {"kind": "quality_only" if selection["quality"] else "material_only", "same_target_verified": False,
            "explanation": "本次仅选择一侧来源，另一侧保留未纳入说明；没有合并结论。"}


class JointDeliveryRepository:
    # 复用既有跟进和材料计划读取职责，不在交付仓库另造测试或控制结论。
    def __init__(self, root, store):
        self.root, self.store = Path(root).resolve(), store
        self.followups = FollowupRepository(self.root, store)
        self.materials = MaterialReviewPlanRepository(store, self.root)

    # 对象ID先限定当前工作区，并要求来源侧与project／asset_group类型一致。
    def _catalog(self, subject_id, kind):
        value = self.followups.catalog(identifier(subject_id))
        if value["subject"]["kind"] != kind:
            fail("DELIVERY_SUBJECT_KIND", "所选对象类型与该来源不匹配。")
        return value

    # 只列该对象已有运行、比较、计划与确认供明确选择，不自动采纳最新一条。
    def options(self, quality_subject_id=None, material_subject_id=None):
        result = {"quality": None, "material": None}
        if quality_subject_id:
            catalog = self._catalog(quality_subject_id, "project")
            records = self.followups.records(quality_subject_id)
            result["quality"] = {"catalog": catalog, "comparisons": [self.followups.view(row, catalog) for row in records if row["record_type"] == COMPARISON]}
        if material_subject_id:
            catalog = self._catalog(material_subject_id, "asset_group")
            result["material"] = {"catalog": catalog, "plans": [{"plan": plan, "confirmations": self.materials.confirmations(plan["id"])} for plan in self.materials.list(material_subject_id)]}
        return result

    # 逐侧重新核实际来源：质量运行／原计划／比较／处理说明与材料计划／取舍／缺口闭合后封预览摘要。
    # 没选、包不可用和没比较分别保留缺项；一侧结果不能补另一侧通过。
    def preview(self, selection):
        selection = selection_input(selection)
        quality, material, missing = None, None, []
        if selection["quality"]:
            choice = selection["quality"]
            catalog = self._catalog(choice["subject_id"], "project")
            run = next((row for row in catalog["jobs"] if row["id"] == choice["job_id"]), None)
            # 运行属于对象且原件足够才可选入，不能拿状态completed替代证据就绪。
            if not run or not run["evidence_ready"]:
                fail("DELIVERY_RUN_EVIDENCE", "所选运行不属于此对象或原件不足，请先核清来源。")
            plan_path = self.root / "runtime/d18/jobs" / run["id"] / "original/inputs/plan.json"
            raw = lp.ordinary(plan_path).read_bytes()
            if not any(row["path"] == plan_path.relative_to(self.root).as_posix() and row["sha256"] == lp.digest(raw) for row in run["source_refs"]):
                fail("DELIVERY_PLAN_BINDING", "本次画像计划与所选运行的原件引用不一致。")
            records = self.followups.records(choice["subject_id"])
            comparison = None
            job_ids = {run["id"]}
            if choice["comparison_id"]:
                comparison = next((row for row in records if row["record_type"] == COMPARISON and row["id"] == choice["comparison_id"]), None)
                if not comparison or comparison["candidate"]["id"] != run["id"] or not self.followups.source_current(comparison, catalog):
                    fail("DELIVERY_COMPARISON_BINDING", "比较必须属于此项目并以所选运行为后续运行，且两侧原件可核。")
                job_ids.add(comparison["baseline"]["id"])
            else:
                missing.append({"id": "comparison_not_selected", "explanation": "本次未选择复测比较，不能推断修复已经核实。"})
            repairs = [row for row in records if row["record_type"] == REPAIR and row["issue"].get("job_id") in job_ids]
            if any(not self.followups.source_current(row, catalog) for row in repairs):
                fail("DELIVERY_REPAIR_SOURCE", "关联处理记录的当前来源待核，未将其纳入新交付。")
            quality = {"subject": catalog["subject"], "import_id": catalog["import_id"], "run": run,
                       "planning": json.loads(raw), "comparison": comparison, "repairs": repairs, "gaps": catalog["gaps"]}
            if not run["report_available"]:
                missing.append({"id": "quality_package_unavailable", "explanation": "所选运行有可核观察但原报告包不可用，交付保留该未完成事实。"})
        else:
            missing.append({"id": "quality_not_selected", "explanation": "本次未纳入质量运行，材料侧结果不能补成质量通过。"})
        if selection["material"]:
            choice = selection["material"]
            catalog = self._catalog(choice["subject_id"], "asset_group")
            plan = self.materials.detail(choice["plan_id"])
            if plan["subject"]["id"] != choice["subject_id"]:
                fail("DELIVERY_MATERIAL_BINDING", "材料计划与所选资产不一致。")
            confirmation = None
            if choice["confirmation_id"]:
                confirmation = next((row for row in self.materials.confirmations(plan["id"]) if row["id"] == choice["confirmation_id"]), None)
                if confirmation is None:
                    fail("DELIVERY_CONFIRMATION_BINDING", "所选取舍记录不属于这份材料计划。")
            else:
                missing.append({"id": "confirmation_not_selected", "explanation": "本次未选定材料候选的取舍记录；候选仍待确认。"})
            prefix = "api/material-review-plans/" + plan["id"]
            gaps = [gap for gap in catalog["gaps"] if any(ref["path"] == prefix or ref["path"].startswith(prefix + "#") for ref in gap["source_refs"])]
            if not gaps:
                fail("DELIVERY_MATERIAL_GAPS", "原材料计划的范围与缺口未能完整回读。")
            gap_ids = {gap["id"] for gap in gaps}
            repairs = [row for row in self.followups.records(choice["subject_id"]) if row["record_type"] == REPAIR and row["issue"]["id"] in gap_ids]
            if any(not self.followups.source_current(row, catalog) for row in repairs):
                fail("DELIVERY_REPAIR_SOURCE", "材料跟进记录的当前来源待核。")
            material = {"subject": catalog["subject"], "plan": plan, "confirmation": confirmation, "repairs": repairs, "gaps": gaps}
        else:
            missing.append({"id": "material_not_selected", "explanation": "本次未纳入独立材料审查，质量通过不能替代该侧结论。"})
        return seal({"schema": SCHEMA, "selection": selection, "relation": relation_for(selection),
                     "quality": quality, "material": material, "missing": missing, "limitations": LIMITATIONS})

    # 从已绑定客户包取允许成员原字节，材料正文独立放入包；管理原件只留内部引用，不随手扩大导出范围。
    def source_files(self, projection):
        files = {}
        quality, material = projection["quality"], projection["material"]
        if quality:
            runs = [("current", quality["run"])]
            if quality["comparison"]:
                runs.append(("baseline", quality["comparison"]["baseline"]))
                files["followup/comparison.json"] = lp.encoded(quality["comparison"])
            for role, run in runs:
                # 原报告不可用时不补造包成员，预览中的缺项说明随交付保留。
                if not run["report_available"]:
                    continue
                path = self.root / "runtime/d18/jobs" / run["id"] / "customer.zip"
                raw = lp.ordinary(path).read_bytes()
                if len(raw) > MAX_ARCHIVE or not any(ref["path"] == path.relative_to(self.root).as_posix() and ref["sha256"] == lp.digest(raw) for ref in run["source_refs"]):
                    fail("DELIVERY_PACKAGE_SOURCE", "原结果包与当前证据引用不一致。")
                if scan_archive_bytes(raw)["portability_passed"] is not True:
                    fail("DELIVERY_PACKAGE_SOURCE", "原结果包未通过交付核对。")
                with zipfile.ZipFile(BytesIO(raw)) as archive:
                    if len(archive.infolist()) > 256 or sum(item.file_size for item in archive.infolist()) > MAX_ARCHIVE:
                        fail("DELIVERY_PACKAGE_LIMIT", "原结果包超过交付上界。")
                    for name in archive.namelist():
                        files["quality/" + role + "/" + name] = archive.read(name)
            files["quality/planning.json"] = lp.encoded(quality["planning"])
        if material:
            plan = material["plan"]
            files["material/plan.json"] = lp.encoded(plan)
            for index, item in enumerate(plan["materials"], 1):
                files[f"material/materials/material-{index:03d}.txt"] = item["content"].encode("utf-8")
            if material["confirmation"]:
                files["material/confirmation.json"] = lp.encoded(material["confirmation"])
        files["followup/repairs.json"] = lp.encoded({side: projection[side]["repairs"] if projection[side] else [] for side in ("quality", "material")})
        return files

    # 只取当前工作区具名交付命令回执，最多20份，超限不静默截断历史。
    def _rows(self, db, record_id=None):
        statement = "SELECT response FROM commands WHERE workspace=%s AND response->>'record_type'=%s"
        values = [self.store.workspace, TYPE]
        if record_id:
            statement += " AND response->>'id'=%s"
            values.append(record_id)
        statement += " ORDER BY response->>'created_at' DESC, response->>'id' DESC"
        rows = [row["response"] for row in db.execute(statement, tuple(values)).fetchall()]
        if len(rows) > LIMIT:
            fail("DELIVERY_LIMIT", "交付记录超出本轮20份上界，请保留记录核查。")
        return rows

    # 先核记录根字段集合、各封印及两侧对象选择，再核HTML／ZIP、完整manifest和包内原字节绑定。
    # 包内清单自洽仍不够：所选计划、比较、材料和可交付原件必须与封存投影一致。
    def validate_record(self, record):
        try:
            expected = CORE_FIELDS | {"content_sha256", "report_sha256", "package_sha256", "report_b64", "package_b64", "sha256"}
            if type(record) is not dict or set(record) != expected or not valid_seal(record) or record["record_type"] != TYPE:
                raise ValueError()
            identifier(record["id"], "jd")
            text_field(record["title"], 160, "交付标题")
            projection = record["projection"]
            selection = selection_input(projection["selection"])
            if projection["schema"] != SCHEMA or not valid_seal(projection) or projection["relation"] != relation_for(selection) or projection["limitations"] != LIMITATIONS:
                raise ValueError()
            for side in ("quality", "material"):
                section = projection[side]
                if (section is None) != (selection[side] is None):
                    raise ValueError()
                if section is None:
                    continue
                if section["subject"]["id"] != selection[side]["subject_id"] or not all(valid_seal(row) for row in section["gaps"] + section["repairs"]):
                    raise ValueError()
                if side == "quality":
                    run, comparison = section["run"], section["comparison"]
                    if run["id"] != selection[side]["job_id"] or run["project_id"] != section["subject"]["id"] or not valid_seal(run, "evidence_sha256") or run["evidence_ready"] is not True:
                        raise ValueError()
                    if comparison:
                        self.followups.validate_record(comparison, section["subject"]["id"])
                        if comparison["id"] != selection[side]["comparison_id"] or comparison["candidate"] != run or comparison["analysis"] != compare_runs(comparison["baseline"], run):
                            raise ValueError()
                    elif selection[side]["comparison_id"] is not None:
                        raise ValueError()
                else:
                    plan, confirmation = section["plan"], section["confirmation"]
                    if plan["id"] != selection[side]["plan_id"] or plan["subject"]["id"] != section["subject"]["id"] or not _hash_valid(plan):
                        raise ValueError()
                    if confirmation:
                        if (confirmation["id"] != selection[side]["confirmation_id"] or confirmation["plan_id"] != plan["id"]
                                or confirmation["plan_sha256"] != plan["integrity_sha256"] or not _hash_valid(confirmation)):
                            raise ValueError()
                    elif selection[side]["confirmation_id"] is not None:
                        raise ValueError()
            core = {key: record[key] for key in CORE_FIELDS}
            if lp.digest(lp.encoded(core)) != record["content_sha256"]:
                raise ValueError()
            core["content_sha256"] = record["content_sha256"]
            artifacts = {}
            for kind in ("report", "package"):
                encoded = record[kind + "_b64"]
                if type(encoded) is not str or len(encoded) > MAX_ARCHIVE * 4 // 3 + 8:
                    raise ValueError()
                raw = base64.b64decode(encoded, validate=True)
                if len(raw) > MAX_ARCHIVE or lp.digest(raw) != record[kind + "_sha256"]:
                    raise ValueError()
                artifacts[kind] = raw
            with zipfile.ZipFile(BytesIO(artifacts["package"])) as archive:
                if len(archive.infolist()) > 516 or sum(item.file_size for item in archive.infolist()) > MAX_ARCHIVE:
                    raise ValueError()
                if archive.read("index.html") != artifacts["report"] or json.loads(archive.read("delivery.json")) != core:
                    raise ValueError()
                manifest = json.loads(archive.read("manifest.json"))
                entries = {entry["path"]: entry for entry in manifest["files"]}
                if len(archive.namelist()) != len(set(archive.namelist())) or set(archive.namelist()) != set(entries) | {"manifest.json"}:
                    raise ValueError()
                if any(lp.digest(archive.read(name)) != entry["sha256"] or len(archive.read(name)) != entry["bytes"] for name, entry in entries.items()):
                    raise ValueError()
                # A self-consistent manifest is not a source binding. Compare
                # packaged snapshots and original bytes to the sealed selection.
                q, m = projection["quality"], projection["material"]
                # 独立重建必须存在的材料字节，防止攻击者同时改包与manifest却与所选来源失配。
                required = {"followup/repairs.json": lp.encoded({side: projection[side]["repairs"] if projection[side] else [] for side in ("quality", "material")})}
                if q:
                    required["quality/planning.json"] = lp.encoded(q["planning"])
                    if q["comparison"]:
                        required["followup/comparison.json"] = lp.encoded(q["comparison"])
                    runs = [("current", q["run"])] + ([("baseline", q["comparison"]["baseline"])] if q["comparison"] else [])
                    for role, run in runs:
                        prefix = "quality/" + role + "/"
                        packaged = {name[len(prefix):] for name in entries if name.startswith(prefix)}
                        if not run["report_available"]:
                            if packaged:
                                raise ValueError()
                            continue
                        original_manifest = json.loads(archive.read(prefix + "manifest.json"))
                        original_entries = {entry["path"]: entry for entry in original_manifest["files"]}
                        if packaged != set(original_entries) | {"manifest.json"}:
                            raise ValueError()
                        if any(lp.digest(archive.read(prefix + name)) != entry["sha256"] or len(archive.read(prefix + name)) != entry["bytes"] for name, entry in original_entries.items()):
                            raise ValueError()
                        start = "runtime/d18/jobs/" + run["id"] + "/"
                        for ref in run["source_refs"]:
                            relative = ref["path"].removeprefix(start)
                            if ref["path"].startswith(start) and (relative.startswith("original/source/") or relative in {"original/tests/junit.xml", "original/tests/stdout.log", "original/tests/stderr.log", "original/tests/collection-stdout.log", "original/tests/collection-stderr.log"}):
                                if lp.digest(archive.read(prefix + relative)) != ref["sha256"]:
                                    raise ValueError()
                if m:
                    required["material/plan.json"] = lp.encoded(m["plan"])
                    for index, item in enumerate(m["plan"]["materials"], 1):
                        required[f"material/materials/material-{index:03d}.txt"] = item["content"].encode("utf-8")
                    if m["confirmation"]:
                        required["material/confirmation.json"] = lp.encoded(m["confirmation"])
                if any(archive.read(name) != raw for name, raw in required.items()):
                    raise ValueError()
                fixed = {name for name in entries if name.startswith(("material/", "followup/")) or name == "quality/planning.json"}
                if fixed != set(required):
                    raise ValueError()
            if scan_archive_bytes(artifacts["package"])["portability_passed"] is not True:
                raise ValueError()
        except (ValueError, KeyError, TypeError, AttributeError, OSError, zipfile.BadZipFile, StoreError):
            fail("DELIVERY_RECORD_INTEGRITY", "交付快照或已保存工件无法完整核验，请保留原件核查。")
        return deepcopy(record)

    # 旧交付保持原快照，同时另算当前来源是否仍一致；当前不可读不重写旧包或补当前通过。
    def _view(self, record):
        record = self.validate_record(record)
        try:
            current = self.preview(record["projection"]["selection"])["sha256"] == record["projection"]["sha256"]
        except (StoreError, OSError, ValueError, KeyError, TypeError):
            current = False
        return {**{k: v for k, v in record.items() if k not in {"report_b64", "package_b64"}},
                "source_current": current, "report_url": "/api/joint-deliveries/" + record["id"] + "/report",
                "package_url": "/api/joint-deliveries/" + record["id"] + "/package"}

    # 调用者须提交看到的预览摘要；事务内锁对象，生成前后重核来源，最后追加一次幂等命令回执。
    def create(self, payload, key):
        if type(payload) is not dict or set(payload) != {"title", "selection", "expected_preview_sha256"}:
            fail("DELIVERY_FIELDS", "保存需要标题、明确来源选择及预览摘要。", 400)
        title = text_field(payload["title"], 160, "交付标题")
        selection = selection_input(payload["selection"])
        # 工作区交付锁控制记录上限，对象按排序加锁减少死锁；来源变化则整次保存拒绝。
        def operation(db):
            db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", ("joint-delivery:" + self.store.workspace,))
            if len(self._rows(db)) >= LIMIT:
                fail("DELIVERY_LIMIT", "已达到20份交付记录上界，请保留旧记录后安排维护。")
            for subject_id in sorted(item["subject_id"] for item in selection.values() if item):
                db.execute("SELECT row_version FROM subjects WHERE workspace=%s AND id=%s FOR UPDATE", (self.store.workspace, subject_id))
                self.store._subject(db, subject_id)
            projection = self.preview(selection)
            if projection["sha256"] != payload["expected_preview_sha256"]:
                fail("DELIVERY_PREVIEW_CHANGED", "来源或选项已变化，请重新预览后保存。")
            core = {"record_type": TYPE, "id": "jd-" + uuid.uuid4().hex, "title": title,
                    "created_at": timestamp(), "producer_version": __version__, "projection": projection}
            core["content_sha256"] = lp.digest(lp.encoded(core))
            from .joint_delivery_export import build_exports
            report, package = build_exports(core, self.source_files(projection))
            # 生成期间再核来源，防止初次预览后输入变化却保存旧假设。
            if self.preview(selection)["sha256"] != projection["sha256"]:
                fail("DELIVERY_SOURCE_CHANGED", "生成期间原件发生变化，本次交付未保存。")
            record = seal({**core, "report_sha256": lp.digest(report), "package_sha256": lp.digest(package),
                           "report_b64": base64.b64encode(report).decode("ascii"), "package_b64": base64.b64encode(package).decode("ascii")})
            return self.validate_record(record)
        return self._view(self.store.command(key, "joint_delivery.create", payload, operation))

    # 列已有快照并逐份重新验证，不为列表访问生成新交付。
    def list(self):
        with self.store.connect() as db:
            records = self._rows(db)
        return [self._view(row) for row in records]

    # 具名ID须在当前工作区唯一，读取后仍核保存的工件，而非仅信数据库有一行。
    def _record(self, record_id):
        identifier(record_id, "jd")
        with self.store.connect() as db:
            rows = self._rows(db, record_id)
        if len(rows) != 1:
            fail("DELIVERY_NOT_FOUND", "当前工作区没有这份交付记录。", 404)
        return self.validate_record(rows[0])

    # 详情展示封存内容和当前来源提示，不追加新版本。
    def detail(self, record_id):
        return self._view(self._record(record_id))

    # 下载返回已存并重新核过的原HTML／ZIP字节，不按当前模板重渲染旧交付。
    def artifact(self, record_id, kind):
        if kind not in {"report", "package"}:
            fail("DELIVERY_ARTIFACT", "没有这种交付文件。", 404)
        return base64.b64decode(self._record(record_id)[kind + "_b64"], validate=True)


# 选项查询只接受两侧单值对象；预览和创建受服务停止准入锁约束，不派发目标动作。
def joint_delivery_routes(handler, path, query, key):
    base = "/api/joint-deliveries"
    if path != base and not path.startswith(base + "/"):
        return False
    repo = JointDeliveryRepository(handler.server.root, handler.server.store)
    if path == base + "/options" and handler.command == "GET":
        if set(query) - {"quality_subject_id", "material_subject_id"} or any(len(values) != 1 or not values[0] for values in query.values()):
            fail("DELIVERY_QUERY", "请为每侧指定至多一个对象。", 400)
        handler.send_json(200, repo.options(query.get("quality_subject_id", [None])[0], query.get("material_subject_id", [None])[0]))
        return True
    if query:
        fail("DELIVERY_QUERY", "本操作不接受附加查询参数。", 400)
    if handler.command == "GET":
        if path == base:
            handler.send_json(200, {"items": repo.list()})
            return True
        parts = path.removeprefix(base + "/").split("/")
        if len(parts) == 1:
            handler.send_json(200, repo.detail(parts[0]))
            return True
        if len(parts) == 2 and parts[1] in {"report", "package"}:
            kind = parts[1]
            handler.send_bytes(200, repo.artifact(parts[0], kind), "text/html; charset=utf-8" if kind == "report" else "application/zip",
                               filename="joint-delivery.html" if kind == "report" else "joint-delivery.zip")
            return True
    if handler.command == "POST" and path in {base, base + "/preview"}:
        payload = handler.read_body(maximum=16384)
        with handler.server.execution_admission_lock:
            if handler.server.stopping:
                fail("STOPPING", "控制台正在停止，本次交付操作未开始。", 503)
            result = repo.preview(payload) if path.endswith("/preview") else repo.create(payload, key)
        handler.send_json(200, result)
        return True
    fail("DELIVERY_ROUTE", "交付接口不存在。", 404)
