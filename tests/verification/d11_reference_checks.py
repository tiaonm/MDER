# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
# 计划历史引用的真实数据库检查源码；只补注释，不运行其工程写入、并发或负例操作。
"""Real PostgreSQL historical-reference checks in isolated engineering workspaces.

Imports only frozen historical records. No lifecycle actions, target execution,
new advisory queries or security experiments. Negative source tests use a new
missing root or a clearly named corrupt copy, preserving every original byte.
"""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import sys
import time
import uuid

import psycopg

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import history
from product_console.plan_references import PlanReferenceRepository
from product_console.plans import PlanRepository
from product_console.server import CAPABILITIES
from product_console.store import Store, StoreError, canonical


TABLES = {"subjects": "id", "sources": "id", "history": "id", "associations": "subject_id,record_id",
          "product_plans": "id", "product_plan_revisions": "plan_id,revision", "product_plan_reviews": "id",
          "product_plan_reference_sets": "plan_id,plan_revision,reference_version"}


# 按固定表及稳定主键顺序生成工作区行数与内容摘要，用于证明其他工作区未被污染。
def snapshot(store):
    with store.connect() as db:
        values = {}
        for table, order in TABLES.items():
            rows = db.execute("SELECT * FROM " + table + " WHERE workspace=%s ORDER BY " + order, (store.workspace,)).fetchall()
            values[table] = {"count": len(rows), "sha256": sha256(canonical(rows).encode()).hexdigest()}
        return values


# 若显式执行，将在新工程工作区核引用追加、独立CAS、隔离、损坏来源及数据库只追加权限。
# 旧来源负例只用缺失根或新损坏副本；原包、既有生产和D10工程数据前后核摘要。
def main():
    wall = time.monotonic()
    batch = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    output = ROOT / "runtime/d11/reference-checks" / batch
    output.mkdir(parents=True, exist_ok=False)
    result = {"schema": "d11-reference-repository-checks/v1", "batch": batch, "passed": False, "checks": [],
              "new_target_runs": 0, "new_security_experiments": 0, "new_advisory_queries": 0, "lifecycle_actions": 0,
              "engineering_data_preserved": True}

    # 具名保存每项事实并立即断言；异常收尾仍写失败与已发生检查数。
    def check(name, condition):
        result["checks"].append({"name": name, "passed": bool(condition)})
        if not condition:
            raise AssertionError(name)

    # 只接受预期StoreError码及可选HTTP状态；其他异常不冒充拒绝分支通过。
    def rejects(name, action, code, status=None):
        try:
            action()
        except StoreError as exc:
            check(name, exc.code == code and (status is None or exc.status == status))
        else:
            check(name, False)

    key = lambda: str(uuid.uuid4())
    try:
        base = Store.from_root(ROOT, "D11 reference engineering observation")
        prior_engineering = Store(base.connection, "d10-browser-engineering", base.actor)
        before = {"production": snapshot(base), "d10_browser_engineering": snapshot(prior_engineering)}
        result["before"] = before
        sources = history._sources()
        original_paths = [ROOT / source["path"] for source in sources] + [working_path(ROOT, 'product_console/sources.json')]
        original_before = {str(path.relative_to(ROOT)): sha256(path.read_bytes()).hexdigest() for path in original_paths}
        workspace = "engineering-d11-references-" + uuid.uuid4().hex
        store = Store(base.connection, workspace, base.actor)
        other = Store(base.connection, workspace + "-other", base.actor)
        result["workspaces"] = [store.workspace, other.workspace]
        repo, other_repo = PlanReferenceRepository(store, ROOT), PlanReferenceRepository(other, ROOT)
        plans = PlanRepository(store, CAPABILITIES)
        with store.connect() as db:
            privileges = db.execute("SELECT has_table_privilege(current_user,'product_plan_reference_sets','SELECT') AS can_select,has_table_privilege(current_user,'product_plan_reference_sets','INSERT') AS can_insert,has_table_privilege(current_user,'product_plan_reference_sets','UPDATE') AS can_update,has_table_privilege(current_user,'product_plan_reference_sets','DELETE') AS can_delete").fetchone()
        check("app_reference_table_append_only", privileges == {"can_select": True, "can_insert": True, "can_update": False, "can_delete": False})
        quality_bundle = history.load_source(ROOT, sources[0]["id"])
        security_bundle = history.load_source(ROOT, "security-d6-d7-d8-20261026")
        store.import_source(quality_bundle, key())
        store.import_source(security_bundle, key())
        quality = quality_bundle["records"][0]
        sessions = [record for record in security_bundle["records"] if record["method"] == "d8-server-session-logout-v1"]
        session = sessions[0]
        registration = quality["details"]["report_context"]["target"]
        subject_fields = {"kind": "project", "name": "D11工程质量对象（不执行）", "revision": registration["revision_digest"], "target": quality["target"],
                          "profile": registration["profile"], "identity_ref": "", "notes": "仅产品元数据与冻结历史接线检查。"}
        project = store.create_subject(subject_fields, key())
        asset = store.create_subject({**subject_fields, "kind": "asset_group", "name": "D11工程安全资产（不执行）", "revision": "not-a-product-release", "target": session["target"], "profile": "d8-local-windows-v2"}, key())

        # 构造明确禁止目标执行的工程计划，引用保存不创建Run／Evaluation。
        def plan_payload(subject, kind, capability, target):
            return {"subject_id": subject["id"], "kind": kind, "title": "工程" + kind + "计划v1", "purpose": "核历史参考元数据", "scope": "仅已冻结材料", "exclusions": "全部目标执行", "constraints": "不创建Run或Evaluation", "checks": [
                {"id": "check-01", "capability_id": capability, "selection_reason": "核计划与历史对照", "target": target,
                 "expected": "保留精确引用与原件", "expected_source": "D11具名工程验收", "evidence_required": ["历史报告原件"], "unknowns": ""}]}
        qbody = plan_payload(project, "quality", "d4-pytest", quality["target"])
        sbody = plan_payload(asset, "security", "d8-method", session["target"])
        qplan, splan = plans.create(qbody, key()), plans.create(sbody, key())
        qid, sid = qplan["plan"]["id"], splan["plan"]["id"]
        reviewed = plans.review(qid, {"expected_version": 1, "revision": 1, "body_sha256": qplan["revision"]["body_sha256"], "comment": "仅内容审阅，引用独立"}, key())
        # 保存内容审阅快照，后续引用写入不能改变正文或审阅状态。
        content_before = deepcopy(reviewed)
        empty = repo.get(qid, 1)
        check("unwritten_reference_set_is_implicit_zero", empty["reference_version"] == 0 and empty["reference_sha256"] is None and empty["refs"] == [])
        check("empty_reference_has_per_check_gap_and_execution_off", bool(empty["checks"][0]["gaps"]) and empty["reference_only"] and empty["execution_enabled"] is False)
        qref = {"check_id": "check-01", "record_id": quality["id"], "file_ids": [quality["report_file_id"]], "reason": "参考同方法同目标的既有报告；不是当前计划执行。"}

        # 每次请求绑定计划正文摘要及引用集预期版本，避免把内容CAS和引用CAS混为一个字段。
        def body(plan, refs, expected=0):
            return {"plan_body_sha256": plan["revision"]["body_sha256"], "expected_reference_version": expected, "refs": refs}
        qrequest, save_key = body(qplan, [qref]), key()
        saved = repo.put(qid, 1, qrequest, save_key)
        check("quality_reference_saves_exact_record_file_digests", saved["reference_version"] == 1 and saved["refs"][0]["record_snapshot"]["record_sha256"] == sha256(canonical(quality).encode()).hexdigest() and saved["refs"][0]["file_snapshots"][0]["id"] == quality["report_file_id"])
        check("current_source_is_verified_separately", saved["refs"][0]["integrity"]["status"] == "verified" and "不等于" in saved["refs"][0]["integrity"]["reason"])
        check("recorded_quality_fields_compare_without_pass", all(item["state"] == "same" for item in saved["refs"][0]["comparisons"].values()) and not {"verdict", "passed", "evaluation", "run_id"}.intersection(saved) and saved["reference_only"])
        replay = repo.put(qid, 1, qrequest, save_key)
        check("idempotent_replay_keeps_single_set", replay["reference_sha256"] == saved["reference_sha256"] and len(repo.versions(qid, 1)) == 1)
        rejects("same_key_different_reason_rejected", lambda: repo.put(qid, 1, body(qplan, [{**qref, "reason": "changed"}]), save_key), "IDEMPOTENCY_CONFLICT", 409)
        rejects("stale_reference_cas_rejected", lambda: repo.put(qid, 1, qrequest, key()), "REFERENCE_VERSION_CONFLICT", 409)
        rejects("wrong_plan_body_hash_rejected", lambda: repo.put(qid, 1, {**body(qplan, [qref], 1), "plan_body_sha256": "0" * 64}, key()), "REFERENCE_PLAN_DIGEST", 409)
        rejects("unknown_check_rejected", lambda: repo.put(qid, 1, body(qplan, [{**qref, "check_id": "not-a-check"}], 1), key()), "REFERENCE_CHECK_NOT_FOUND")
        rejects("file_from_other_record_rejected", lambda: repo.put(qid, 1, body(qplan, [{**qref, "file_ids": [session["report_file_id"]]}], 1), key()), "REFERENCE_FILE_NOT_FOUND", 404)
        rejects("cross_domain_history_rejected", lambda: repo.put(qid, 1, body(qplan, [{**qref, "record_id": session["id"], "file_ids": []}], 1), key()), "REFERENCE_DOMAIN_MISMATCH")
        rejects("cross_workspace_plan_get_rejected", lambda: other_repo.get(qid, 1), "PLAN_NOT_FOUND", 404)
        rejects("cross_workspace_plan_put_rejected", lambda: other_repo.put(qid, 1, qrequest, key()), "PLAN_NOT_FOUND", 404)
        foreign_bundle = history.load_source(ROOT, sources[1]["id"])
        other.import_source(foreign_bundle, key())
        foreign = foreign_bundle["records"][0]
        rejects("history_only_in_other_workspace_rejected", lambda: repo.put(qid, 1, body(qplan, [{**qref, "record_id": foreign["id"], "file_ids": []}], 1), key()), "HISTORY_NOT_FOUND", 404)
        rejects("more_than_40_refs_rejected", lambda: repo.put(qid, 1, body(qplan, [qref] * 41, 1), key()), "REFERENCE_COUNT")
        rejects("more_than_10_files_rejected", lambda: repo.put(qid, 1, body(qplan, [{**qref, "file_ids": [str(i) for i in range(11)]}], 1), key()), "REFERENCE_FILE_COUNT")
        rejects("duplicate_refs_rejected", lambda: repo.put(qid, 1, body(qplan, [qref, qref], 1), key()), "REFERENCE_DUPLICATE")
        rejects("duplicate_files_rejected", lambda: repo.put(qid, 1, body(qplan, [{**qref, "file_ids": qref["file_ids"] * 2}], 1), key()), "REFERENCE_DUPLICATE")
        rejects("empty_reason_rejected", lambda: repo.put(qid, 1, body(qplan, [{**qref, "reason": " "}], 1), key()), "REFERENCE_FIELDS")
        check("reference_save_does_not_change_content_review", plans.detail(qid, 1) == content_before)
        srefs = [{"check_id": "check-01", "record_id": record["id"], "file_ids": [record["report_file_id"]], "reason": "同一检查的受控样例历史参考。"} for record in sessions]
        ssaved = repo.put(sid, 1, body(splan, srefs), key())
        check("four_sample_references_remain_one_inspection", len(ssaved["refs"]) == 4 and len({ref["record_snapshot"]["presentation"]["inspection_id"] for ref in ssaved["refs"]}) == 1)
        check("synthetic_target_version_is_not_applicable", all(ref["comparisons"]["target_version"]["state"] == "not_applicable" for ref in ssaved["refs"]))
        check("inapplicable_target_version_is_explanation_not_gap", ssaved["checks"][0]["gaps"] == [] and all(ref["comparisons"]["target_version"]["reason"] for ref in ssaved["refs"]))
        check("security_snapshot_preserves_grade_time_method", all(ref["record_snapshot"]["executed_at"] and ref["record_snapshot"]["method"] == session["method"] and "未经独立复核" in ref["record_snapshot"]["evidence_grade"] for ref in ssaved["refs"]))
        mismatched_body = plan_payload(project, "quality", "d4-openapi", "different-target")
        mismatch_plan = plans.create(mismatched_body, key())
        mismatch = repo.put(mismatch_plan["plan"]["id"], 1, body(mismatch_plan, [{**qref, "file_ids": []}]), key())
        check("method_and_target_mismatch_can_save_but_remain_explicit", mismatch["refs"][0]["comparisons"]["method"]["state"] == "different" and mismatch["refs"][0]["comparisons"]["target"]["state"] == "different")
        check("record_only_reference_has_file_gap", any("未指定证据文件" in gap for gap in mismatch["checks"][0]["gaps"]))
        # 原引用快照可保留，但当前源缺失必须重新呈现缺口，包括幂等重放读取。
        missing_repo = PlanReferenceRepository(store, output / "missing-source-root")
        missing = missing_repo.get(qid, 1)
        check("missing_source_retains_snapshot_but_reports_gap", missing["refs"][0]["integrity"]["status"] == "missing" and missing["reference_sha256"] == saved["reference_sha256"] and missing["checks"][0]["gaps"])
        missing_replay = missing_repo.put(qid, 1, qrequest, save_key)
        check("idempotent_put_replay_rechecks_current_source", missing_replay["reference_version"] == 1 and missing_replay["refs"][0]["integrity"]["status"] == "missing")
        definition = next(source for source in sources if source["id"] == quality["source_id"])
        corrupt_root = output / "negative-corrupt-source-copy"
        corrupt_path = corrupt_root / definition["path"]
        corrupt_path.parent.mkdir(parents=True)
        # 只向本批新副本追加坏字节，不能直接修改登记原ZIP来构造负例。
        corrupt_path.write_bytes((ROOT / definition["path"]).read_bytes() + b"\nD11 negative test copy; original preserved\n")
        corrupt = PlanReferenceRepository(store, corrupt_root).get(qid, 1)
        check("corrupt_source_copy_reports_digest_mismatch", corrupt["refs"][0]["integrity"]["status"] == "digest_mismatch" and corrupt["reference_sha256"] == saved["reference_sha256"])
        export = repo.export(qid, 1, 1)
        check("export_fixed_payload_hash_recomputes", sha256(canonical(export["digest_payload"]).encode()).hexdigest() == export["reference_sha256"] and export["reference_only"] and export["execution_enabled"] is False)
        check("reverse_shows_exact_plan_revision", any(item["plan_id"] == qid and item["plan_revision"] == 1 and item["reference_version"] == 1 for item in repo.reverse(quality["id"])))
        updated = plans.update(qid, {**qbody, "title": "工程quality计划v2", "expected_version": reviewed["plan"]["row_version"]}, key())
        check("new_plan_content_does_not_inherit_references", repo.get(qid, 2)["reference_version"] == 0 and repo.get(qid, 2)["refs"] == [])
        check("old_plan_revision_references_remain", repo.get(qid, 1, 1)["reference_sha256"] == saved["reference_sha256"])
        reverse = next(item for item in repo.reverse(quality["id"]) if item["plan_id"] == qid)
        check("reverse_uses_bound_revision_title_not_current_head", reverse["plan_title"] == qbody["title"] and reverse["current_plan_revision"] == 2)
        old_append = repo.put(qid, 1, body(qplan, [{**qref, "reason": "旧内容版本仍可追加独立引用。"}], 1), key())
        check("old_content_revision_can_append_reference_set", old_append["reference_version"] == 2 and plans.detail(qid)["plan"]["row_version"] == updated["plan"]["row_version"])
        check("reference_version_history_keeps_old_sets", [item["reference_version"] for item in repo.versions(qid, 1)] == [2, 1] and repo.get(qid, 1, 1)["refs"][0]["reason"] == qref["reason"])

        # 不同幂等键争同一引用版本，只允许一个新版本成功，另一个须版本冲突。
        def racing(reason):
            try:
                return repo.put(qid, 1, body(qplan, [{**qref, "reason": reason}], 2), key())["reference_version"]
            except StoreError as exc:
                return exc.code
        with ThreadPoolExecutor(max_workers=2) as pool:
            race = list(pool.map(racing, ("并发甲", "并发乙")))
        check("distinct_idempotency_keys_cas_one_winner", sorted(str(item) for item in race) == ["3", "REFERENCE_VERSION_CONFLICT"])
        # 清空是追加空引用集，不删除旧版本；反向关联只显示最新集的成员关系。
        cleared = repo.put(qid, 1, body(qplan, [], 3), key())
        check("clear_appends_empty_set_without_deleting_history", cleared["reference_version"] == 4 and cleared["refs"] == [] and len(repo.versions(qid, 1)) == 4)
        check("reverse_uses_latest_set_not_removed_old_membership", not any(item["plan_id"] == qid for item in repo.reverse(quality["id"])))
        check("explicit_initial_version_zero_is_still_empty", repo.get(qid, 1, 0)["reference_version"] == 0 and repo.get(qid, 1, 0)["refs"] == [])
        rejects("unknown_reference_version_rejected", lambda: repo.get(qid, 1, 999), "REFERENCE_SET_NOT_FOUND", 404)
        # 核数据库权限本身拒绝历史更新／删除，不能仅依赖应用层没有提供编辑接口。
        for verb in ("UPDATE", "DELETE"):
            try:
                with store.connect() as db:
                    statement = ("UPDATE product_plan_reference_sets SET actor=actor" if verb == "UPDATE" else "DELETE FROM product_plan_reference_sets") + " WHERE workspace=%s"
                    db.execute(statement, (workspace,))
            except psycopg.errors.InsufficientPrivilege:
                check("app_cannot_" + verb.lower() + "_reference_history", True)
            else:
                check("app_cannot_" + verb.lower() + "_reference_history", False)
        after = {"production": snapshot(base), "d10_browser_engineering": snapshot(prior_engineering)}
        check("formal_and_prior_engineering_data_unchanged", before == after)
        original_after = {str(path.relative_to(ROOT)): sha256(path.read_bytes()).hexdigest() for path in original_paths}
        check("all_original_archives_and_catalog_bytes_unchanged", original_before == original_after)
        result.update({"passed": True, "after": after, "original_sha256_before": original_before, "original_sha256_after": original_after,
                       "engineering_snapshot": snapshot(store), "plans": {"quality": qid, "security": sid, "method_mismatch": mismatch_plan["plan"]["id"]},
                       "quality_reference_export": export, "security_reference_set": ssaved, "concurrent_outcomes": race})
    except Exception as exc:
        result["error"] = ("AssertionError: " + str(exc)) if isinstance(exc, AssertionError) else type(exc).__name__
    finally:
        result.update({"check_count": len(result["checks"]), "machine_seconds": round(time.monotonic() - wall, 6)})
        path = output / "result.json"
        path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"passed": result["passed"], "checks": result["check_count"], "result": str(path), "error": result.get("error")}, ensure_ascii=False))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
