# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D10 real product-plan repository checks; no target execution or experiments."""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import time
import uuid

import psycopg

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console.plans import PlanRepository, initialize_plans
from product_console.server import CAPABILITIES
from product_console.store import Store, StoreError, canonical


def utc():
    return datetime.now(timezone.utc).isoformat()


def preserved(store):
    result = {}
    with store.connect() as db:
        for table, order in (("subjects", "id"), ("sources", "id"), ("history", "id"), ("associations", "subject_id,record_id")):
            rows = db.execute("SELECT * FROM " + table + " WHERE workspace=%s ORDER BY " + order, (store.workspace,)).fetchall()
            result[table] = {"count": len(rows), "sha256": hashlib.sha256(canonical(rows).encode()).hexdigest()}
    return result


def migrate():
    store = Store.from_root(ROOT, "D10 migration observation")
    before = preserved(store)
    admin = json.loads((ROOT / "runtime/d9/private/database.json").read_text(encoding="utf-8"))["admin"]
    change = initialize_plans(admin)
    after = preserved(store)
    with store.connect() as db:
        row = db.execute("SELECT has_table_privilege(current_user,'product_plan_revisions','UPDATE') AS revisions_update,has_table_privilege(current_user,'product_plan_revisions','DELETE') AS revisions_delete,has_table_privilege(current_user,'product_plan_reviews','UPDATE') AS reviews_update,has_table_privilege(current_user,'product_plan_reviews','DELETE') AS reviews_delete,has_table_privilege(current_user,'product_plans','DELETE') AS heads_delete").fetchone()
    result = {"schema": "d10-product-plan-migration/v1", "recorded_at": utc(), "migration": change,
              "before": before, "after": after, "d9_rows_unchanged": before == after,
              "forbidden_app_privileges": dict(row), "passed": before == after and not any(row.values()),
              "core_plan_objects_written": False, "new_target_runs": 0, "new_security_experiments": 0}
    folder = ROOT / "runtime/d10/migrations" / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8])
    folder.mkdir(parents=True, exist_ok=False)
    (folder / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if not result["passed"]:
        raise AssertionError("D10 migration changed D9 rows or granted mutable historical versions")
    return str(folder / "result.json")


def main():
    started, wall = utc(), time.monotonic()
    observations, failure = [], None
    def check(name, condition):
        if not condition:
            raise AssertionError(name)
        observations.append({"name": name, "passed": True})
    def rejects(name, action, code, status=None):
        try:
            action()
        except StoreError as exc:
            check(name, exc.code == code and (status is None or exc.status == status))
        else:
            raise AssertionError(name + ": operation unexpectedly succeeded")
    key = lambda: str(uuid.uuid4())
    migration = None
    try:
        migration = migrate()
        base = Store.from_root(ROOT, __import__("getpass").getuser() + " / D10 engineering")
        workspace = "engineering-plans-" + uuid.uuid4().hex
        store = Store(base.connection, workspace, base.actor)
        repo = PlanRepository(store, CAPABILITIES)
        check("base_health_accepts_append_only_extension_tables", store.healthy()["database"] == "ready")
        subject_fields = {"kind": "project", "name": "D10工程项目（非检测目标）", "revision": "engineering-v1", "target": "registration-only", "profile": "", "identity_ref": "", "notes": "产品计划仓储样例，不执行目标。"}
        project = store.create_subject(subject_fields, key())
        asset = store.create_subject({**subject_fields, "kind": "asset_group", "name": "D10独立工程资产（非检测目标）"}, key())
        payload = {"subject_id": project["id"], "kind": "quality", "title": "工程质量计划", "purpose": "验证版本化草稿保存", "scope": "仅产品工程资料", "exclusions": "全部目标执行", "constraints": "执行入口关闭；不创建Run。", "checks": [{"id": "check-01", "capability_id": "d4-pytest", "selection_reason": "检查产品计划字段", "target": "registration-only", "expected": "保存数据可回读", "expected_source": "D10具名工程判据", "evidence_required": ["计划内容版本与摘要"], "unknowns": ""}]}
        create_key = key()
        created = repo.create(payload, create_key)
        plan_id = created["plan"]["id"]
        check("quality_draft_created_with_registration_snapshot", created["revision"]["number"] == 1 and created["revision"]["subject_snapshot"]["snapshot_kind"] == "registration_snapshot")
        check("create_has_no_execution_or_core_plan_projection", created["execution_enabled"] is False and created["plan"]["review_state"] == "draft" and "plan_spec_id" not in created)
        check("create_replay_returns_same_plan", repo.create(payload, create_key)["plan"]["id"] == plan_id)
        rejects("same_command_key_different_content_rejected", lambda: repo.create({**payload, "title": "different"}, create_key), "IDEMPOTENCY_CONFLICT", 409)
        rejects("subject_kind_mismatch_rejected", lambda: repo.create({**payload, "subject_id": asset["id"]}, key()), "PLAN_SUBJECT_KIND")
        invalid = deepcopy(payload)
        invalid["checks"][0]["capability_id"] = "d8-method"
        rejects("capability_domain_mismatch_rejected", lambda: repo.create(invalid, key()), "PLAN_CAPABILITY_KIND")
        invalid["checks"][0]["capability_id"] = "not-registered"
        rejects("unknown_capability_rejected", lambda: repo.create(invalid, key()), "PLAN_CAPABILITY_UNKNOWN")
        invalid = deepcopy(payload)
        invalid["checks"] *= 2
        rejects("duplicate_check_ids_rejected", lambda: repo.create(invalid, key()), "PLAN_CHECK_ID")
        invalid["checks"] *= 11
        rejects("check_count_is_bounded", lambda: repo.create(invalid, key()), "PLAN_CHECK_COUNT")
        initial_version = deepcopy(created["revision"])
        review_body = {"expected_version": 1, "revision": 1, "body_sha256": initial_version["body_sha256"], "comment": "仅内容审阅，执行关闭。"}
        review_key = key()
        reviewed = repo.review(plan_id, review_body, review_key)
        check("review_binds_revision_digest_and_server_actor", reviewed["plan"]["review_state"] == "reviewed" and reviewed["reviews"][0]["body_sha256"] == initial_version["body_sha256"] and reviewed["reviews"][0]["actor"] == store.actor)
        check("review_does_not_enable_execution", reviewed["execution_enabled"] is False and reviewed["plan"]["execution_enabled"] is False)
        check("review_command_replay_does_not_append_event", len(repo.review(plan_id, review_body, review_key)["reviews"]) == 1 and len(repo.detail(plan_id)["reviews"]) == 1)
        rejects("stale_review_cas_rejected", lambda: repo.review(plan_id, review_body, key()), "PLAN_REVIEW_STALE", 409)
        update = {**payload, "title": "工程质量计划第二版", "expected_version": 2}
        updated = repo.update(plan_id, update, key())
        check("edit_appends_version_and_clears_current_review", updated["revision"]["number"] == 2 and updated["plan"]["review_state"] == "draft" and not updated["reviews"])
        check("old_revision_bytes_preserved", repo.detail(plan_id, 1)["revision"] == initial_version)
        check("old_revision_review_preserved", len(repo.detail(plan_id, 1)["reviews"]) == 1)
        rejects("old_revision_cannot_be_reviewed_as_current", lambda: repo.review(plan_id, {**review_body, "expected_version": 3}, key()), "PLAN_REVIEW_STALE", 409)
        rejects("stale_edit_cas_rejected", lambda: repo.update(plan_id, update, key()), "PLAN_VERSION_CONFLICT", 409)
        rejects("changing_plan_subject_requires_new_plan", lambda: repo.update(plan_id, {**payload, "subject_id": asset["id"], "expected_version": 3}, key()), "PLAN_BINDING_IMMUTABLE", 409)
        rejects("unknown_revision_rejected", lambda: repo.detail(plan_id, 99), "PLAN_REVISION_NOT_FOUND", 404)
        rejects("wrong_current_digest_rejected", lambda: repo.review(plan_id, {"expected_version": 3, "revision": 2, "body_sha256": "0" * 64, "comment": ""}, key()), "PLAN_REVIEW_STALE", 409)
        store.update_subject(project["id"], {**subject_fields, "target": "changed-current-registration", "expected_version": 1}, key())
        changed = repo.detail(plan_id)
        check("registration_edit_flags_snapshot_difference", changed["subject_changed"] is True and changed["revision"]["subject_snapshot"]["target"] == "registration-only")
        capabilities_changed = deepcopy(CAPABILITIES)
        capabilities_changed[0]["name"] = "工程检查：当前说明变更"
        changed_repo = PlanRepository(store, capabilities_changed)
        check("capability_snapshot_does_not_drift", changed_repo.detail(plan_id)["revision"]["capability_snapshots"][0]["name"] == initial_version["capability_snapshots"][0]["name"])
        security = deepcopy(payload)
        security.update(subject_id=asset["id"], kind="security", title="工程安全计划（内容审阅样例）")
        security["checks"][0].update(capability_id="b017", expected="", expected_source="", evidence_required=[], unknowns="方法未实现，不开展实验。")
        secure = repo.create(security, key())
        check("security_draft_accepts_honest_gaps", secure["plan"]["kind"] == "security" and any("预期来源" in value for value in secure["gaps"]) and any("未实现" in value for value in secure["gaps"]))
        secure = repo.review(secure["plan"]["id"], {"expected_version": 1, "revision": 1, "body_sha256": secure["revision"]["body_sha256"], "comment": "已看过缺口，不批准执行。"}, key())
        check("review_with_gaps_remains_nonexecutable", secure["plan"]["review_state"] == "reviewed" and secure["gaps"] and secure["execution_enabled"] is False)
        check("plan_filter_by_subject_and_kind", len(repo.list(project["id"], "quality")) == 1 and len(repo.list(asset["id"], "security")) == 1 and not repo.list(project["id"], "security"))
        check("revision_list_retains_both_versions", [r["number"] for r in repo.revisions(plan_id)] == [2, 1])
        foreign_store = Store(base.connection, "engineering-foreign-" + uuid.uuid4().hex, base.actor)
        foreign = PlanRepository(foreign_store, CAPABILITIES)
        check("foreign_workspace_cannot_list_plans", not foreign.list())
        rejects("foreign_workspace_detail_rejected", lambda: foreign.detail(plan_id), "PLAN_NOT_FOUND", 404)
        rejects("foreign_workspace_update_rejected", lambda: foreign.update(plan_id, {**payload, "expected_version": 3}, key()), "PLAN_NOT_FOUND", 404)
        rejects("foreign_workspace_subject_reference_rejected", lambda: foreign.create(payload, key()), "SUBJECT_NOT_FOUND", 404)
        reconnected = PlanRepository(Store(base.connection, workspace, base.actor), CAPABILITIES)
        check("new_connection_preserves_plan_versions_and_reviews", len(reconnected.list()) == 2 and len(reconnected.revisions(plan_id)) == 2 and len(reconnected.detail(plan_id, 1)["reviews"]) == 1)
        with store.connect() as db:
            try:
                db.execute("UPDATE product_plan_revisions SET body=body WHERE workspace=%s AND plan_id=%s", (workspace, plan_id))
            except psycopg.errors.InsufficientPrivilege:
                db.rollback()
                check("runtime_role_cannot_modify_saved_revision", True)
            else:
                raise AssertionError("runtime_role_cannot_modify_saved_revision")
        with store.connect() as db:
            try:
                db.execute("DELETE FROM product_plan_reviews WHERE workspace=%s", (workspace,))
            except psycopg.errors.InsufficientPrivilege:
                db.rollback()
                check("runtime_role_cannot_delete_reviews", True)
            else:
                raise AssertionError("runtime_role_cannot_delete_reviews")
        check("formal_workspace_has_no_engineering_plans", all(plan["id"] != plan_id for plan in PlanRepository(base, CAPABILITIES).list()))
    except Exception as exc:
        failure = {"type": type(exc).__name__, "message": str(exc)}
    folder = ROOT / "runtime/d10/plan-checks" / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8])
    folder.mkdir(parents=True, exist_ok=False)
    result = {"schema": "d10-product-plan-checks/v1", "started_at": started, "finished_at": utc(),
              "machine_seconds": round(time.monotonic() - wall, 6), "passed": failure is None,
              "checks": observations, "failure": failure, "migration": migration,
              "new_target_runs": 0, "new_security_experiments": 0, "human_effort": "unknown"}
    path = folder / "result.json"
    path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"passed": failure is None, "checks": len(observations), "result": str(path), "failure": failure}, ensure_ascii=False))
    return 0 if failure is None else 1


if __name__ == "__main__":
    raise SystemExit(main())
