"""D148：既有真实平台注册项目的 AI→受托复核→经验→规则试用完整验收。

只调用已有服务/API；不导入目标、不运行目标、不扩来源额度。一次模型派发，
原件只增不改。实验通道与正式通道区分，内部评价不冒充独立生产准入。
"""
from pathlib import Path
import ast
import getpass
import json
import subprocess
import sys
import threading
import time
import traceback
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests/verification")]
import psutil
from product_console.environment import Environment
from product_console.store import Store
from product_console.server import ConsoleServer
from product_console.security import contracts as c
from product_console.security.projects import SecurityProjects
from product_console.security.ai.routes import manager_for as ai_for
from product_console.security.ai.experience import Experiences
from d108_platform import Client, WORKSPACE

SNAPSHOT = "ss-e0706f54959a5ced806fbd53df68145c"
ANALYSIS = "st-110d194d1d855af8993407b9281274a2"
CONTEXT = "context.63b37b168508b429df122f08a8311bb3fed0f94b039432fa5ea62fa19ec48838"


def save(path, value):
    """保存本轮独占原件，不能用新结果覆盖旧失败。"""
    with Path(path).open("xb") as stream:
        stream.write(c.encoded(value))


def history(store):
    """只取行身份/摘要，避免把连接口令和所有历史正文复制进新一轮。"""
    with store.connect() as db:
        return {name: db.execute(query).fetchall() for name, query in {
            "objects": "SELECT workspace,kind,id,payload_sha256 FROM security_objects ORDER BY workspace,kind,id",
            "jobs": "SELECT workspace,id,request_sha256 FROM security_jobs ORDER BY workspace,id",
            "ai": "SELECT workspace,kind,id,payload_sha256 FROM security_ai_records ORDER BY workspace,kind,id",
            "rules": "SELECT workspace,kind,id,payload_sha256 FROM security_rule_records ORDER BY workspace,kind,id",
        }.items()}


def start_server(store):
    """使用真实PostgreSQL和真实HTTP服务，随机回环端口不接管当前用户窗口。"""
    server = ConsoleServer(("127.0.0.1", 0), ROOT, store=store)
    broker = ai_for(server)
    recovered = broker.recover()
    if recovered or broker.has_active():
        server.server_close()
        raise RuntimeError("UNEXPECTED_PREEXISTING_AI_RESPONSIBILITY")
    thread = threading.Thread(target=server.serve_forever, name="D148-platform", daemon=True)
    thread.start()
    return server, thread, Client(server)


def stop_server(server, thread):
    """只回收本批服务/AI线程和监听，不操作外部程序或全局服务。"""
    broker = ai_for(server)
    ai_exited = broker.close()
    server.shutdown()
    thread.join(timeout=10)
    server.server_close()
    return {"ai_threads_exited": ai_exited, "ai_active": broker.has_active(),
            "requests_drained": server.drain(), "platform_thread_exited": not thread.is_alive(),
            "listener_closed": True}


def source_review(server, snapshot):
    """回核实际登记CAS字节和处理/路由，源码意见不冒充独立人工或运行时证明。"""
    projects = SecurityProjects(ROOT, server.store)
    detail = projects.detail(snapshot)
    snap = detail["snapshot"]
    names = ("introduction/apis.py", "introduction/urls.py", "pygoat/urls.py", "introduction/views.py")
    rows = []
    sources = {}
    for name in names:
        entry = next(x for x in snap["files"] if x["path"] == name)
        raw = projects.sources.read(snap["upload_id"], entry)
        if c.digest(raw) != entry["sha256"] or len(raw) != entry["bytes"]:
            raise RuntimeError("REGISTERED_REVIEW_SOURCE_CHANGED")
        text = raw.decode("utf8")
        sources[name] = text
        rows.append({"path": name, "sha256": c.digest(raw), "bytes": len(raw)})
    text = sources["introduction/apis.py"]
    tree = ast.parse(text)
    function = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "log_function_checker")
    statements = {node.lineno: ast.unparse(node) for node in ast.walk(function)
                  if isinstance(node, (ast.Assign, ast.Expr))}
    # 在准确函数内复核实际赋值/写入关系，不再把全文件词命中当成数据流证明。
    expected = {59: "log_code = request.POST.get('log_code')", 60: "api_code = request.POST.get('api_code')",
        62: "log_filename = os.path.join(dirname, 'playground/A9/main.py')",
        63: "api_filename = os.path.join(dirname, 'playground/A9/api.py')",
        64: "f = open(log_filename, 'w')", 65: "f.write(log_code)",
        67: "f = open(api_filename, 'w')", 68: "f.write(api_code)"}
    if any(statements.get(line) != value for line, value in expected.items()):
        raise RuntimeError("SOURCE_REVIEW_EXACT_FLOW_CHANGED")
    route_calls = [node for node in ast.walk(ast.parse(sources["introduction/urls.py"]))
                   if isinstance(node, ast.Call) and node.lineno == 82]
    if not any(any(isinstance(arg, ast.Attribute) and ast.unparse(arg) == "apis.log_function_checker"
                   for arg in node.args) for node in route_calls):
        raise RuntimeError("SOURCE_REVIEW_HANDLER_ROUTE_CHANGED")
    root_routes = ast.parse(sources["pygoat/urls.py"])
    if not any(isinstance(node, ast.Call) and node.lineno == 24 and
               any(isinstance(arg, ast.Constant) and arg.value == "introduction.urls" for arg in node.args)
               for node in ast.walk(root_routes)):
        raise RuntimeError("SOURCE_REVIEW_ROOT_ROUTE_CHANGED")
    lines = text.splitlines()
    return {"schema": "d148-delegated-source-review/1", "snapshot_id": snapshot,
        "source_sha256": snap["source_sha256"], "files": rows,
        "handler_excerpt": [{"line": n, "text": lines[n-1]} for n in range(54, 71)],
        "checked_assignments": expected,
        "route_and_auth_excerpts": [{"path": name, "lines": [{"line": n,
            "text": sources[name].splitlines()[n-1]} for n in numbers]} for name, numbers in (
                ("introduction/urls.py", range(80, 84)), ("pygoat/urls.py", range(22, 26)),
                ("introduction/views.py", range(598, 604)))],
        "origin": "delegated_source_review", "independent_human_verdict": False,
        "decision": "conditional_source_integrity_review_pattern",
        "conditions": ["Django请求字段经处理函数写入固定服务端Python源码；仅作为条件性源码完整性复核候选。",
            "须检查实际写入处理函数的鉴权/授权与部署入口，不能借讨论页面的认证替代处理函数授权。",
            "实际可达性、写权限、重新载入方式和用户/进程隔离仍需部署证据。"],
        "exceptions": ["固定路径不支持路径遍历结论；普通数据写入不是同一模式。",
            "已核实授权且隔离的编辑/教学功能须按权限边界另判。",
            "已有import不证明重新载入；本轮未写目标文件或验证提交内容执行。",
            "仅固定源码/版本的静态意见，不是通用已确认缺陷或独立准确率成绩。"]}


def run_browser(out):
    """追踪本轮新建浏览器树；超时也只回收匹配创建时间的自有进程。"""
    owned = {}
    process = None

    def absent(row):
        try:
            return abs(psutil.Process(row["pid"]).create_time()-row["create_time"]) > .01
        except psutil.NoSuchProcess:
            return True

    try:
        with (out / "browser.stdout.log").open("xb") as stdout, (out / "browser.stderr.log").open("xb") as stderr:
            process = subprocess.Popen(["node", str(Path(__file__).with_name("browser.mjs")), str(out)],
                cwd=ROOT, stdout=stdout, stderr=stderr, stdin=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NO_WINDOW)
            parent = psutil.Process(process.pid)
            owned[parent.pid] = {"pid": parent.pid, "create_time": parent.create_time()}
            deadline = time.monotonic() + 160
            while process.poll() is None and time.monotonic() < deadline:
                try:
                    for child in parent.children(recursive=True):
                        owned[child.pid] = {"pid": child.pid, "create_time": child.create_time()}
                except psutil.NoSuchProcess:
                    pass
                time.sleep(.1)
            if process.poll() is None:
                raise TimeoutError("BROWSER_BUDGET")
        return process.returncode, json.loads((out / "browser-result.json").read_bytes())
    finally:
        for row in reversed(list(owned.values())):
            if not absent(row):
                try:
                    psutil.Process(row["pid"]).terminate()
                except psutil.NoSuchProcess:
                    pass
        if process is not None:
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        deadline = time.monotonic() + 10
        while any(not absent(row) for row in owned.values()) and time.monotonic() < deadline:
            time.sleep(.1)
        remaining = [row for row in owned.values() if not absent(row)]
        save(out / "browser-cleanup.json", {"observed": list(owned.values()), "remaining": remaining})
        if remaining:
            raise RuntimeError("OWNED_BROWSER_EXIT_UNKNOWN")


def main():
    """连续执行具名业务链；实质前置失败保留，finally始终核本批清理责任。"""
    if sys.argv[1:] != ["--execute"]:
        raise SystemExit("Requires explicit --execute")
    out = ROOT / "runtime/d148" / ("run-" + time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6])
    out.mkdir(parents=True)
    checks = []
    env = Environment(ROOT)
    db_started = False
    server = thread = store = None
    before = None
    previous_stderr = sys.stderr
    log = (out / "service.stderr.log").open("x", encoding="utf8")
    result = {"schema": "d148-fullchain/1", "passed": False, "status": "preparing",
        "product_ai_jobs": [], "target_started": False, "docker_calls": 0, "source_imports": 0,
        "production_published": False, "model_generated_code_executed": False, "workspace": WORKSPACE}
    cleanup = {}

    def check(name, condition, detail=None):
        row = {"name": name, "passed": bool(condition), "detail": detail}
        checks.append(row)
        save(out / ("check-%03d.json" % len(checks)), row)
        if not condition:
            raise AssertionError(name)

    def post(path, payload, label):
        # 幂等键按本轮固定动作生成；重放只读取已提交事实，不重新派发模型。
        value = client.call(path, payload, key=out.name + ":" + label)
        save(out / (label + ".json"), value)
        return value

    try:
        save(out / "authorization.json", {"request": "直接跑一次完整的链路，非必要不停",
            "goals": ["G-PLAN", "G-SECURITY", "G-EVIDENCE", "G-RETEST"],
            "provider": "codex_pro", "inference_jobs_max": 1, "automatic_retry": False,
            "source": SNAPSHOT, "analysis": ANALYSIS, "old_blocked_task_retried": False,
            "source_quota_changes": False, "target_execution": False,
            "scope": "real_http_ai_experience_rule_candidate_evaluation_trial_ui_restart"})
        available = psutil.virtual_memory().available
        check("ai_only_memory_precheck", available >= 1536 * 1024 * 1024,
              {"available_bytes": available, "minimum_bytes": 1536 * 1024 * 1024,
               "native_4GiB_5second_groups_executed": False})
        database_before = env.status()
        save(out / "database-before.json", database_before)
        if database_before["state"] != "running":
            save(out / "database-start.json", env.start())
            db_started = True
        root_store = Store.from_root(ROOT, getpass.getuser())
        before = history(root_store)
        save(out / "old-records-before.json", before)
        store = Store(root_store.connection, WORKSPACE, getpass.getuser())
        sys.stderr = log
        server, thread, client = start_server(store)
        save(out / "server.json", {"origin": server.origin, "workspace": WORKSPACE})
        sources_before = client.call("/projects")["items"]
        tasks_before = sorted(t["id"] for t in client.call("/tasks")["items"])
        check("actual_registered_snapshot_exists", any(x["id"] == SNAPSHOT for x in sources_before))
        current_analysis = client.call("/projects/" + SNAPSHOT + "/analysis")
        save(out / "latest-project-analysis.json", current_analysis)
        # 本链明确选用已冻结的历史分析，不把后来新增的“最新分析”强行当成同一ID。
        # 旧任务还须由真实API重新读回；下一步regions/build继续核其原工件和源码绑定。
        chosen_analysis = client.call("/tasks/" + ANALYSIS)
        save(out / "selected-analysis-state.json", chosen_analysis)
        check("retained_native_analysis_readable", chosen_analysis["status"] == "completed")
        regions = client.call("/projects/" + SNAPSHOT + "/ai/regions/" + ANALYSIS)["items"]
        selected = next(x for x in regions if x["id"] == CONTEXT)
        check("new_review_not_old_blocked_material", selected["kind"] == "independent_review" and
              all(x["path"] == "introduction/apis.py" for x in selected["locations"]))
        review = source_review(server, SNAPSHOT)
        save(out / "delegated-source-review.json", review)
        initial_rules = client.call("/ai/rules")
        check("existing_schema_no_migration", client.call("/ai/status")["schema_ready"] and initial_rules["schema_ready"])
        probe = post("/ai/codex/probe", {}, "metadata-probe")
        check("subscription_metadata_no_inference", probe["auth_type"] == "chatgpt" and probe["model_calls"] == 0 and probe["local_exit_confirmed"])
        body = {"analysis_task_id": ANALYSIS, "mode": "independent_review", "context_ids": [CONTEXT]}
        preview = post("/projects/" + SNAPSHOT + "/ai/preview", body, "preview")
        accepted = post("/projects/" + SNAPSHOT + "/ai", {**body, "provider": "codex_pro",
            "context_sha256": preview["transport_sha256"], "confirm_external": True,
            "expected_settings_revision": probe["revision"]}, "accepted")
        result["product_ai_jobs"].append(accepted["id"])
        deadline = time.monotonic() + 290
        while time.monotonic() < deadline:
            detail = client.call("/ai/jobs/" + accepted["id"])
            if detail["state"]["state"] not in {"queued", "dispatching", "running"}:
                break
            time.sleep(.5)
        else:
            raise TimeoutError("REAL_AI_JOB_WAIT_TIMEOUT_NO_RETRY")
        save(out / "completed-ai.json", detail)
        check("real_broker_completed_and_cleaned", detail["state"]["state"] == "completed" and detail["state"]["local_exit_confirmed"], detail["state"])
        result["usage"] = detail["provider_receipt"].get("usage")
        candidates = [f for f in detail["result"]["findings"] if f["disposition"] == "risk_candidate" and
            any(word in f["title"] + f["explanation"] for word in ("源码", "Python", "代码文件")) and
            any(word in f["title"] + f["explanation"] for word in ("写入", "覆盖", "写文件")) and
            any(r["path"] == "introduction/apis.py" and r["quote_start_line"] <= 69 and
                r["quote_start_line"] + r["quote"].count("\n") >= 59 for r in f["references"])]
        check("actual_ai_identifies_reviewed_write_region", bool(candidates), [f["title"] for f in detail["result"]["findings"]])
        finding = candidates[0]
        save(out / "recipe-mapping-review.json", {"finding": finding, "source_review_sha256": c.digest(c.encoded(review)),
            "recipe": initial_rules["recipe"], "decision": "existing_fixed_request_to_python_source_write_recipe_applicable",
            "basis": "准确处理函数赋值、固定源码路径和write语句及路由已逐项核实；模型意见保留条件与未知。",
            "new_detection_algorithm_authored": False, "independent_human_verdict": False})
        proposed = post("/ai/jobs/" + accepted["id"] + "/propose", {"finding_id": finding["id"]}, "experience-pending")
        check("experience_not_auto_approved", proposed["status"] == "pending")
        review_sha = c.digest(c.encoded(review))
        approved = post("/ai/experiences/" + proposed["experience_id"] + "/review", {
            "expected_previous_id": proposed["id"], "status": "approved", "origin": "delegated_source_review", "days": 90,
            "note": "用户委托连续完成本链；依据本轮CAS原源码复核，SHA256 " + review_sha +
                "。仅批准为条件性审查经验，非用户独立人工结论、非已确认漏洞。",
            "refinement": {"kind": "risk_pattern", "conditions": review["conditions"], "exceptions": review["exceptions"]}}, "experience-reviewed")
        check("review_attribution_and_original_retained", approved["review_origin"] == "delegated_source_review" and approved["previous_id"] == proposed["id"])
        draft = post("/ai/rules/drafts", {"experience_version": approved["id"],
            "expected_recipe_sha256": initial_rules["recipe_sha256"]}, "rule-draft")
        evaluated = post("/ai/rules/drafts/" + draft["id"] + "/evaluate", {
            "expected_draft_sha256": draft["sha256"]}, "rule-evaluation")
        check("fixed_internal_cases_actually_evaluated", evaluated["passed"] and bool(evaluated["results"]) and
              all(r["passed"] for r in evaluated["results"]) and not evaluated["promotion_eligible"],
              {"cases": len(evaluated["results"]), "independent_external": evaluated["independent_external"]})
        trial = post("/ai/rules/drafts/" + draft["id"] + "/trial", {
            "snapshot_id": SNAPSHOT, "expected_draft_sha256": draft["sha256"]}, "rule-trial")
        check("real_snapshot_rule_trial_without_ai_or_target", bool(trial["candidates"]) and trial["model_calls"] == 0 and
              trial["source_execution"] is False and trial["security_confirmation"] is False)
        check("trial_real_write_evidence_located", "introduction/apis.py" in json.dumps(trial["candidates"]))
        # 新预览只检索经验，不再推理；它证明经验回流到后续提示，而非自动多扣额度。
        followup = post("/projects/" + SNAPSHOT + "/ai/preview", body, "experience-retrieval-preview")
        check("approved_experience_retrieved", any(x["id"] == approved["id"] for x in followup["experiences"]))
        view = client.call("/ai/rules")
        check("rule_history_and_trial_readable", any(x["id"] == draft["id"] for x in view["drafts"]) and
              any(x["id"] == trial["id"] for x in view["runs"]))
        check("no_formal_or_experimental_channel_changed", view["channels"] == initial_rules["channels"])
        # 为真实浏览器检查提供本批身份；页面只读不能再次派发/审核/发布。
        browser_target = {"origin": server.origin, "snapshot_id": SNAPSHOT, "draft_id": draft["id"],
            "ai_job_id": accepted["id"], "experience_version": approved["id"],
            "project_name": next(x["name"] for x in sources_before if x["id"] == SNAPSHOT)}
        save(out / "browser-target.json", browser_target)
        browser_code, browser_result = run_browser(out)
        check("actual_browser_workbenches", browser_code == 0 and browser_result["passed"], browser_result)
        jobs_before_restart = ai_for(server).repo.list("job")
        rules_before_restart = client.call("/ai/rules")
        save(out / "before-restart.json", {"ai_jobs": jobs_before_restart, "rules": rules_before_restart})
        first_cleanup = stop_server(server, thread)
        server = thread = None
        save(out / "first-server-cleanup.json", first_cleanup)
        check("first_server_fully_exited", first_cleanup["ai_threads_exited"] and not first_cleanup["ai_active"] and
              first_cleanup["platform_thread_exited"] and first_cleanup["requests_drained"])
        server, thread, client = start_server(store)
        reread = client.call("/ai/jobs/" + accepted["id"])
        check("restart_exact_ai_result", reread["result"] == detail["result"] and reread["events"] == detail["events"])
        check("restart_exact_rule_history", client.call("/ai/rules") == rules_before_restart)
        check("restart_did_not_dispatch_ai", ai_for(server).repo.list("job") == jobs_before_restart)
        check("registered_sources_and_native_tasks_unchanged", client.call("/projects")["items"] == sources_before and
              sorted(t["id"] for t in client.call("/tasks")["items"]) == tasks_before)
        result.update(passed=True, status="completed", ai_job=accepted["id"], experience_version=approved["id"],
            draft_id=draft["id"], evaluation_id=evaluated["id"], trial_id=trial["id"],
            internal_cases=len(evaluated["results"]), trial_candidates=len(trial["candidates"]),
            trial_gaps=len(trial["gaps"]), rule_trial_model_calls=0,
            publication_state="candidate_evaluated_and_trialed_not_production_eligible")
    except Exception as exc:
        result.update(status="failed", error_type=type(exc).__name__, error=str(exc)[:600])
        (out / "failure.traceback.txt").write_text(traceback.format_exc(), encoding="utf8")
    finally:
        if server is not None:
            try:
                cleanup["server"] = stop_server(server, thread)
            except Exception as exc:
                cleanup["server_error"] = type(exc).__name__
        if before is not None and store is not None:
            try:
                after = history(store)
                save(out / "records-after.json", after)
                missing = {kind: [x for x in rows if x not in after[kind]] for kind, rows in before.items()}
                cleanup["old_records_preserved"] = not any(missing.values())
                save(out / "history-verification.json", {"preserved": cleanup["old_records_preserved"], "missing_or_changed": missing})
            except Exception as exc:
                cleanup["history_error"] = type(exc).__name__
        if db_started:
            try:
                cleanup["database"] = env.stop()
            except Exception as exc:
                cleanup["database_error"] = type(exc).__name__
        sys.stderr = previous_stderr
        log.close()
        save(out / "cleanup.json", cleanup)
        save(out / "checks.json", checks)
        result["checks_passed"] = sum(x["passed"] for x in checks)
        result["checks_total"] = len(checks)
        exit_state = cleanup.get("server", {})
        server_clean = (exit_state.get("ai_threads_exited") is True and not exit_state.get("ai_active", True)
                        and exit_state.get("platform_thread_exited") is True and exit_state.get("requests_drained") is True
                        and exit_state.get("listener_closed") is True)
        if not cleanup.get("old_records_preserved", False) or not server_clean or any(k.endswith("error") for k in cleanup):
            result.update(passed=False, status="cleanup_or_history_unconfirmed")
        save(out / "result.json", result)
        files = [{"path": p.relative_to(ROOT).as_posix(), "bytes": p.stat().st_size, "sha256": c.digest(p.read_bytes())}
                 for p in sorted(out.rglob("*")) if p.is_file()]
        save(out / "manifest.json", {"files": files, "self_excluded": True})
    print(json.dumps({"passed": result["passed"], "status": result["status"], "result": str(out / "result.json")}, ensure_ascii=False))
    return 0 if result["passed"] else 1


def resume_completed(original):
    """只接续已提交业务原件后的界面/重启验收；本路径没有提交AI或重算规则入口。"""
    original = Path(original).resolve(strict=True)
    if original.parent != (ROOT / "runtime/d148").resolve() or not original.name.startswith("run-"):
        raise ValueError("CONTINUATION_SCOPE")
    out = original / ("continuation-" + time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6])
    out.mkdir()
    checks = []
    cleanup = {}
    env = Environment(ROOT)
    db_started = False
    server = thread = store = None
    before = None
    log = (out / "service.stderr.log").open("x", encoding="utf8")
    previous_stderr = sys.stderr
    result = {"schema": "d148-fullchain-continuation/1", "passed": False, "status": "preparing",
        "original_run": original.relative_to(ROOT).as_posix(), "additional_model_calls": 0,
        "additional_native_or_rule_runs": 0, "target_started": False, "docker_calls": 0,
        "source_imports": 0, "production_published": False, "workspace": WORKSPACE}

    def load(name):
        return json.loads((original / (name + ".json")).read_bytes())

    def check(name, condition, detail=None):
        row = {"name": name, "passed": bool(condition), "detail": detail}
        checks.append(row)
        save(out / ("check-%03d.json" % len(checks)), row)
        if not condition:
            raise AssertionError(name)

    try:
        # 先核原批结束索引；不以启动器退出/缓存标签代替真实API回读。
        manifest = load("manifest")
        for entry in manifest["files"]:
            raw = (ROOT / entry["path"]).read_bytes()
            if len(raw) != entry["bytes"] or c.digest(raw) != entry["sha256"]:
                raise RuntimeError("COMPLETED_ORIGINAL_ARTIFACT_CHANGED")
        check("original_failed_batch_artifacts_intact", True, len(manifest["files"]))
        state = env.status()
        save(out / "database-before.json", state)
        if state["state"] != "running":
            save(out / "database-start.json", env.start())
            db_started = True
        root_store = Store.from_root(ROOT, getpass.getuser())
        before = history(root_store)
        save(out / "records-before.json", before)
        store = Store(root_store.connection, WORKSPACE, getpass.getuser())
        sys.stderr = log
        server, thread, client = start_server(store)
        prior_ai = load("completed-ai")
        ai_id = prior_ai["job"]["id"]
        detail = client.call("/ai/jobs/" + ai_id)
        check("reuse_exact_completed_real_ai", detail == prior_ai)
        jobs = ai_for(server).repo.list("job")
        sources = client.call("/projects")["items"]
        native_tasks = client.call("/tasks")["items"]
        approved = load("experience-reviewed")
        exp_view = client.call("/ai/experiences")
        # 视图会追加effective_status展示字段；完整原件相等应核仓储，而非要求投影无派生字段。
        stored_experience = ai_for(server).repo.get("experience", approved["id"])
        latest_experience = next(r for r in exp_view["items"] if r["experience_id"] == approved["experience_id"])
        check("actual_approved_experience_readback", stored_experience == approved and
              latest_experience["id"] == approved["id"] and latest_experience["effective_status"] == "approved")
        draft, evaluation, trial = load("rule-draft"), load("rule-evaluation"), load("rule-trial")
        rule_view = client.call("/ai/rules")
        check("exact_rule_evaluation_and_trial_reused", draft in rule_view["drafts"] and
              evaluation in rule_view["evaluations"] and trial in rule_view["runs"])
        source = source_review(server, SNAPSHOT)
        # JSON对象键在原件中是字符串；规范字节比较避免把Python整数键误报为源码变化。
        check("source_review_exact_bytes_replayed", c.encoded(source) == c.encoded(load("delegated-source-review")))
        target = load("browser-target")
        target["origin"] = server.origin
        save(out / "browser-target.json", target)
        code, browser = run_browser(out)
        check("actual_browser_ai_experience_rule_trial", code == 0 and browser["passed"], browser)
        prior_rules = client.call("/ai/rules")
        save(out / "before-restart.json", {"ai": detail, "rules": prior_rules})
        stopped = stop_server(server, thread)
        server = thread = None
        save(out / "first-server-cleanup.json", stopped)
        check("first_service_stopped", stopped["ai_threads_exited"] and not stopped["ai_active"] and
              stopped["platform_thread_exited"] and stopped["requests_drained"])
        server, thread, client = start_server(store)
        check("new_instance_exact_ai_readback", client.call("/ai/jobs/" + ai_id) == detail)
        check("new_instance_exact_rules_readback", client.call("/ai/rules") == prior_rules)
        check("new_instance_experience_history_readback", client.call("/ai/experiences") == exp_view)
        check("restart_no_model_dispatch", ai_for(server).repo.list("job") == jobs)
        check("sources_and_native_tasks_unchanged", client.call("/projects")["items"] == sources and
              client.call("/tasks")["items"] == native_tasks)
        save(out / "reused-business-results.json", {"ai_job": ai_id, "experience_version": approved["id"],
            "draft": draft["id"], "evaluation": evaluation["id"], "trial": trial["id"],
            "internal_cases": len(evaluation["results"]), "candidates": len(trial["candidates"]),
            "gaps": len(trial["gaps"]), "state": trial["state"], "usage": detail["provider_receipt"].get("usage")})
        result.update(passed=True, status="completed_through_rule_trial", ai_job=ai_id,
            experience_version=approved["id"], draft_id=draft["id"], evaluation_id=evaluation["id"],
            trial_id=trial["id"], internal_cases=len(evaluation["results"]),
            trial_candidates=len(trial["candidates"]), trial_gaps=len(trial["gaps"]),
            production_blocker="external_independent_evaluation_not_satisfied")
    except Exception as exc:
        result.update(status="failed", error_type=type(exc).__name__, error=str(exc)[:600])
        (out / "failure.traceback.txt").write_text(traceback.format_exc(), encoding="utf8")
    finally:
        if server is not None:
            try:
                cleanup["server"] = stop_server(server, thread)
            except Exception as exc:
                cleanup["server_error"] = type(exc).__name__
        if before is not None and store is not None:
            try:
                after = history(store)
                save(out / "records-after.json", after)
                cleanup["records_unchanged"] = before == after
            except Exception as exc:
                cleanup["history_error"] = type(exc).__name__
        if db_started:
            try:
                cleanup["database"] = env.stop()
            except Exception as exc:
                cleanup["database_error"] = type(exc).__name__
        sys.stderr = previous_stderr
        log.close()
        state = cleanup.get("server", {})
        clean = (state.get("ai_threads_exited") is True and not state.get("ai_active", True) and
                 state.get("platform_thread_exited") is True and state.get("requests_drained") is True and
                 state.get("listener_closed") is True and cleanup.get("records_unchanged") is True and
                 not any(k.endswith("error") for k in cleanup))
        if not clean:
            result.update(passed=False, status="cleanup_or_history_unconfirmed")
        result.update(checks_passed=sum(x["passed"] for x in checks), checks_total=len(checks))
        save(out / "cleanup.json", cleanup)
        save(out / "checks.json", checks)
        save(out / "result.json", result)
        save(out / "manifest.json", {"files": [{"path": p.relative_to(ROOT).as_posix(),
            "bytes": p.stat().st_size, "sha256": c.digest(p.read_bytes())} for p in sorted(out.rglob("*")) if p.is_file()],
            "self_excluded": True})
    print(json.dumps({"passed": result["passed"], "status": result["status"], "result": str(out / "result.json")}, ensure_ascii=False))
    return 0 if result["passed"] else 1


def complete_experimental(original):
    """实验发布→无AI再用→停用→重启回读；内部评价不取得正式通道资格。"""
    original = Path(original).resolve(strict=True)
    if original.parent != (ROOT / "runtime/d148").resolve() or not original.name.startswith("run-"):
        raise ValueError("EXPERIMENTAL_CONTINUATION_SCOPE")
    out = original / ("experimental-" + time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6])
    out.mkdir()
    env = Environment(ROOT)
    server = thread = store = None
    db_started = False
    before = None
    release = None
    deactivated = False
    checks = []
    cleanup = {}
    previous_stderr = sys.stderr
    log = (out / "service.stderr.log").open("x", encoding="utf8")
    result = {"schema": "d148-experimental-publication/1", "passed": False,
        "additional_model_calls": 0, "target_started": False, "docker_calls": 0,
        "production_published": False, "new_rule_runs_max": 1}

    def check(name, condition, detail=None):
        checks.append({"name": name, "passed": bool(condition), "detail": detail})
        if not condition:
            raise AssertionError(name)

    def post(path, payload, label):
        value = client.call(path, payload, key=out.name + ":" + label)
        save(out / (label + ".json"), value)
        return value

    try:
        draft = json.loads((original / "rule-draft.json").read_bytes())
        evaluation = json.loads((original / "rule-evaluation.json").read_bytes())
        trial = json.loads((original / "rule-trial.json").read_bytes())
        target = json.loads((original / "browser-target.json").read_bytes())
        check("internal_evaluation_does_not_authorize_production", evaluation["passed"] and not evaluation["promotion_eligible"])
        db_state = env.status()
        save(out / "database-before.json", db_state)
        if db_state["state"] != "running":
            save(out / "database-start.json", env.start())
            db_started = True
        base = Store.from_root(ROOT, getpass.getuser())
        store = Store(base.connection, WORKSPACE, getpass.getuser())
        before = history(store)
        save(out / "records-before.json", before)
        sys.stderr = log
        server, thread, client = start_server(store)
        ai_jobs = ai_for(server).repo.list("job")
        view = client.call("/ai/rules")
        prior = view["channels"]["experimental"]
        production = view["channels"]["production"]
        # 本链只暂用原本已停用的实验通道，不抢占另一个正在使用的发布。
        check("experimental_channel_originally_inactive", not prior or prior["release_id"] is None)
        release = post("/ai/rules/drafts/" + draft["id"] + "/publish", {
            "evaluation_id": evaluation["id"], "expected_draft_sha256": draft["sha256"],
            "channel": "experimental", "expected_channel_id": prior["id"] if prior else None,
            "confirm_publication": True}, "experimental-release")
        active = client.call("/ai/rules")["channels"]["experimental"]
        check("actual_experimental_pointer_bound", active["release_id"] == release["id"])
        run = post("/ai/rules/releases/" + release["id"] + "/run", {"snapshot_id": SNAPSHOT,
            "channel": "experimental", "expected_channel_id": active["id"]}, "published-rule-run")
        check("published_rule_reused_without_ai", run["model_calls"] == 0 and not run["source_execution"] and
              not run["security_confirmation"] and run["release_id"] == release["id"])
        check("same_source_same_rule_same_candidates_and_gaps", run["candidates"] == trial["candidates"] and run["gaps"] == trial["gaps"])
        target.update(origin=server.origin, release_id=release["id"], release_run_id=run["id"])
        save(out / "browser-target.json", target)
        browser_code, browser_result = run_browser(out)
        check("published_rule_actual_browser", browser_code == 0 and browser_result["passed"], browser_result)
        stopped = post("/ai/rules/channels/experimental", {"release_id": None,
            "expected_channel_id": active["id"], "confirm_change": True}, "experimental-disabled")
        deactivated = True
        check("experimental_deactivation_append_only", stopped["previous_id"] == active["id"] and stopped["release_id"] is None)
        final_rules = client.call("/ai/rules")
        check("production_pointer_unchanged", final_rules["channels"]["production"] == production)
        first_cleanup = stop_server(server, thread)
        server = thread = None
        save(out / "first-server-cleanup.json", first_cleanup)
        check("first_service_exited", first_cleanup["ai_threads_exited"] and not first_cleanup["ai_active"] and
              first_cleanup["platform_thread_exited"] and first_cleanup["requests_drained"])
        server, thread, client = start_server(store)
        check("restart_exact_publication_and_deactivation_history", client.call("/ai/rules") == final_rules)
        check("no_model_call_or_automatic_redispatch", ai_for(server).repo.list("job") == ai_jobs)
        result.update(passed=True, status="experimental_fullchain_completed", release_id=release["id"],
            release_run_id=run["id"], rule_candidates=len(run["candidates"]), rule_gaps=len(run["gaps"]),
            experimental_left_inactive=True, formal_release_blocker="external_independent_evaluation_not_satisfied")
    except Exception as exc:
        result.update(passed=False, status="failed", error_type=type(exc).__name__, error=str(exc)[:600])
        (out / "failure.traceback.txt").write_text(traceback.format_exc(), encoding="utf8")
    finally:
        # 若展示失败，仍只在指针仍归本批release时安全停用；不覆盖并发窗口的指针。
        if server is not None and release is not None and not deactivated:
            try:
                ptr = client.call("/ai/rules")["channels"]["experimental"]
                if ptr and ptr["release_id"] == release["id"]:
                    post("/ai/rules/channels/experimental", {"release_id": None,
                        "expected_channel_id": ptr["id"], "confirm_change": True}, "cleanup-experimental-disabled")
                    deactivated = True
            except Exception as exc:
                cleanup["channel_error"] = type(exc).__name__
        if server is not None:
            try:
                cleanup["server"] = stop_server(server, thread)
            except Exception as exc:
                cleanup["server_error"] = type(exc).__name__
        if store is not None and before is not None:
            try:
                after = history(store)
                save(out / "records-after.json", after)
                cleanup["old_records_preserved"] = all(all(row in after[k] for row in rows) for k, rows in before.items())
            except Exception as exc:
                cleanup["history_error"] = type(exc).__name__
        if db_started:
            try:
                cleanup["database"] = env.stop()
            except Exception as exc:
                cleanup["database_error"] = type(exc).__name__
        sys.stderr = previous_stderr
        log.close()
        state = cleanup.get("server", {})
        clean = (state.get("ai_threads_exited") is True and not state.get("ai_active", True) and
                 state.get("platform_thread_exited") is True and state.get("requests_drained") is True and
                 state.get("listener_closed") is True and cleanup.get("old_records_preserved") is True and
                 (release is None or deactivated) and not any(k.endswith("error") for k in cleanup))
        if not clean:
            result.update(passed=False, status="cleanup_or_history_unconfirmed")
        result.update(checks_passed=sum(x["passed"] for x in checks), checks_total=len(checks))
        save(out / "cleanup.json", cleanup)
        save(out / "checks.json", checks)
        save(out / "result.json", result)
        save(out / "manifest.json", {"files": [{"path": p.relative_to(ROOT).as_posix(),
            "bytes": p.stat().st_size, "sha256": c.digest(p.read_bytes())} for p in sorted(out.rglob("*")) if p.is_file()],
            "self_excluded": True})
    print(json.dumps({"passed": result["passed"], "status": result["status"], "result": str(out / "result.json")}, ensure_ascii=False))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["--complete-experimental"] and len(sys.argv) == 3:
        raise SystemExit(complete_experimental(sys.argv[2]))
    if sys.argv[1:2] == ["--resume"] and len(sys.argv) == 3:
        raise SystemExit(resume_completed(sys.argv[2]))
    raise SystemExit(main())
