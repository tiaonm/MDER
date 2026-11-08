# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D9 engineering checks against the real local PostgreSQL and historical ZIPs.

No target drivers or security experiments are imported or executed. Engineering
registrations use an isolated workspace and are never presented as real Runs.
"""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
from html.parser import HTMLParser
import http.cookiejar
import json
from pathlib import Path
import shutil
import socket
import sys
import tempfile
import threading
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPCookieProcessor, Request, build_opener
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from product_console import __version__, history
from product_console.server import ConsoleServer
from product_console.store import Store, StoreError


class PageAssets(HTMLParser):
    def __init__(self):
        super().__init__()
        self.paths = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "script" and attrs.get("src"):
            self.paths.append(attrs["src"])
        if tag == "link" and "stylesheet" in attrs.get("rel", "").split() and attrs.get("href"):
            self.paths.append(attrs["href"])


class Checks:
    def __init__(self):
        self.start = time.monotonic()
        self.started_at = datetime.now(timezone.utc).isoformat()
        self.results = []
        self.base_store = Store.from_root(ROOT, "D9 engineering check / " + __import__("getpass").getuser())
        self.store = Store(self.base_store.connection, "engineering-" + uuid.uuid4().hex, self.base_store.actor)
        self.server = None
        self.opener = build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.csrf = None
        self.auxiliary_workspaces = []

    def check(self, name, condition, details=None):
        if not condition:
            raise AssertionError(name)
        self.results.append({"name": name, "passed": True, **({"details": details} if details is not None else {})})

    def start_server(self):
        self.server = ConsoleServer(("127.0.0.1", 0), ROOT, self.store)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()
        self.url = self.server.origin
        status, _, headers = self.request("GET", "/", raw=True)
        self.check("page_bootstrap", status == 200 and "HttpOnly" in headers.get("Set-Cookie", ""))
        self.csrf = self.request("GET", "/api/session")[1]["csrf_token"]

    def stop_server(self):
        if self.server:
            port = self.server.server_port
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(3)
            self.check("http_process_thread_stopped", not self.thread.is_alive())
            with socket.socket() as probe:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                probe.bind(("127.0.0.1", port))
            self.check("http_listener_released", True)
            self.server = None

    def request(self, method, path, body=None, *, expected=200, key=None, raw=False, auth=True, headers=None):
        values = {"Origin": self.url}
        if method != "GET":
            values.update({"Content-Type": "application/json", "Idempotency-Key": key or str(uuid.uuid4())})
            if auth:
                values["X-Console-CSRF"] = self.csrf or ""
        values.update(headers or {})
        data = json.dumps(body if body is not None else {}, ensure_ascii=False).encode("utf-8") if method != "GET" else None
        request = Request(self.url + path, data=data, headers=values, method=method)
        try:
            response = self.opener.open(request, timeout=20)
        except HTTPError as exc:
            response = exc
        with response:
            payload = response.read()
            status, response_headers = response.code, response.headers
        if status != expected:
            raise AssertionError(f"HTTP {method} {path}: expected {expected}, got {status}: {payload[:500]!r}")
        return status, payload if raw else json.loads(payload), response_headers

    def run(self):
        self.start_server()
        self.check("health_real_postgres", self.request("GET", "/api/health")[1]["database"] == "ready")
        page = self.request("GET", "/", raw=True)[1]
        assets = PageAssets()
        assets.feed(page.decode("utf-8"))
        self.check("page_declares_script_and_stylesheet", len(assets.paths) >= 2)
        for asset_path in assets.paths:
            parsed = urlsplit(asset_path)
            self.check("same_origin_static_reference_" + parsed.path,
                       not parsed.scheme and not parsed.netloc and parsed.path.startswith("/"))
            self.check("html_actual_asset_" + parsed.path,
                       len(self.request("GET", asset_path, raw=True)[1]) > 100)
        fields = {"kind": "project", "name": "D9工程样例项目（非检测目标）", "revision": "engineering-v1", "target": "registration-only", "profile": "d9-engineering", "identity_ref": "", "notes": "工程保存回读样例；不执行目标、不计入真实安全结果。"}
        key = str(uuid.uuid4())
        project = self.request("POST", "/api/subjects", fields, expected=201, key=key)[1]
        replay = self.request("POST", "/api/subjects", fields, expected=201, key=key)[1]
        self.check("subject_command_replay", replay["id"] == project["id"])
        self.request("POST", "/api/subjects", {**fields, "name": "different"}, expected=409, key=key)
        self.check("command_key_conflict", True)
        asset = self.request("POST", "/api/subjects", {**fields, "kind": "asset_group", "name": "D9独立工程资产（非质量项目）"}, expected=201)[1]
        self.check("independent_asset_no_project_dependency", asset["kind"] == "asset_group")
        invalid = self.request("POST", "/api/subjects", {**fields, "name": ""}, expected=400)[1]
        self.check("invalid_registration_explicit", invalid["error"]["code"] == "SUBJECT_REQUIRED")
        self.request("POST", "/api/subjects", fields, expected=403, auth=False)
        self.check("mutation_session_guard", True)
        self.request("POST", "/api/subjects", fields, expected=403, headers={"Origin": "https://example.invalid"})
        self.check("foreign_origin_denied", True)
        update = {**fields, "revision": "engineering-v2", "expected_version": 1}
        project = self.request("PUT", "/api/subjects/" + project["id"], update)[1]
        self.request("PUT", "/api/subjects/" + project["id"], update, expected=409)
        self.check("registration_compare_and_swap", project["row_version"] == 2)
        sources = self.request("GET", "/api/sources")[1]["items"]
        self.check("fixed_real_source_catalog", len(sources) == 8 and all(s["available"] for s in sources))
        source_hashes = {s["id"]: hashlib.sha256(history.read_package(ROOT, s["id"])).hexdigest() for s in sources}
        for source in sources:
            value = self.request("POST", "/api/imports", {"source_id": source["id"]})[1]
            self.check("import_" + source["id"], not value["duplicate"] and value["imported_count"] > 0)
        records = self.request("GET", "/api/history")[1]["items"]
        self.check("real_history_count_and_identity", len(records) == 16 and len({r["id"] for r in records}) == 16)
        self.check("native_external_separation", sum(r["source_kind"] == "native_run" for r in records) == 7 and all(r["native_run_id"] is None for r in records if r["domain"] == "security"))
        self.check("import_time_is_not_execution_time", all(r["imported_at"] != r["executed_at"] and r["executed_at"] for r in records))
        duplicate = self.request("POST", "/api/imports", {"source_id": sources[0]["id"]})[1]
        self.check("duplicate_source_no_new_history", duplicate["duplicate"] and duplicate["imported_count"] == 0 and len(self.store.histories()) == 16)
        self.request("POST", "/api/imports", {"source_id": "../../private/database.json"}, expected=422)
        self.check("unregistered_source_denied", True)
        first = records[0]
        before = self.store.history(first["id"])["record"]
        self.request("POST", f"/api/subjects/{project['id']}/history", {"record_id": first["id"]})
        self.request("POST", f"/api/subjects/{asset['id']}/history", {"record_id": next(r["id"] for r in records if r["domain"] == "security")})
        linked = self.request("GET", f"/api/history?subject_id={project['id']}")[1]["items"]
        self.check("object_to_history_path", len(linked) == 1 and linked[0]["id"] == first["id"])
        unlink_path = f"/api/subjects/{project['id']}/history/{first['id']}"
        self.request("DELETE", unlink_path, {}, expected=415, headers={"Content-Type": "text/plain"})
        self.check("unlink_rejects_wrong_content_type_without_changing_link", len(self.store.histories(project["id"])) == 1)
        self.request("DELETE", unlink_path, {})
        self.check("unlink_json_contract", not self.store.histories(project["id"]))
        self.request("POST", f"/api/subjects/{project['id']}/history", {"record_id": first["id"]})
        self.check("relink_keeps_single_association", len(self.store.histories(project["id"])) == 1)
        self.request("PUT", "/api/subjects/" + project["id"], {**fields, "target": "changed-current-registration", "expected_version": 2})
        after = self.store.history(first["id"])["record"]
        self.check("association_preserves_original_facts", all(before[k] == after[k] for k in ("target", "version", "executed_at", "verdict", "native_run_id")))
        for record in records:
            detail = self.request("GET", "/api/history/" + record["id"])[1]
            self.check("detail_" + record["id"], detail["integrity"] == "verified" and detail["files"])
            report = self.request("GET", f"/api/history/{record['id']}/files/{detail['report_file_id']}/preview")[1]
            self.check("report_" + record["id"], bool(report["text"]) and report["integrity"] == "verified")
            evidence = next(f for f in detail["files"] if f["role"] == "evidence")
            raw = self.request("GET", f"/api/history/{record['id']}/files/{evidence['id']}?download=1", raw=True)[1]
            self.check("evidence_" + record["id"], hashlib.sha256(raw).hexdigest() == evidence["sha256"])
        self.request("GET", f"/api/history/{first['id']}/files/not-a-member", expected=404)
        self.request("GET", "/api/history/not-a-record", expected=404)
        self.request("POST", "/api/subjects/not-an-object/history", {"record_id": first["id"]}, expected=404)
        self.check("unknown_object_and_member_denied", True)
        foreign = Store(self.store.connection, "other-" + uuid.uuid4().hex, self.store.actor)
        self.auxiliary_workspaces.append(foreign.workspace)
        self.check("workspace_read_boundary", not foreign.histories() and not foreign.subjects())
        try:
            foreign.associate(project["id"], first["id"], str(uuid.uuid4()))
        except StoreError as exc:
            self.check("workspace_write_boundary", exc.code == "SUBJECT_NOT_FOUND")
        else:
            raise AssertionError("workspace_write_boundary")
        same_bundle = history.load_source(ROOT, sources[0]["id"])
        with ThreadPoolExecutor(max_workers=2) as executor:
            imports = list(executor.map(lambda _: foreign.import_source(same_bundle, str(uuid.uuid4())), range(2)))
        self.check("second_workspace_can_import_same_stable_source",
                   sorted(item["imported_count"] for item in imports) == [0, len(same_bundle["records"])])
        self.check("concurrent_source_import_is_idempotent", sum(item["duplicate"] for item in imports) == 1 and len(foreign.histories()) == 1)
        foreign_subject = foreign.create_subject({**fields, "kind": "asset_group", "name": "D9第二工作区工程资产"}, str(uuid.uuid4()))
        foreign.associate(foreign_subject["id"], same_bundle["records"][0]["id"], str(uuid.uuid4()))
        try:
            with foreign.connect() as db:
                db.execute("INSERT INTO associations VALUES (%s,%s,%s,%s)",
                           (project["id"], same_bundle["records"][0]["id"], foreign.workspace, datetime.now(timezone.utc).isoformat()))
        except __import__("psycopg").errors.ForeignKeyViolation:
            self.check("database_rejects_cross_workspace_association", True)
        else:
            raise AssertionError("database_rejects_cross_workspace_association")
        restored_foreign = Store(self.store.connection, foreign.workspace, self.store.actor)
        self.check("second_workspace_persisted_source_and_link",
                   len(restored_foreign.histories()) == 1 and len(restored_foreign.histories(foreign_subject["id"])) == 1)
        self.check("same_source_workspaces_keep_distinct_associations",
                   len(self.store.histories()) == 16 and len(self.store.histories(project["id"])) == 1
                   and not any(foreign_subject["id"] in r["subject_ids"] for r in self.store.histories()))
        self.request("POST", "/api/executions", {"capability": "d6"}, expected=409)
        self.request("POST", "/api/runs", {}, expected=409)
        capabilities = self.request("GET", "/api/capabilities")[1]["items"]
        self.check("server_execution_disabled", all(c["availability"] == "关闭" for c in capabilities))
        source_definition = json.loads((working_path(ROOT, 'product_console/sources.json')).read_text(encoding="utf-8"))[0]
        with tempfile.TemporaryDirectory(prefix="d9-engineering-", dir=ROOT / "runtime/d9") as folder:
            scratch = Path(folder)
            original_root = self.server.root
            self.server.root = scratch
            try:
                missing_rows = self.request("GET", "/api/history")[1]["items"]
                self.check("query_exposes_current_missing_material", len(missing_rows) == 16 and all(r["integrity"] == "missing" for r in missing_rows))
                missing_detail = self.request("GET", "/api/history/" + first["id"])[1]
                self.check("detail_preserves_metadata_but_reports_missing", missing_detail["integrity"] == "missing" and missing_detail["record"]["native_run_id"] == first["native_run_id"])
                self.request("GET", f"/api/history/{first['id']}/files/{missing_detail['report_file_id']}/preview", expected=422)
                self.check("missing_material_preview_never_succeeds", True)
            finally:
                self.server.root = original_root
            try:
                history.load_source(scratch, sources[0]["id"])
            except history.HistoryError as exc:
                self.check("missing_package_explicit", "missing" in exc.code)
            else:
                raise AssertionError("missing_package_explicit")
            copied = scratch / source_definition["path"]
            copied.parent.mkdir(parents=True)
            shutil.copyfile(ROOT / source_definition["path"], copied)
            copied.write_bytes(copied.read_bytes() + b"engineering-integrity-negative")
            self.server.root = scratch
            try:
                changed_rows = self.request("GET", "/api/history")[1]["items"]
                self.check("query_exposes_current_digest_mismatch", next(r for r in changed_rows if r["source_id"] == sources[0]["id"])["integrity"] == "digest_mismatch")
            finally:
                self.server.root = original_root
            try:
                history.load_source(scratch, sources[0]["id"])
            except history.HistoryError as exc:
                self.check("modified_package_explicit", exc.code == "digest_mismatch")
            else:
                raise AssertionError("modified_package_explicit")
        self.stop_server()
        self.store = Store(self.base_store.connection, self.store.workspace, self.store.actor)
        self.start_server()
        restored = self.request("GET", "/api/subjects")[1]["items"]
        self.check("restart_subject_readback", len(restored) == 2 and any(r["row_version"] == 3 for r in restored))
        self.check("restart_history_and_association_readback", len(self.store.histories()) == 16 and len(self.store.histories(project["id"])) == 1)
        self.check("source_archive_bytes_unchanged", all(hashlib.sha256(history.read_package(ROOT, s["id"])).hexdigest() == source_hashes[s["id"]] for s in sources))
        self.check("production_workspace_not_seeded_with_engineering_samples", not any(s["id"] == project["id"] for s in self.base_store.subjects()))

    def save(self, error=None):
        directory = ROOT / "runtime/d9/checks" / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8])
        directory.mkdir(parents=True)
        value = {"schema": "d9-engineering-checks/v1", "version": __version__, "started_at": self.started_at,
                 "finished_at": datetime.now(timezone.utc).isoformat(), "machine_seconds": round(time.monotonic() - self.start, 6),
                 "passed": error is None, "checks": self.results, "error": error,
                 "new_security_experiments": 0, "new_target_runs": 0, "human_effort": "unknown",
                 "engineering_workspace": self.store.workspace, "auxiliary_engineering_workspaces": self.auxiliary_workspaces,
                 "engineering_registrations_are_samples": True}
        path = directory / "result.json"
        path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"passed": error is None, "checks": len(self.results), "result": str(path), "error": error}, ensure_ascii=False))


if __name__ == "__main__":
    checks = Checks()
    failure = None
    try:
        checks.run()
    except Exception as exc:
        failure = type(exc).__name__ + ": " + str(exc)
    finally:
        checks.stop_server()
        checks.save(failure)
    raise SystemExit(1 if failure else 0)
