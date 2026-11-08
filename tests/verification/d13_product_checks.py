# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Register and read back one real D13 delivery through the existing console.

Only the already-running 127.0.0.1:18769 product is contacted. This tool never
starts services, accesses database credentials, creates a native Run, executes
a target, or queries advisory sources. --verify-only performs HTTP GETs only.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import http.cookiejar
from io import BytesIO
import json
from pathlib import Path
import re
import sys
from urllib.error import HTTPError
from urllib.parse import quote, unquote, urlsplit
from urllib.request import build_opener, HTTPCookieProcessor, HTTPRedirectHandler, ProxyHandler, Request
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import history

BASE = "http://127.0.0.1:18769"
MAX_HTTP_BYTES = 128 * 1024 * 1024


def utc():
    return datetime.now(timezone.utc).isoformat()


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def digest(raw):
    return sha256(raw).hexdigest()


def fingerprint(value):
    return digest(encoded(value))


def read_json(path):
    return history._json(path.read_bytes())


def write_new(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(encoded(value) + b"\n")


def quoted(value):
    return quote(str(value), safe="")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Client:
    def __init__(self, readonly=False):
        self.readonly = readonly
        self.method_counts = Counter()
        self.csrf = None
        self.opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def request(self, path, *, method="GET", body=None, key=None, expected=200, raw=False):
        if not path.startswith("/") or path.startswith("//") or urlsplit(path).netloc:
            raise ValueError("LOCAL_RELATIVE_HTTP_PATH_REQUIRED")
        if self.readonly and method != "GET":
            raise ValueError("VERIFY_ONLY_WRITE_DENIED")
        headers = {}
        data = None
        if method != "GET":
            if not self.csrf:
                raise ValueError("LOCAL_SESSION_NOT_READY")
            headers = {"Content-Type": "application/json", "Origin": BASE,
                       "X-Console-CSRF": self.csrf, "Idempotency-Key": key or str(uuid.uuid4())}
            data = encoded(body)
        request = Request(BASE + path, data=data, method=method, headers=headers)
        self.method_counts[method] += 1
        try:
            response = self.opener.open(request, timeout=30)
        except HTTPError as exc:
            response = exc
        with response:
            content = response.read(MAX_HTTP_BYTES + 1)
            status = response.status
        if len(content) > MAX_HTTP_BYTES:
            raise ValueError("LOCAL_HTTP_RESPONSE_LIMIT")
        if status != expected:
            # Never print request headers, cookie jar, CSRF or source contents.
            raise RuntimeError("HTTP_STATUS_" + str(status) + "_" + method + "_" + path)
        return content if raw else history._json(content)

    def bootstrap(self):
        self.request("/", raw=True)
        session = self.request("/api/session")
        token = session.get("csrf_token")
        if not isinstance(token, str) or not token:
            raise ValueError("LOCAL_SESSION_CSRF_MISSING")
        self.csrf = token
        return {key: session.get(key) for key in ("version", "workspace", "instance_id", "pid")}


def local_delivery(folder):
    """Bind the requested folder, exact ZIP and both registered source entries."""
    folder = Path(folder).resolve()
    run_root = (ROOT / "runtime/d13/runs").resolve()
    projected_batch = "d13-20261026T123827Z-1c9c9b4e"
    allowed_projection = (ROOT / "runtime/d13/deliveries" / (projected_batch + "-report-v3")).resolve()
    is_projection = folder == allowed_projection
    if not is_projection:
        folder.relative_to(run_root)
    if not folder.is_dir():
        raise ValueError("D13_REAL_DELIVERY_DIRECTORY_REQUIRED")
    archive = folder.with_suffix(".zip")
    value = read_json(folder / "delivery.json")
    batch = value.get("batch_id")
    if not isinstance(batch, str) or (is_projection and (batch != projected_batch or folder.name != batch + "-report-v3")) \
            or (not is_projection and batch != folder.name):
        raise ValueError("D13_FOLDER_BATCH_BINDING_MISMATCH")
    if is_projection:
        presentation = value.get("presentation")
        if (not isinstance(presentation, dict) or presentation.get("version") != "0.1.0rc2"
                or presentation.get("execution_result_ref") != "original/execution/delivery.json"
                or presentation.get("new_execution") is not False):
            raise ValueError("D13_REPORT_PROJECTION_CONTRACT_MISMATCH")
        original_raw = (folder / "original/execution/delivery.json").read_bytes()
        original = history._json(original_raw)
        if original != {key: entry for key, entry in value.items() if key != "presentation"}:
            raise ValueError("D13_REPORT_PROJECTION_CHANGED_EXECUTION_FACTS")
        original_archive_raw = (run_root / (batch + ".zip")).read_bytes()
        if presentation.get("source_archive_sha256") != digest(original_archive_raw):
            raise ValueError("D13_REPORT_PROJECTION_SOURCE_ARCHIVE_MISMATCH")
        with zipfile.ZipFile(BytesIO(original_archive_raw)) as original_archive:
            if original_archive.read("delivery.json") != original_raw:
                raise ValueError("D13_REPORT_PROJECTION_EXECUTION_ORIGINAL_MISMATCH")
    sources = {domain: "d13-flaskr-" + domain + "-" + batch for domain in ("quality", "security")}
    expected = {}
    for domain, source_id in sources.items():
        definition = history._definition(source_id)
        if (ROOT / definition["path"]).resolve() != archive or definition.get("domain") != domain or definition.get("format") != "project_checks":
            raise ValueError("D13_SOURCE_CATALOGUE_BINDING_MISMATCH")
        bundle = history.load_source(ROOT, source_id)
        if len(bundle["records"]) != 1:
            raise ValueError("D13_ONE_RECORD_PER_DOMAIN_REQUIRED")
        expected[domain] = bundle["records"][0]
    _, archive_raw, payload = history._verified(ROOT, sources["quality"])
    on_disk = {}
    for path in folder.rglob("*"):
        if path.is_symlink():
            raise ValueError("D13_SOURCE_DELIVERY_LINK_DENIED")
        if path.is_file():
            relative = path.relative_to(folder).as_posix()
            on_disk[relative] = {"sha256": digest(path.read_bytes()), "bytes": path.stat().st_size}
    in_zip = {name: {"sha256": digest(raw), "bytes": len(raw)} for name, raw in payload.items()}
    if on_disk != in_zip:
        raise ValueError("D13_EXPECTED_FOLDER_AND_ZIP_BYTES_DIFFER")
    if expected["quality"]["details"]["delivery"] != value or expected["security"]["details"]["delivery"] != value:
        raise ValueError("D13_LOCAL_DELIVERY_PROJECTION_MISMATCH")
    return {"folder": folder, "archive": archive, "archive_sha256": digest(archive_raw),
            "delivery": value, "sources": sources, "expected": expected, "payload": payload,
            "member_count": len(payload), "members_sha256": fingerprint(in_zip)}


def list_items(value, label):
    if not isinstance(value, dict) or not isinstance(value.get("items"), list):
        raise ValueError("LOCAL_HTTP_LIST_SHAPE_" + label)
    return value["items"]


def public_snapshot(client, subject_id, source_ids):
    """Hash prior public production objects, excluding only this delivery."""
    resources = {}
    subjects = list_items(client.request("/api/subjects"), "subjects")
    prior_subjects = [item for item in subjects if item.get("id") != subject_id]
    resources["subjects"] = {item["id"]: fingerprint(item) for item in prior_subjects}
    sources = list_items(client.request("/api/sources"), "sources")
    resources["source_catalogue"] = {item["id"]: fingerprint(item) for item in sources}
    records = list_items(client.request("/api/history"), "history")
    prior_records = [item for item in records if item.get("source_id") not in source_ids]
    resources["history"] = {}
    for item in prior_records:
        detail = client.request("/api/history/" + quoted(item["id"]))
        resources["history"][item["id"]] = {"list_sha256": fingerprint(item), "detail_sha256": fingerprint(detail)}
    plans = list_items(client.request("/api/plans"), "plans")
    resources["plans"] = {}
    for plan in plans:
        base = "/api/plans/" + quoted(plan["id"])
        versions = client.request(base + "/revisions")
        plan_hashes = {"list": fingerprint(plan), "current": fingerprint(client.request(base)), "versions": fingerprint(versions)}
        for revision in list_items(versions, "plan_revisions"):
            number = revision["number"]
            suffix = "?revision=" + quoted(number)
            plan_hashes["revision_" + str(number)] = fingerprint(client.request(base + suffix))
            plan_hashes["references_" + str(number)] = fingerprint(client.request(base + "/references" + suffix))
            reference_versions = client.request(base + "/references/versions" + suffix)
            plan_hashes["reference_versions_" + str(number)] = fingerprint(reference_versions)
            for reference in list_items(reference_versions, "reference_versions"):
                version = reference["reference_version"]
                endpoint = base + "/references" + suffix + "&reference_version=" + quoted(version)
                plan_hashes["reference_" + str(number) + "_" + str(version)] = fingerprint(client.request(endpoint))
        resources["plans"][plan["id"]] = plan_hashes
    return {"resources": resources, "sha256": fingerprint(resources),
            "counts": {"subjects": len(prior_subjects), "history": len(prior_records), "plans": len(plans)},
            "scope": "正式工作区HTTP公开可读的既有登记、历史／关联和计划／引用；不包括私有材料或其他工程工作区。"}


def native_snapshot(client):
    rows = list_items(client.request("/api/runs"), "native_runs")
    rows = sorted(rows, key=lambda row: row["run_id"])
    return {"count": len(rows), "run_ids": [row["run_id"] for row in rows], "sha256": fingerprint(rows)}


class Checks:
    def __init__(self, folder, *, verify_only=False, receipt=None):
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
        self.output = ROOT / "runtime/d13/product-checks" / stamp
        self.output.mkdir(parents=True, exist_ok=False)
        self.client = Client(readonly=verify_only)
        self.verify_only = verify_only
        self.prior = receipt
        self.checks = []
        self.result = {"schema": "d13-project-product-checks/v1", "passed": False,
                       "mode": "verify_only" if verify_only else "register_and_verify", "checks": self.checks,
                       "started_at": utc(), "base_url": BASE, "folder": str(Path(folder).resolve()),
                       "target_executions": 0, "advisory_queries": 0, "native_runs_created": 0,
                       "lifecycle_actions": 0}

    def check(self, name, condition):
        self.checks.append({"name": name, "passed": bool(condition)})
        if not condition:
            raise AssertionError(name)

    def run(self):
        local = local_delivery(self.result["folder"])
        delivery = local["delivery"]
        self.result.update(batch_id=delivery["batch_id"], sources=local["sources"],
                           archive_sha256=local["archive_sha256"], members_sha256=local["members_sha256"],
                           archive_members=local["member_count"])
        session = self.client.bootstrap()
        self.result["server"] = session
        self.check("real_authenticated_product_workspace", isinstance(session.get("workspace"), str) and bool(session["workspace"]))
        self.check("same_zip_and_expected_folder_verified", local["member_count"] > 3)
        target = delivery["target"]
        subjects = list_items(self.client.request("/api/subjects"), "subjects")
        payload = {"kind": "project", "name": target["title"], "revision": target["revision"],
                   "target": target["repository"], "profile": "d13-flaskr-profile/v1", "identity_ref": "public-source-no-credentials",
                   "notes": "固定公开源码子目录 " + target["subdirectory"] + "；上游测试与依赖公告外部执行结果，非原生Run或正式Evaluation。"}
        if self.verify_only:
            previous = self.prior
            self.check("receipt_is_same_successful_delivery", previous.get("schema") == self.result["schema"] and previous.get("passed") is True
                       and previous.get("batch_id") == delivery["batch_id"] and previous.get("folder") == self.result["folder"]
                       and previous.get("archive_sha256") == local["archive_sha256"] and previous.get("members_sha256") == local["members_sha256"])
            self.check("same_registered_workspace_after_restart", previous.get("server", {}).get("workspace") == session["workspace"])
            subject_id = previous["project"]["id"]
            before = previous["preserved_public_snapshot"]
            native_before = previous["native_before"]
        else:
            candidates = [item for item in subjects if all(item.get(name) == payload[name] for name in ("kind", "name", "revision", "target", "profile"))]
            self.check("project_identity_unambiguous", len(candidates) <= 1)
            subject_id = candidates[0]["id"] if candidates else None
            before = public_snapshot(self.client, subject_id, set(local["sources"].values()))
            native_before = native_snapshot(self.client)
            self.result.update(preserved_public_snapshot=before, native_before=native_before)
            # Preserve a durable public intent before the first HTTP write.
            write_new(self.output / "intent.json", {"schema": self.result["schema"], "folder": self.result["folder"],
                      "batch_id": delivery["batch_id"], "sources": local["sources"], "existing_project_id": subject_id,
                      "preserved_public_snapshot": before, "native_before": native_before})
            if subject_id is None:
                project = self.client.request("/api/subjects", method="POST", body=payload,
                          key="d13-project-" + fingerprint({"target": target["id"], "revision": target["revision"]})[:32], expected=201)
                subject_id = project["id"]
                self.result["project_created"] = True
            else:
                self.result["project_created"] = False
            self.result["project"] = {"id": subject_id}
            for domain, source_id in local["sources"].items():
                imported = self.client.request("/api/imports", method="POST", body={"source_id": source_id},
                           key="d13-import-" + fingerprint(source_id)[:40])
                expected_id = local["expected"][domain]["id"]
                self.check(domain + "_imports_one_expected_external_record", imported.get("record_ids") == [expected_id])
                linked = self.client.request("/api/subjects/" + quoted(subject_id) + "/history", method="POST",
                         body={"record_id": expected_id}, key="d13-link-" + fingerprint([subject_id, expected_id])[:40])
                self.check(domain + "_associated_with_registered_project", linked.get("associated") is True
                           and linked.get("record_id") == expected_id and linked.get("id") == subject_id)

        final_subjects = list_items(self.client.request("/api/subjects"), "subjects")
        matching = [item for item in final_subjects if item["id"] == subject_id]
        self.check("registered_project_fields_preserved", len(matching) == 1
                   and all(matching[0].get(name) == value for name, value in payload.items()))
        self.result["project"] = {"id": subject_id, "sha256": fingerprint(matching[0]),
                                  "target_id": target["id"], "title": target["title"], "revision": target["revision"]}
        if self.verify_only:
            self.check("same_project_bytes_after_restart", self.result["project"] == self.prior["project"])
        catalogue = list_items(self.client.request("/api/sources"), "sources")
        self.check("both_registered_sources_visible", all(any(item.get("id") == source_id and item.get("available") is True
                   for item in catalogue) for source_id in local["sources"].values()))
        self.result["records"] = {}
        for domain, source_id in local["sources"].items():
            self.verify_record(local, subject_id, domain, source_id)

        after = public_snapshot(self.client, subject_id, set(local["sources"].values()))
        native_after = native_snapshot(self.client)
        self.result.update(preserved_public_snapshot=before, public_snapshot_after=after,
                           native_before=native_before, native_after=native_after)
        self.check("existing_public_product_data_unchanged", before == after)
        self.check("native_run_ids_counts_and_bytes_unchanged", native_before == native_after)
        self.check("verify_only_did_not_write_product", not self.verify_only or set(self.client.method_counts) <= {"GET"})
        self.result["passed"] = True

    def verify_record(self, local, subject_id, domain, source_id):
        expected = local["expected"][domain]
        record_id = expected["id"]
        base = "/api/history/" + quoted(record_id)
        detail = self.client.request(base)
        row = detail["record"]
        self.check(domain + "_same_bound_external_result", all(row.get(key) == expected.get(key) for key in
                   ("id", "domain", "source_id", "source_kind", "native_run_id", "native_platform_run", "new_execution", "method", "target", "version", "executed_at", "verdict", "details"))
                   and subject_id in row.get("subject_ids", []) and row.get("presentation", {}).get("project_name") == local["delivery"]["target"]["title"])
        integrity = detail.get("integrity")
        self.check(domain + "_current_package_integrity_verified", integrity == "verified"
                   or isinstance(integrity, dict) and integrity.get("status") == "verified")
        self.check(domain + "_file_index_matches_expected_folder", sorted(detail["files"], key=lambda item: item["path"]) == sorted(expected["files"], key=lambda item: item["path"])
                   and detail.get("report_file_id") == expected["report_file_id"])
        listed = list_items(self.client.request("/api/history?subject_id=" + quoted(subject_id) + "&domain=" + domain), "project_history")
        self.check(domain + "_query_finds_this_project_record", any(item.get("id") == record_id for item in listed))
        package_raw = self.client.request(base + "/package", raw=True)
        self.check(domain + "_downloaded_zip_matches_real_delivery", digest(package_raw) == local["archive_sha256"])
        with zipfile.ZipFile(BytesIO(package_raw)) as archive:
            downloaded = {name: digest(archive.read(name)) for name in archive.namelist() if not name.endswith("/")}
        self.check(domain + "_downloaded_members_match_expected_folder", downloaded == {name: digest(raw) for name, raw in local["payload"].items()})
        by_path = {entry["path"]: entry for entry in detail["files"]}
        direct_paths = {"report.md", "delivery.json", "manifest.json", local["delivery"]["quality"]["junit_ref"],
                        local["delivery"]["quality"]["log_ref"], "original/inputs/source-binding.json",
                        "original/security/analysis.json", "original/security/source-process-receipt.json"}
        direct = {}
        for path in sorted(direct_paths):
            entry = by_path[path]
            endpoint = base + "/files/" + quoted(entry["id"])
            raw = self.client.request(endpoint, raw=True)
            self.check(domain + "_direct_member_" + path, digest(raw) == entry["sha256"] and raw == local["payload"][path])
            direct[path] = {"url": BASE + endpoint, "sha256": digest(raw), "bytes": len(raw)}
        report_id = detail["report_file_id"]
        preview = self.client.request(base + "/files/" + quoted(report_id) + "/preview")
        report_raw = local["payload"]["report.md"]
        self.check(domain + "_report_preview_matches_original", preview.get("text") == report_raw[:262144].decode("utf-8", errors="replace")
                   and preview.get("truncated") is (len(report_raw) > 262144))
        report_links = []
        for link in re.findall(r"(?<!!)\[[^\]]+\]\(([^)]+)\)", report_raw.decode("utf-8")):
            target = urlsplit(link)
            if target.scheme or target.netloc or not target.path:
                continue
            path = history._path(unquote(target.path))
            self.check(domain + "_report_link_member_" + path, path in by_path)
            report_links.append({"path": path, "url": BASE + base + "/files/" + quoted(by_path[path]["id"]),
                                 "sha256": by_path[path]["sha256"]})
        receipt = {"id": record_id, "source_id": source_id, "domain": domain, "detail_sha256": fingerprint(detail),
                   "record_url": BASE + base, "package_url": BASE + base + "/package", "package_sha256": digest(package_raw),
                   "report_url": BASE + base + "/files/" + quoted(report_id), "direct_member_readbacks": direct,
                   "report_links": report_links, "file_count": len(by_path),
                   "member_link_scope": "全部成员经下载ZIP逐项核摘要；另回读所列具名原件HTTP接口，报告本地链接均绑定同包文件索引。"}
        self.result["records"][domain] = receipt
        if self.verify_only:
            self.check(domain + "_same_record_and_links_after_restart", receipt == self.prior["records"][domain])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--folder", type=Path)
    parser.add_argument("--verify-only", action="store_true")
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    if args.verify_only and args.receipt is None:
        parser.error("--verify-only requires --receipt")
    if not args.verify_only and args.receipt is not None:
        parser.error("--receipt is only supported with --verify-only")
    if args.receipt:
        receipt_path = args.receipt.resolve()
        receipt_path.relative_to((ROOT / "runtime/d13/product-checks").resolve())
        if receipt_path.name != "result.json":
            parser.error("--receipt requires an existing D13 product-checks result.json")
        prior = read_json(receipt_path)
    else:
        prior = None
    folder = args.folder or (Path(prior["folder"]) if prior else None)
    if folder is None:
        parser.error("--folder is required for first registration")
    checks = Checks(folder, verify_only=args.verify_only, receipt=prior)
    try:
        checks.run()
    except Exception as exc:
        checks.result.update(passed=False, error=type(exc).__name__ + ": " + str(exc))
    checks.result.update(finished_at=utc(), check_count=len(checks.checks), http_method_counts=dict(checks.client.method_counts))
    if args.receipt:
        checks.result["prior_receipt"] = str(args.receipt.resolve())
        checks.result["prior_receipt_sha256"] = digest(args.receipt.read_bytes())
    destination = checks.output / "result.json"
    write_new(destination, checks.result)
    print(json.dumps({"passed": checks.result["passed"], "checks": len(checks.checks), "result": str(destination)}, ensure_ascii=False))
    return 0 if checks.result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
