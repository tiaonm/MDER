"""Explicitly authorized Stage 5 acceptance. GET-only; no detection jobs.

This harness performs normal console lifecycle operations when --execute is
provided, and records originals before/after. No migrations or engine calls.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import http.client
import json
from pathlib import Path
import re
import time
import traceback
from urllib.parse import urlencode

from product_console import __version__
from product_console.__main__ import ConsoleLifecycle

ROOT = Path(__file__).resolve().parents[1]
PY = "ss-b844c3a01af25dd99a4519ab35f753fd"
OLD_NODE = "ss-1d67a7ee6043573ca565a23f91374271"
NODE = "ss-6cc7dd5e85b952358c6890e4be87da6f"
SNAPSHOTS = (PY, OLD_NODE, NODE)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def require(value, code):
    if not value:
        raise AssertionError(code)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


class Acceptance:
    def __init__(self, folder):
        self.folder = folder.resolve()
        require(self.folder.is_relative_to(ROOT / "runtime/d27/acceptance"), "ACCEPTANCE_FOLDER_SCOPE")
        self.cookie = None

    def save(self, name, value):
        target = self.folder / name
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = value if isinstance(value, bytes) else json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2).encode("utf-8")
        with target.open("xb") as stream:
            stream.write(raw)

    def http(self, path, *, expected=200, authenticate=True, cross_site=False):
        require(path.startswith(("/api/security/v1/", "/api/health", "/security", "/static/security")), "GET_PATH_SCOPE")
        headers = {"Accept": "application/json"}
        if authenticate:
            headers["Cookie"] = self.cookie
        if cross_site:
            headers["Sec-Fetch-Site"] = "cross-site"
        client = http.client.HTTPConnection("127.0.0.1", 18769, timeout=90)
        started = time.perf_counter()
        try:
            client.request("GET", path, headers=headers)
            response = client.getresponse()
            raw = response.read(64 * 1024 * 1024 + 1)
            require(len(raw) <= 64 * 1024 * 1024, "GET_RESPONSE_LIMIT")
            trace = {"path": path, "method": "GET", "status": response.status, "bytes": len(raw),
                     "sha256": sha(raw), "elapsed_seconds": time.perf_counter() - started,
                     "authenticated": authenticate, "cross_site": cross_site}
            with (self.folder / "api-trace.jsonl").open("ab") as stream:
                stream.write(canonical(trace) + b"\n")
            if response.status != expected:
                self.save("http-failure-" + str(time.time_ns()) + ".json", raw)
            require(response.status == expected, "HTTP_STATUS:" + path + ":" + str(response.status))
            return raw
        finally:
            client.close()

    def get(self, suffix, **options):
        raw = self.http("/api/security/v1/" + suffix, **options)
        return json.loads(raw), raw

    def handshake(self, lifecycle, label):
        identity, self.cookie, _ = lifecycle.handshake()
        self.save(label + "/identity.json", identity)

    def before(self):
        require(__version__ in {"0.18.0rc1", "0.18.0rc2", "0.18.0rc3", "0.18.0rc4"}, "SOURCE_VERSION_CHANGED")
        owner = json.loads((ROOT / "runtime/d9/http-owner.json").read_bytes())
        expected = owner["version"]
        require(expected in {"0.17.0rc4", "0.18.0rc1", "0.18.0rc2", "0.18.0rc3", "0.18.0rc4"}, "UNEXPECTED_PLATFORM_VERSION")
        lifecycle = ConsoleLifecycle(ROOT, expected_version=expected)
        status = lifecycle.status()
        self.save("before/platform.json", status)
        require(status["http"]["state"] == "running", "INITIAL_PLATFORM_REQUIRED_RUNNING")
        self.handshake(lifecycle, "before")
        tasks, raw = self.get("tasks")
        self.save("before/tasks.json", raw)
        require(len(tasks["items"]) == 11, "TASK_SET_CHANGED_BEFORE_ACCEPTANCE")
        require(all(row["status"] in {"completed", "failed", "cancelled", "timed_out"}
                    and row["observed_status"] == row["status"]
                    and row["cleanup_state"] == "released_evidence_retained" and row["exit_confirmed"]
                    for row in tasks["items"]), "RESPONSIBILITY_REMAINS_NO_UPGRADE")
        sources, raw = self.get("projects")
        self.save("before/projects.json", raw)
        require({row["id"] for row in sources["items"]} == set(SNAPSHOTS), "SOURCE_SET_CHANGED")
        for sid in SNAPSHOTS:
            _, raw = self.get("projects/" + sid)
            self.save("before/projects/" + sid + ".json", raw)
        # Preserve original requests/results as an independent oracle for the
        # new read model, without importing any of its normalizers or grouping.
        original = {}
        for state in tasks["items"]:
            tid = state["id"]
            original[tid] = {}
            for name in ("request.json", "result.json"):
                if name in state["artifacts"]:
                    raw = self.http(f"/api/security/v1/tasks/{tid}/artifacts/{name}")
                    require(sha(raw) == state["artifacts"][name]["sha256"], "ORIGINAL_SHA")
                    self.save("before/tasks/" + tid + "/" + name, raw)
                    original[tid][name] = json.loads(raw)
        self.save("before/oracle.json", {"task_ids": sorted(original), "source_ids": sorted(SNAPSHOTS),
                  "expected_observations": {sid: sum(len(value.get("result.json", {}).get("observations", []))
                    for tid, value in original.items() if value["request.json"]["snapshot"]["id"] == sid
                    and next(row for row in tasks["items"] if row["id"] == tid)["status"] == "completed")
                    for sid in SNAPSHOTS}})

    def upgrade(self, label="upgrade"):
        old = json.loads((self.folder / "before/platform.json").read_bytes())
        owner = json.loads((ROOT / "runtime/d9/http-owner.json").read_bytes())
        lifecycle = ConsoleLifecycle(ROOT, expected_version=owner["version"])
        require(old["http"]["state"] == "running", "INITIAL_RUNNING_BINDING")
        stopped = lifecycle.stop()
        self.save(label + "/stop.json", stopped)
        require(stopped["ok"] and stopped["http"]["state"] == "stopped", "NORMAL_STOP_UNCONFIRMED")
        lifecycle = ConsoleLifecycle(ROOT)
        started = lifecycle.start()
        self.save(label + "/start.json", started)
        require(started["ok"], "NORMAL_START_UNCONFIRMED")
        self.handshake(lifecycle, label)

    def unchanged(self, label):
        for suffix, relative in [("tasks", "tasks.json"), ("projects", "projects.json")]:
            _, raw = self.get(suffix)
            self.save(label + "/" + relative, raw)
            require(json.loads(raw) == json.loads((self.folder / "before" / relative).read_bytes()), "UNCHANGED:" + suffix)
        for sid in SNAPSHOTS:
            _, raw = self.get("projects/" + sid)
            self.save(label + "/projects/" + sid + ".json", raw)
            require(json.loads(raw) == json.loads((self.folder / "before/projects" / (sid + ".json")).read_bytes()), "SOURCE_PLAN_CHANGED:" + sid)

    def probe(self, label):
        self.handshake(ConsoleLifecycle(ROOT), label)
        self.unchanged(label + "/unchanged")
        tasks = json.loads((self.folder / "before/tasks.json").read_bytes())["items"]
        report = {"snapshots": {}, "http_errors": {}, "all_passed": False}
        for sid in SNAPSHOTS:
            suffix = "projects/" + sid + "/findings"
            first, raw = self.get(suffix)
            self.save(label + "/" + sid + "/page-0.json", raw)
            items = list(first["items"])
            for page in range(1, (first["total"] + first["page_size"] - 1) // first["page_size"]):
                value, raw = self.get(suffix + "?page=" + str(page))
                self.save(label + "/" + sid + "/page-" + str(page) + ".json", raw)
                require(value["total"] == first["total"], "PAGINATION_DENOMINATOR_CHANGED")
                items.extend(value["items"])
            require(len(items) == first["total"] == len({row["id"] for row in items}), "PAGINATION_DUPLICATE_OR_MISSING")
            selected_tasks = [row for row in tasks if row["snapshot_id"] == sid]
            require({row["id"] for row in first["runs"]} == {row["id"] for row in selected_tasks}, "TASK_SCOPE_CHANGED")
            expected_count = 0
            for original_state in selected_tasks:
                tid = original_state["id"]
                run = next(row for row in first["runs"] if row["id"] == tid)
                if original_state["status"] != "completed":
                    require(not run["usable"] and run["observation_count"] is None, "NON_COMPLETED_NOT_NULL")
                    continue
                result = json.loads((self.folder / "before/tasks" / tid / "result.json").read_bytes())
                require(run["usable"] and run["observation_count"] == len(result["observations"]), "COMPLETED_RESULT_NOT_READABLE:" + tid)
                require(run["gaps"] == result["gaps"], "COVERAGE_GAP_CHANGED:" + tid)
                expected_count += len(result["observations"])
            require(first["occurrence_total"] == expected_count == sum(row["occurrence_count"] for row in items), "ORIGINAL_OBSERVATION_COUNT_CHANGED")
            require(all(row["classification"] == "candidate_only" and row["review_required"] for row in items), "CANDIDATE_PROMOTED")
            require(not first["unassigned_tasks"], "UNEXPECTED_UNASSIGNED_TASKS")
            if sid == NODE:
                osv = next(row for row in first["method_statuses"] if row["engine"] == "osv-scanner")
                require(first["total"] == 0 and osv["state"] == "no_submitted_run", "NEW_NODE_INHERITED_OLD_OSV")
                require(all(row["analysis_state"] == "selected_sources_partial" for row in first["runs"]), "JQUERY_PARTIAL_LOST")
            groups = Counter()
            details = []
            for engine in ("osv-scanner", "semgrep-ce"):
                selected = [row for row in items if row["engine"] == engine]
                filtered, raw = self.get(suffix + "?" + urlencode({"engine": engine}))
                self.save(label + "/" + sid + "/filter-" + engine + ".json", raw)
                require(filtered["total"] == len(selected), "ENGINE_FILTER_CHANGED_COUNT")
                groups[engine] = len(selected)
                if not selected:
                    continue
                # Check all source candidates and representative dependency
                # groups. Every original occurrence is still counted above.
                chosen = selected if engine == "semgrep-ce" else selected[:2]
                for item in chosen:
                    value, raw = self.get(suffix + "/" + item["id"])
                    self.save(label + "/details/" + item["id"] + ".json", raw)
                    require(len(value["occurrences"]) == item["all_occurrence_count"], "DETAIL_HISTORY_MISSING")
                    for occurrence in value["occurrences"]:
                        tid = occurrence["task_id"]
                        original = json.loads((self.folder / "before/tasks" / tid / "result.json").read_bytes())
                        index = int(occurrence["result_ref"]["pointer"].split("/")[-1])
                        obs = original["observations"][index]
                        require(occurrence["fingerprint"] == obs["fingerprint"]
                                and occurrence["source"]["sha256"] == obs["source"]["sha256"], "ORIGINAL_OBSERVATION_BINDING")
                        stdout = self.http(occurrence["raw_ref"]["download_url"])
                        require(sha(stdout) == occurrence["raw_ref"]["sha256"], "RAW_DOWNLOAD_CHANGED")
                        pointer_value = json.loads(stdout)
                        for token in occurrence["raw_ref"]["pointer"].split("/")[1:]:
                            pointer_value = pointer_value[int(token)] if isinstance(pointer_value, list) else pointer_value[token]
                        require(pointer_value.get("id", pointer_value.get("check_id")) == occurrence["code"], "RAW_POINTER_CODE_CHANGED")
                        source = self.http(suffix_path(sid, item["id"], occurrence["id"]))
                        require(sha(source) == occurrence["source"]["sha256"] and occurrence["source_evidence"]["available"], "SOURCE_DOWNLOAD_CHANGED")
                        if engine == "semgrep-ce":
                            text = source.decode("utf-8", errors="replace").splitlines()
                            context = occurrence["source_evidence"]["context"]
                            expected = "\n".join(text[context["start_line"]-1:context["end_line"]])[:6000]
                            require(context["text"] == expected, "SOURCE_LINE_CONTEXT_CHANGED")
                        else:
                            require(occurrence["start"] is None and occurrence["source_evidence"]["context"] is None, "OSV_GUESSED_LINE")
                    details.append(item["id"])
            self.save(label + "/" + sid + "/all-item-ids.json", [row["id"] for row in items])
            report["snapshots"][sid] = {"candidate_groups": first["total"], "observations": expected_count,
                                       "runs": len(selected_tasks), "groups_by_engine": dict(groups), "detail_groups_checked": details}
        errors = [("projects/" + PY + "/findings?unknown=1", 400),
                  ("projects/" + PY + "/findings?engine=osv-scanner&engine=semgrep-ce", 400),
                  ("projects/" + PY + "/findings?page=99999", 409),
                  ("projects/" + NODE + "/findings?run=st-2ee05b3bef9a54ecb76943cda207fc4e", 404),
                  ("projects/" + NODE + "/findings/fi-" + "0"*64, 404)]
        for index, (suffix, status) in enumerate(errors):
            value, raw = self.get(suffix, expected=status)
            self.save(label + "/errors/" + str(index) + ".json", raw)
            report["http_errors"][suffix] = status
        self.http("/api/security/v1/projects/" + PY + "/findings", expected=401, authenticate=False)
        self.http("/api/security/v1/projects/" + PY + "/findings", expected=403, cross_site=True)
        self.http("/security")
        bundle = self.http("/static/security.js")
        require(sha(bundle) == sha((ROOT / "product_console/static/security.js").read_bytes()), "STATIC_BUNDLE_NOT_CURRENT")
        report["all_passed"] = True
        self.save(label + "/result.json", report)
        return report

    def restart(self):
        lifecycle = ConsoleLifecycle(ROOT)
        self.handshake(lifecycle, "restart/before")
        stopped = lifecycle.stop()
        self.save("restart/stop.json", stopped)
        require(stopped["ok"] and stopped["http"]["state"] == "stopped", "RESTART_STOP_UNCONFIRMED")
        started = lifecycle.start()
        self.save("restart/start.json", started)
        require(started["ok"], "RESTART_START_UNCONFIRMED")
        self.probe("after-restart")
        for sid in SNAPSHOTS:
            before = json.loads((self.folder / "after-upgrade" / sid / "all-item-ids.json").read_bytes())
            after = json.loads((self.folder / "after-restart" / sid / "all-item-ids.json").read_bytes())
            require(before == after, "ISSUE_IDS_CHANGED_ON_RESTART")


def suffix_path(sid, issue, occurrence):
    return f"/api/security/v1/projects/{sid}/findings/{issue}/occurrences/{occurrence}/source"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("before", "upgrade", "probe", "restart"))
    parser.add_argument("--folder", type=Path, required=True)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--label", default=None)
    args = parser.parse_args()
    if args.label is not None:
        require(re.fullmatch(r"[a-z0-9-]{1,80}", args.label), "EVIDENCE_LABEL")
    if not args.execute:
        print(json.dumps({"executed": False, "phase": args.phase, "new_detection_tasks": False}))
        return 0
    acceptance = Acceptance(args.folder)
    try:
        if args.phase == "probe":
            acceptance.probe(args.label or "after-upgrade")
        elif args.phase == "upgrade":
            acceptance.upgrade(args.label or "upgrade")
        else:
            getattr(acceptance, args.phase)()
    except Exception as exc:
        acceptance.save("failure-" + args.phase + "-" + str(time.time_ns()) + ".json",
                        {"phase": args.phase, "type": type(exc).__name__, "error": str(exc), "traceback": traceback.format_exc()})
        raise
    print(json.dumps({"phase": args.phase, "passed": True, "folder": str(args.folder), "new_detection_tasks": False}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
