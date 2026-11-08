"""Authored Stage 5 unit cases. No engine, HTTP, Docker or database is used.

These cases are delivered but not executed by the assistant in D27.
"""
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from product_console.security import contracts as c
from product_console.security.findings import Findings, filters
from product_console.security.observation_readers import read_osv, read_semgrep, pointer
from product_console.security.projects import SecurityProjects
from product_console.store import StoreError


SNAPSHOT = "ss-" + "1" * 32
OTHER_SNAPSHOT = "ss-" + "2" * 32
WORKSPACE = "a" * 64


class FakeDB:
    def __init__(self, owner):
        self.owner = owner

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql, args):
        assert "SELECT id FROM security_jobs WHERE workspace=%s" in sql
        assert args == (WORKSPACE,)
        return self

    def fetchall(self):
        return [{"id": tid} for tid in self.owner.requests]


class FakeManager:
    def __init__(self, root):
        self.root = root
        self.requests, self.states, self.files = {}, {}, {}
        self.downloads, self.broken = [], set()
        self.store = self
        self.workspace = WORKSPACE

    def connect(self):
        return FakeDB(self)

    def require_schema(self, db):
        pass

    def indexed(self, tid):
        if tid in self.broken:
            c.fail("TASK_REQUEST_CHANGED", "changed", 409)
        return deepcopy(self.requests[tid])

    def detail(self, tid):
        return deepcopy(self.states[tid])

    def download(self, tid, name):
        self.downloads.append((tid, name))
        return self.files[tid][name]

    def save(self, tid, request, result, stdout):
        self.requests[tid] = deepcopy(request)
        files = {"request.json": c.encoded(request), "result.json": c.encoded(result), "stdout.json": c.encoded(stdout)}
        self.files[tid] = files
        self.states[tid] = {"id": tid, "snapshot_id": request["snapshot"]["id"], "index_state": "committed",
                            "status": "completed", "observed_status": "completed", "cancel_requested": False,
                            "analysis_state": result["analysis_state"], "cleanup_state": "released_evidence_retained",
                            "exit_confirmed": True, "result": {"observation_count": result["observation_count"]},
                            "artifacts": {name: {"bytes": len(raw), "sha256": c.digest(raw)} for name, raw in files.items()}}


class FakeProjects:
    public = staticmethod(SecurityProjects.public)

    def __init__(self):
        self.content = {"requirements.txt": b"demo==1.0\n", "settings.py": b"DEBUG = True\n"}
        entries = [{"path": name, "bytes": len(raw), "sha256": c.digest(raw)} for name, raw in self.content.items()]
        self.snapshot = {"id": SNAPSHOT, "project_id": "project-one", "upload_id": "su-" + "3" * 32,
                         "name": "Example", "version_label": "fixed", "source_sha256": "b" * 64,
                         "selection_sha256": "c" * 64, "files": entries, "excluded": [{"path": "cache", "reason": "excluded"}],
                         "file_count": len(entries), "total_bytes": sum(row["bytes"] for row in entries)}
        self.plan = {"sha256": "d" * 64, "gaps": ["uncovered-method"]}
        self.sources = self
        self.calls = []

    def detail(self, snapshot_id, *, verify_sources=True):
        assert snapshot_id == SNAPSHOT
        self.calls.append(verify_sources)
        return {"snapshot": deepcopy(self.snapshot), "plan": deepcopy(self.plan)}

    def read(self, upload_id, entry):
        assert upload_id == self.snapshot["upload_id"]
        raw = self.content[entry["path"]]
        if len(raw) != entry["bytes"] or c.digest(raw) != entry["sha256"]:
            c.fail("SOURCE_CHANGED", "changed", 409)
        return raw


class FindingsCases(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.manager = FakeManager(Path(self.temporary.name))
        self.projects = FakeProjects()
        self.view = Findings(self.manager, self.projects)

    def binding(self):
        return {key: self.projects.snapshot[key] for key in
                ("id", "project_id", "upload_id", "name", "version_label", "source_sha256", "selection_sha256")}

    def osv(self, number=1, *, adapter="osv-adapter/v2", advisory_id="CVE-TEST-1", snapshot_id=SNAPSHOT):
        tid = "st-" + f"{number:032x}"
        entry = deepcopy(self.projects.snapshot["files"][0])
        package = {"name": "demo", "version": "1.0", "ecosystem": "PyPI"}
        advisory = {"id": advisory_id, "summary": "Example advisory", "aliases": ["alias-one"],
                    "severity": [], "affected": [], "modified": "2026-10-01", "withdrawn": None}
        spec = {"inputs": [entry], "tool": {"version": "2.7.0", "sha256": "e" * 64}, "gaps": []}
        if adapter:
            spec["adapter_version"] = adapter
        request = {"schema": "security-osv-task-request/v1", "id": tid, "workspace": WORKSPACE,
                   "snapshot": {**self.binding(), "id": snapshot_id}, "specification": spec,
                   "plan_sha256": self.projects.plan["sha256"], "platform_version": "fixture", "created_at": str(number)}
        identity = {"engine": "osv-scanner", "package": package, "id": advisory_id,
                    "source": {key: entry[key] for key in ("path", "sha256")}}
        row = {**identity, **{key: advisory[key] for key in ("summary", "aliases", "severity", "affected", "modified", "withdrawn")},
               "fingerprint": c.digest(c.encoded(identity)), "classification": "advisory candidate"}
        result = {"schema": "security-osv-observation/v1", "task_id": tid, "snapshot_id": snapshot_id,
                  "plan_sha256": request["plan_sha256"], "tool_sha256": spec["tool"]["sha256"],
                  "analysis_state": "selected_inputs_partial", "observation_count": 1, "observations": [row],
                  "packages": [{**package, "source": identity["source"]}],
                  "package_count": 1, "unresolved_output_packages": 0, "gaps": ["deployment unknown"],
                  "query_interval": ["start", "end"], "coverage": "selected inputs"}
        if adapter:
            result["adapter_version"] = adapter
        stdout = {"results": [{"source": {"type": "lockfile", "path": str(self.manager.root / "runtime/security/v1/tasks" / tid / "work/requirements.txt")},
                                "packages": [{"package": package, "vulnerabilities": [advisory]}]}]}
        self.manager.save(tid, request, result, stdout)
        return tid, request, result, stdout

    def semgrep(self, number=2):
        tid = "st-" + f"{number:032x}"
        entry = deepcopy(self.projects.snapshot["files"][1])
        start, end = {"line": 1, "col": 1, "offset": 0}, {"line": 1, "col": 13, "offset": 12}
        rule = "PY.CONFIG.EXAMPLE"
        rule_sha = "f" * 64
        identity = {"rule": rule, "source_sha256": entry["sha256"], "path": entry["path"],
                    "start": start, "end": end, "rule_pack_sha256": rule_sha}
        raw = {"version": "1.179.0", "results": [{"check_id": rule, "path": "/src/settings.py", "start": start, "end": end,
                "extra": {"message": "Example configuration candidate", "severity": "WARNING"}}], "errors": [],
               "paths": {"scanned": ["/src/settings.py"]}}
        raw_sha = c.digest(c.encoded(raw))
        row = {"id": "sg-" + c.digest(c.encoded(identity)), "fingerprint": c.digest(c.encoded(identity)),
               "source": entry, "start": start, "end": end, "rule_id": rule, "summary": raw["results"][0]["extra"]["message"],
               "severity_original": "WARNING", "classification": "candidate_only", "review_required": True,
               "raw_ref": {"artifact": "stdout.json", "sha256": raw_sha, "pointer": "/results/0"}}
        spec = {"inputs": [entry], "adapter_version": "semgrep-adapter/v1", "rule_pack_sha256": rule_sha,
                "image_id": "sha256:" + "a" * 64, "gaps": [], "container_profile": "fixture-profile/v2"}
        request = {"schema": "security-semgrep-task-request/v1", "id": tid, "workspace": WORKSPACE,
                   "snapshot": self.binding(), "specification": spec, "plan_sha256": self.projects.plan["sha256"],
                   "platform_version": "fixture", "created_at": str(number)}
        result = {"schema": "security-semgrep-result/v1", "task_id": tid, "snapshot_id": SNAPSHOT,
                  "plan_sha256": request["plan_sha256"], "engine": "semgrep-ce", "engine_version": "1.179.0",
                  "adapter_version": spec["adapter_version"], "rule_pack": "example/1", "rule_pack_sha256": rule_sha,
                  "image_id": spec["image_id"], "raw_stdout_sha256": raw_sha,
                  "analysis_state": "selected_sources_parsed", "observation_count": 1, "observations": [row],
                  "gaps": ["cross-file unknown"], "selected_file_count": 1, "scanned_file_count": 1}
        result.update(unscanned_files=[], tool_errors=[])
        self.manager.save(tid, request, result, raw)
        return tid, request, result, raw

    def listing(self, **chosen):
        return self.view.list(SNAPSHOT, {key: [str(value)] for key, value in chosen.items()})

    def test_two_engines_share_structure_not_confirmation(self):
        self.osv(); self.semgrep()
        value = self.listing()
        self.assertEqual(value["total"], 2)
        self.assertEqual({row["engine"] for row in value["items"]}, {"osv-scanner", "semgrep-ce"})
        self.assertTrue(all(row["classification"] == "candidate_only" for row in value["items"]))

    def test_same_identity_keeps_both_occurrences(self):
        self.osv(1); self.osv(3)
        value = self.listing()
        self.assertEqual((value["total"], value["occurrence_total"]), (1, 2))
        self.assertEqual(value["items"][0]["run_count"], 2)

    def test_missing_historical_adapter_is_not_current_version(self):
        self.osv(1, adapter=None); self.osv(3)
        value = self.listing()
        self.assertEqual(value["total"], 2)
        self.assertTrue(all(row["usable"] for row in value["runs"]))
        self.assertIn(None, [row["basis"]["adapter_version"] for row in value["items"]])

    def test_same_project_name_other_snapshot_not_transferred(self):
        self.osv(1, snapshot_id=OTHER_SNAPSHOT)
        value = self.listing()
        self.assertEqual(value["items"], [])
        self.assertEqual(value["runs"], [])
        self.assertTrue(all(row["state"] == "no_submitted_run" for row in value["method_statuses"]))

    def test_aliases_are_not_deduplication_keys(self):
        self.osv(1, advisory_id="id-one"); self.osv(3, advisory_id="id-two")
        self.assertEqual(self.listing()["total"], 2)

    def test_cancelled_stdout_is_not_a_successful_result(self):
        tid, *_ = self.osv()
        self.manager.states[tid].update(status="cancelled", observed_status="cancelled", result=None, cancel_requested=True)
        value = self.listing()
        self.assertEqual(value["total"], 0)
        self.assertIsNone(value["runs"][0]["observation_count"])
        self.assertEqual(self.manager.downloads, [])

    def test_failed_result_is_not_zero_observations(self):
        tid, *_ = self.osv()
        self.manager.states[tid].update(status="failed", observed_status="failed", result=None)
        self.assertIsNone(self.listing()["runs"][0]["observation_count"])

    def test_unproven_cleanup_does_not_publish_results(self):
        tid, *_ = self.osv()
        self.manager.states[tid]["observed_status"] = "execution_unknown"
        self.assertFalse(self.listing()["runs"][0]["usable"])

    def test_valid_zero_result_retains_parser_gap(self):
        tid, request, result, raw = self.semgrep()
        result.update(observations=[], observation_count=0, analysis_state="selected_sources_partial", gaps=["PartialParsing"])
        raw["results"] = []
        raw["errors"] = [{"type": "PartialParsing"}]
        result["tool_errors"] = deepcopy(raw["errors"])
        result["raw_stdout_sha256"] = c.digest(c.encoded(raw))
        self.manager.save(tid, request, result, raw)
        value = self.listing()
        self.assertEqual(value["runs"][0]["observation_count"], 0)
        self.assertIn("PartialParsing", value["runs"][0]["gaps"])

    def test_one_changed_artifact_does_not_hide_other_engine(self):
        tid, *_ = self.osv(); self.semgrep()
        self.manager.files[tid]["stdout.json"] = b"{}"
        value = self.listing()
        self.assertEqual(value["total"], 1)
        self.assertFalse(next(row for row in value["runs"] if row["id"] == tid)["usable"])

    def test_raw_advisory_must_match_observation(self):
        tid, request, result, raw = self.osv()
        raw["results"][0]["packages"][0]["vulnerabilities"][0]["summary"] = "changed"
        self.manager.save(tid, request, result, raw)
        self.assertFalse(self.listing()["runs"][0]["usable"])

    def test_raw_source_requires_exact_task_path_not_basename(self):
        tid, request, result, raw = self.osv()
        raw["results"][0]["source"]["path"] = "/another/requirements.txt"
        self.manager.save(tid, request, result, raw)
        self.assertFalse(self.listing()["runs"][0]["usable"])

    def test_changed_semgrep_raw_location_is_rejected(self):
        tid, request, result, raw = self.semgrep()
        raw["results"][0]["path"] = "/src/other.py"
        result["raw_stdout_sha256"] = c.digest(c.encoded(raw))
        result["observations"][0]["raw_ref"]["sha256"] = result["raw_stdout_sha256"]
        self.manager.save(tid, request, result, raw)
        self.assertFalse(self.listing()["runs"][0]["usable"])

    def test_source_change_keeps_history_but_no_context(self):
        self.semgrep()
        issue_id = self.listing()["items"][0]["id"]
        self.projects.content["settings.py"] = b"different\n"
        value = self.view.detail(SNAPSHOT, issue_id)
        self.assertFalse(value["occurrences"][0]["source_evidence"]["available"])
        self.assertIsNone(value["occurrences"][0]["source_evidence"]["context"])
        self.assertEqual(self.listing()["total"], 1)

    def test_source_line_context_reloaded_from_exact_bytes(self):
        self.semgrep()
        value = self.view.detail(SNAPSHOT, self.listing()["items"][0]["id"])
        source = value["occurrences"][0]["source_evidence"]
        self.assertTrue(source["available"])
        self.assertEqual(source["context"]["text"], "DEBUG = True")

    def test_osv_location_is_file_not_guessed_line(self):
        self.osv()
        value = self.view.detail(SNAPSHOT, self.listing()["items"][0]["id"])
        row = value["occurrences"][0]
        self.assertIsNone(row["start"])
        self.assertIsNone(row["source_evidence"]["context"])
        self.assertEqual(row["raw_ref"]["pointer"], "/results/0/packages/0/vulnerabilities/0")

    def test_filters_use_original_run_without_hiding_history(self):
        tid, *_ = self.osv(1); self.osv(3); self.semgrep()
        value = self.listing(run=tid, engine="osv-scanner")
        self.assertEqual((value["total"], value["occurrence_total"]), (1, 1))
        self.assertEqual(value["items"][0]["all_occurrence_count"], 2)
        self.assertEqual(len(value["runs"]), 3)

    def test_search_and_severity_are_explanatory(self):
        self.osv(); self.semgrep()
        self.assertEqual(self.listing(q="settings.py", severity="medium")["total"], 1)
        self.assertEqual(self.listing(engine="osv-scanner")["items"][0]["severity"], "not_rated")

    def test_invalid_query_not_silently_ignored(self):
        for chosen in ({"x": ["1"]}, {"page": ["-1"]}, {"engine": ["other"]}, {"q": ["a", "b"]}):
            with self.subTest(chosen=chosen), self.assertRaises(StoreError):
                filters(chosen)

    def test_run_filter_cannot_cross_snapshot(self):
        tid, *_ = self.osv(snapshot_id=OTHER_SNAPSHOT)
        with self.assertRaises(StoreError):
            self.listing(run=tid)

    def test_reader_failure_does_not_partially_publish_a_run(self):
        tid, request, result, raw = self.osv()
        result["observations"].append({"source": {"path": "missing"}, "fingerprint": "a" * 64})
        result["observation_count"] = 2
        self.manager.save(tid, request, result, raw)
        self.assertEqual(self.listing()["items"], [])

    def test_budget_exhaustion_is_visible_not_zero(self):
        self.osv()
        with patch("product_console.security.findings.READ_BUDGET", 1):
            value = self.listing()
        self.assertIsNone(value["runs"][0]["observation_count"])
        self.assertEqual(value["runs"][0]["material_error"], "SECURITY_FINDINGS_READ_BUDGET")

    def test_broken_request_does_not_get_project_attribution(self):
        tid, *_ = self.osv(); self.manager.broken.add(tid)
        value = self.listing()
        self.assertEqual(value["runs"], [])
        self.assertEqual(value["unassigned_tasks"][0]["task_id"], tid)

    def test_detail_references_and_source_download_are_bound(self):
        self.semgrep()
        issue_id = self.listing()["items"][0]["id"]
        row = self.view.detail(SNAPSHOT, issue_id)["occurrences"][0]
        raw, name = self.view.source(SNAPSHOT, issue_id, row["id"])
        self.assertEqual(raw, self.projects.content["settings.py"])
        self.assertTrue(name.isascii())
        self.assertEqual(row["result_ref"]["pointer"], "/observations/0")
        with self.assertRaises(StoreError):
            self.view.source(SNAPSHOT, issue_id, "fo-" + "0" * 64)

    def test_read_view_does_not_mutate_original_data(self):
        self.osv(); self.semgrep()
        before = deepcopy((self.manager.requests, self.manager.states, self.manager.files, self.projects.snapshot, self.projects.plan))
        value = self.listing()
        self.view.detail(SNAPSHOT, value["items"][0]["id"])
        self.assertEqual(before, (self.manager.requests, self.manager.states, self.manager.files, self.projects.snapshot, self.projects.plan))
        self.assertFalse(value["persisted"])
        self.assertTrue(all(flag is False for flag in self.projects.calls))

    def test_pagination_reports_full_denominator(self):
        tid, request, result, raw = self.osv()
        template = deepcopy(result["observations"][0])
        advisory = deepcopy(raw["results"][0]["packages"][0]["vulnerabilities"][0])
        result["observations"], raw["results"][0]["packages"][0]["vulnerabilities"] = [], []
        for index in range(53):
            row = deepcopy(template)
            row["id"] = "advisory-" + str(index)
            identity = {key: row[key] for key in ("engine", "source", "package", "id")}
            row["fingerprint"] = c.digest(c.encoded(identity))
            result["observations"].append(row)
            raw["results"][0]["packages"][0]["vulnerabilities"].append({**advisory, "id": row["id"]})
        result["observation_count"] = 53
        self.manager.save(tid, request, result, raw)
        first, second = self.listing(), self.listing(page=1)
        self.assertEqual((first["total"], len(first["items"]), len(second["items"])), (53, 50, 3))
        self.assertFalse({row["id"] for row in first["items"]} & {row["id"] for row in second["items"]})
        with self.assertRaises(StoreError):
            self.listing(page=2)

    def test_new_zero_run_does_not_resolve_old_candidate(self):
        self.osv(1)
        tid, request, result, raw = self.osv(3)
        result.update(observations=[], observation_count=0)
        raw["results"][0]["packages"][0]["vulnerabilities"] = []
        self.manager.save(tid, request, result, raw)
        value = self.listing()
        self.assertEqual(value["total"], 1)
        self.assertEqual(value["items"][0]["classification"], "candidate_only")
        self.assertEqual({row["observation_count"] for row in value["runs"]}, {0, 1})

    def test_source_snapshot_hash_mismatch_not_reassigned_by_name(self):
        tid, request, result, raw = self.osv()
        request["snapshot"]["source_sha256"] = "0" * 64
        self.manager.save(tid, request, result, raw)
        value = self.listing()
        self.assertEqual(value["items"], [])
        self.assertEqual(len(value["unassigned_tasks"]), 1)

    def test_missing_raw_semgrep_parse_gap_is_not_accepted(self):
        tid, request, result, raw = self.semgrep()
        raw["errors"] = [{"type": "PartialParsing"}]
        result["raw_stdout_sha256"] = c.digest(c.encoded(raw))
        result["observations"][0]["raw_ref"]["sha256"] = result["raw_stdout_sha256"]
        self.manager.save(tid, request, result, raw)
        self.assertFalse(self.listing()["runs"][0]["usable"])

    def test_changed_source_cannot_be_downloaded(self):
        self.semgrep()
        issue_id = self.listing()["items"][0]["id"]
        row = self.view.detail(SNAPSHOT, issue_id)["occurrences"][0]
        self.projects.content["settings.py"] = b"changed\n"
        with self.assertRaises(StoreError):
            self.view.source(SNAPSHOT, issue_id, row["id"])

    def test_json_pointer_does_not_accept_negative_or_noncanonical_index(self):
        for ref in ("/results/-1", "/results/00", "/missing/0"):
            with self.subTest(ref=ref), self.assertRaises((ValueError, KeyError, IndexError)):
                pointer({"results": [{}]}, ref)


if __name__ == "__main__":
    unittest.main()
